package statecas

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type selectiveFaultStore struct {
	Store
	mu       sync.RWMutex
	failKeys map[string]error
}

func (s *selectiveFaultStore) setKeyErr(key string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failKeys == nil {
		s.failKeys = map[string]error{}
	}
	if err == nil {
		delete(s.failKeys, key)
	} else {
		s.failKeys[key] = err
	}
}

func (s *selectiveFaultStore) keyErr(key string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := s.failKeys["*"]; err != nil {
		return err
	}
	return s.failKeys[key]
}

func (s *selectiveFaultStore) Head(ctx context.Context, key string) (string, time.Time, error) {
	if err := s.keyErr(key); err != nil {
		return "", time.Time{}, err
	}
	return s.Store.Head(ctx, key)
}

func (s *selectiveFaultStore) Get(ctx context.Context, key string) (*Object, error) {
	if err := s.keyErr(key); err != nil {
		return nil, err
	}
	return s.Store.Get(ctx, key)
}

// TestRevocationList_S1_StalenessAutoRecovers_IntegrityStaysLatched covers S1 (B9):
//   - Transient outage > 30s fails closed during outage, then auto-recovers
//     without ClearContainment or restart once ALL shards pass a complete poll
//     (tested for 1 shard and 2 shards, including partial-shard recovery).
//   - Integrity faults (missing list, changed epoch, conflicting revision)
//     remain blocked even after storage is fixed until an operator calls
//     ClearContainment.
//   - An administrator user block (ContainUser) is never cleared by recovery or
//     ClearContainment.
func TestRevocationList_S1_StalenessAutoRecovers_IntegrityStaysLatched(t *testing.T) {
	for _, shardCount := range []int{1, 2} {
		name := "1_shard"
		if shardCount == 2 {
			name = "2_shards"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			raw := openTestLocalStore(t, "memory://", false)
			fs := &selectiveFaultStore{Store: raw}

			var mu sync.Mutex
			now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
			clock := func() time.Time {
				mu.Lock()
				defer mu.Unlock()
				return now
			}
			advance := func(d time.Duration) {
				mu.Lock()
				now = now.Add(d)
				mu.Unlock()
			}

			writer := NewShardedRevocationList(raw, shardCount, 5*time.Second, 30*time.Second, true)
			writer.Now = clock
			require.NoError(t, writer.Bootstrap(ctx))
			require.NoError(t, writer.ContainUser(ctx, "mallory", "admin block"))

			reader := NewShardedRevocationList(fs, shardCount, 5*time.Second, 30*time.Second, true)
			reader.Now = clock
			_, err := reader.SyncOnce(ctx)
			require.NoError(t, err)
			require.True(t, reader.Ready())
			assert.NoError(t, reader.Check("sid-alice", "alice", "", "", clock()))
			assert.ErrorIs(t, reader.Check("sid-mallory", "mallory", "", "", clock()), ErrSessionRevoked)

			// 1. Transient transport outage > 30s: reader fails closed, then
			//    auto-recovers on its own once ALL shards complete a poll.
			fs.setKeyErr("*", errors.New("temporary bucket outage"))
			advance(35 * time.Second)
			_, err = reader.SyncOnce(ctx)
			require.Error(t, err)
			assert.False(t, reader.Ready(), "must be unready past 30s outage")
			assert.ErrorIs(t, reader.Check("sid-alice", "alice", "", "", clock()), ErrContainmentActive)
			st := reader.Status()
			assert.True(t, st.Stale)
			assert.False(t, st.ContainmentLatched, "transient outage must NOT set integrity latch")

			if shardCount == 2 {
				// Partial recovery: shard 0 recovers, shard 1 still failing -> MUST stay unready!
				fs.setKeyErr("*", nil)
				fs.setKeyErr("revocations/shard-01.json", errors.New("shard 1 still down"))
				advance(1 * time.Second)
				_, err = reader.SyncOnce(ctx)
				require.Error(t, err)
				assert.False(t, reader.Ready(), "2-shard replica must stay unready until ALL shards pass a complete poll")
				assert.ErrorIs(t, reader.Check("sid-alice", "alice", "", "", clock()), ErrContainmentActive)
			}

			// Full recovery: all shards reachable -> SyncOnce auto-recovers without ClearContainment!
			fs.setKeyErr("*", nil)
			fs.setKeyErr("revocations/shard-01.json", nil)
			advance(1 * time.Second)
			_, err = reader.SyncOnce(ctx)
			require.NoError(t, err)
			assert.True(t, reader.Ready(), "replica must auto-recover after all shards pass a complete poll")
			assert.NoError(t, reader.Check("sid-alice", "alice", "", "", clock()))
			assert.ErrorIs(t, reader.Check("sid-mallory", "mallory", "", "", clock()), ErrSessionRevoked,
				"admin user block must never be cleared by auto-recovery")

			// 2. Integrity fault: missing mandatory revocation list stays latched
			//    even after the list reappears, until operator calls ClearContainment.
			targetKey := DefaultCRLKey
			if shardCount == 2 {
				targetKey = "revocations/shard-01.json"
			}
			fs.setKeyErr(targetKey, ErrNotFound)
			advance(1 * time.Second)
			_, err = reader.SyncOnce(ctx)
			require.Error(t, err)
			assert.False(t, reader.Ready())
			assert.True(t, reader.Status().ContainmentLatched)

			// List returns, poll succeeds, but integrity latch MUST remain until operator clears it!
			fs.setKeyErr(targetKey, nil)
			advance(1 * time.Second)
			_, err = reader.SyncOnce(ctx)
			require.NoError(t, err)
			assert.False(t, reader.Ready(), "missing list integrity fault must stay blocked until ClearContainment")
			require.NoError(t, reader.ClearContainment(ctx))
			assert.True(t, reader.Ready())
			assert.ErrorIs(t, reader.Check("sid-mallory", "mallory", "", "", clock()), ErrSessionRevoked,
				"admin user block must never be cleared by ClearContainment")

			// 3. Integrity fault: changed epoch stays blocked until fixed + ClearContainment.
			origObj, err := raw.Get(ctx, targetKey)
			require.NoError(t, err)
			var origDoc crlState
			require.NoError(t, json.Unmarshal(origObj.Data, &origDoc))
			badEpochDoc := origDoc
			badEpochDoc.Epoch = "wrong-epoch-999"
			badEpochDoc.Revision++
			badRaw, err := json.Marshal(badEpochDoc)
			require.NoError(t, err)
			badVer, err := raw.PutIfMatch(ctx, targetKey, origObj.Version, badRaw)
			require.NoError(t, err)

			advance(1 * time.Second)
			_, err = reader.SyncOnce(ctx)
			require.Error(t, err)
			assert.False(t, reader.Ready())
			assert.True(t, reader.Status().ContainmentLatched)

			// Restore valid epoch at next revision -> still blocked until ClearContainment.
			restoredDoc := origDoc
			restoredDoc.Revision += 2
			restoredRaw, err := json.Marshal(restoredDoc)
			require.NoError(t, err)
			restoredVer, err := raw.PutIfMatch(ctx, targetKey, badVer, restoredRaw)
			require.NoError(t, err)

			advance(1 * time.Second)
			_, err = reader.SyncOnce(ctx)
			require.NoError(t, err)
			assert.False(t, reader.Ready(), "changed epoch fault must stay blocked until ClearContainment")
			require.NoError(t, reader.ClearContainment(ctx))
			assert.True(t, reader.Ready())

			// 4. Integrity fault: conflicting revision (same Revision, different Version)
			//    stays blocked until ClearContainment.
			sameRevDoc := restoredDoc // same Revision, new PutIfMatch produces new Version
			sameRevRaw, err := json.Marshal(sameRevDoc)
			require.NoError(t, err)
			_, err = raw.PutIfMatch(ctx, targetKey, restoredVer, sameRevRaw)
			require.NoError(t, err)

			advance(1 * time.Second)
			_, err = reader.SyncOnce(ctx)
			require.Error(t, err)
			assert.False(t, reader.Ready())
			assert.True(t, reader.Status().ContainmentLatched)
			// Even after admin block check, user block persists.
			assert.ErrorIs(t, reader.Check("sid-mallory", "mallory", "", "", clock()), ErrContainmentActive)
		})
	}
}

// TestRecordSnapshotStore_S2_SourceTimeOrderingAndUndecodable covers S2 (B1a):
//   - Source time is stored and required
//   - Older source time is rejected (overlapping job cannot overwrite newer data)
//   - Equal source time with identical content succeeds without a write
//   - Equal source time with different content fails
//   - DeleteType follows the same source-time order
//   - An undecodable stored snapshot returns an error instead of revision 0
func TestRecordSnapshotStore_S2_SourceTimeOrderingAndUndecodable(t *testing.T) {
	ctx := t.Context()
	raw := openTestLocalStore(t, "memory://", false)
	counted := NewCountingStore(raw)
	rs := NewRecordSnapshotStore(counted, nil)

	t1 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	t2 := t1.Add(10 * time.Second)
	t3 := t2.Add(10 * time.Second)

	// Missing source time is rejected.
	_, err := rs.Publish(ctx, "pomerium.io/DirectoryUser", map[string]json.RawMessage{"u1": json.RawMessage(`{"id":"u1"}`)}, "", time.Time{})
	require.Error(t, err)

	// Job B (newer t2) commits revision 1.
	rev1, err := rs.Publish(ctx, "pomerium.io/DirectoryUser", map[string]json.RawMessage{
		"u1": json.RawMessage(`{"id":"u1","email":"new@example.com"}`),
	}, "", t2)
	require.NoError(t, err)
	require.Equal(t, uint64(1), rev1)

	// Job A (older t1) arrives late: MUST be rejected!
	_, err = rs.Publish(ctx, "pomerium.io/DirectoryUser", map[string]json.RawMessage{
		"u1": json.RawMessage(`{"id":"u1","email":"old@example.com"}`),
	}, "", t1)
	require.ErrorIs(t, err, ErrStaleSnapshotSource)

	// Equal source time (t2) with identical content (different key spacing/order)
	// succeeds WITHOUT issuing a write!
	writesBefore := counted.PutIfNoneMatches + counted.PutIfMatches
	revSame, err := rs.Publish(ctx, "pomerium.io/DirectoryUser", map[string]json.RawMessage{
		"u1": json.RawMessage(`{ "email": "new@example.com", "id": "u1" }`),
	}, "", t2)
	require.NoError(t, err)
	assert.Equal(t, rev1, revSame)
	assert.Equal(t, writesBefore, counted.PutIfNoneMatches+counted.PutIfMatches, "equal source_time + equal content must not write")

	// Equal source time (t2) with DIFFERENT content MUST fail!
	_, err = rs.Publish(ctx, "pomerium.io/DirectoryUser", map[string]json.RawMessage{
		"u1": json.RawMessage(`{"id":"u1","email":"conflict@example.com"}`),
	}, "", t2)
	require.ErrorIs(t, err, ErrConflictingSnapshotSource)

	// DeleteType follows the same source-time order: older t1 fails, equal t2 against active fails, newer t3 succeeds.
	require.ErrorIs(t, rs.DeleteType(ctx, "pomerium.io/DirectoryUser", t1), ErrStaleSnapshotSource)
	require.ErrorIs(t, rs.DeleteType(ctx, "pomerium.io/DirectoryUser", t2), ErrConflictingSnapshotSource)
	require.NoError(t, rs.DeleteType(ctx, "pomerium.io/DirectoryUser", t3))

	// Equal delete at t3 is idempotent without writing; older publish at t2 is rejected; publish at t3 conflicts with delete!
	writesBeforeDel := counted.PutIfNoneMatches + counted.PutIfMatches
	require.NoError(t, rs.DeleteType(ctx, "pomerium.io/DirectoryUser", t3))
	assert.Equal(t, writesBeforeDel, counted.PutIfNoneMatches+counted.PutIfMatches, "repeat delete at same source_time must not write")
	_, err = rs.Publish(ctx, "pomerium.io/DirectoryUser", map[string]json.RawMessage{"u1": json.RawMessage(`{"id":"u1"}`)}, "", t2)
	require.ErrorIs(t, err, ErrStaleSnapshotSource)
	_, err = rs.Publish(ctx, "pomerium.io/DirectoryUser", map[string]json.RawMessage{"u1": json.RawMessage(`{"id":"u1"}`)}, "", t3)
	require.ErrorIs(t, err, ErrConflictingSnapshotSource)

	// Undecodable stored snapshot MUST return an error on Publish and DeleteType (never reset revision to 0).
	corruptKey := recordSnapshotKey("example.com/Corrupt")
	_, err = raw.PutIfNoneMatch(ctx, corruptKey, []byte("{corrupt-json"))
	require.NoError(t, err)
	_, err = rs.Publish(ctx, "example.com/Corrupt", map[string]json.RawMessage{"x": json.RawMessage(`{"id":"x"}`)}, "", t3)
	require.Error(t, err, "undecodable stored snapshot must fail Publish")
	require.Error(t, rs.DeleteType(ctx, "example.com/Corrupt", t3), "undecodable stored snapshot must fail DeleteType")
}

// TestRecordSnapshotStore_S3_DirectoryEvidenceAgeAndThreeWayLookup covers S3 at
// the store layer:
//   - Missing type (ErrRecordTypeMissing), empty set (ErrNotFound), and failed
//     lookup (ErrEvidenceExpired / store error) are three distinct results.
//   - Directory data expires at 10m from SourceTime; re-reading the same
//     snapshot from the bucket does NOT renew its lifetime.
func TestRecordSnapshotStore_S3_DirectoryEvidenceAgeAndThreeWayLookup(t *testing.T) {
	ctx := t.Context()
	raw := openTestLocalStore(t, "memory://", false)
	fs := &selectiveFaultStore{Store: raw}

	var mu sync.Mutex
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	rs := NewRecordSnapshotStore(fs, nil)
	rs.Now = clock

	// 1. Missing type -> ErrRecordTypeMissing (distinct from ErrNotFound).
	_, err := rs.Lookup(ctx, "pomerium.io/DirectoryUser", "alice")
	require.ErrorIs(t, err, ErrRecordTypeMissing)
	require.NotErrorIs(t, err, ErrNotFound)

	// 2. Published empty set -> ErrNotFound (distinct from ErrRecordTypeMissing).
	_, err = rs.Publish(ctx, "pomerium.io/DirectoryGroup", map[string]json.RawMessage{}, "", clock())
	require.NoError(t, err)
	_, err = rs.Lookup(ctx, "pomerium.io/DirectoryGroup", "eng")
	require.ErrorIs(t, err, ErrNotFound)
	require.NotErrorIs(t, err, ErrRecordTypeMissing)

	// 3. Published DirectoryUser with SourceTime = 12:00:00 (usable until 12:10:00).
	srcT0 := clock()
	_, err = rs.Publish(ctx, "pomerium.io/DirectoryUser", map[string]json.RawMessage{
		"alice": json.RawMessage(`{"id":"alice","email":"alice@example.com","group_ids":["eng"]}`),
	}, "", srcT0)
	require.NoError(t, err)

	// At +9m59s: still valid!
	advance(9*time.Minute + 59*time.Second)
	rec, err := rs.Lookup(ctx, "pomerium.io/DirectoryUser", "alice")
	require.NoError(t, err)
	assert.Equal(t, "alice", rec.GetId())

	// At +10m01s: expired! Even on a brand-new cold reader re-reading the same
	// snapshot from the bucket, reading it again does NOT renew it!
	advance(2 * time.Second)
	_, err = rs.Lookup(ctx, "pomerium.io/DirectoryUser", "alice")
	require.ErrorIs(t, err, ErrEvidenceExpired)

	coldReader := NewRecordSnapshotStore(fs, nil)
	coldReader.Now = clock
	_, err = coldReader.Lookup(ctx, "pomerium.io/DirectoryUser", "alice")
	require.ErrorIs(t, err, ErrEvidenceExpired, "re-reading the same snapshot on a cold reader must NOT renew its 10m source_time limit")

	// 4. Failed lookup on storage error -> distinct from ErrRecordTypeMissing & ErrNotFound.
	fs.setKeyErr("*", errors.New("bucket read timeout"))
	coldReader2 := NewRecordSnapshotStore(fs, nil)
	coldReader2.Now = clock
	_, err = coldReader2.Lookup(ctx, "pomerium.io/DirectoryUser", "alice")
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrRecordTypeMissing)
	assert.NotErrorIs(t, err, ErrNotFound)
	assert.NotErrorIs(t, err, ErrEvidenceExpired)
	assert.True(t, strings.Contains(err.Error(), "bucket read timeout"))

	// Keep atomic import used.
	var c atomic.Int32
	c.Add(1)
}

func TestRecordSnapshotStore_S2_S3_FutureSourceTimeRejectedAndNoNegativeAgeBonus(t *testing.T) {
	ctx := t.Context()
	fs, err := OpenSQLite("memory://")
	require.NoError(t, err)
	defer fs.Close()

	var mu sync.Mutex
	cur := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		mu.Lock()
		cur = cur.Add(d)
		mu.Unlock()
	}

	rs := NewRecordSnapshotStore(fs, nil)
	rs.Now = clock

	// 1. Publish with source_time > now + 1m must be rejected.
	_, err = rs.Publish(ctx, "pomerium.io/DirectoryUser", map[string]json.RawMessage{
		"alice": json.RawMessage(`{"id":"alice"}`),
	}, "", clock().Add(2*time.Minute))
	require.ErrorIs(t, err, ErrFutureSnapshotSource, "Publish must reject source_time more than 1m in the future")

	// 2. DeleteType with source_time > now + 1m must also be rejected.
	err = rs.DeleteType(ctx, "pomerium.io/DirectoryUser", clock().Add(2*time.Minute))
	require.ErrorIs(t, err, ErrFutureSnapshotSource, "DeleteType must reject source_time more than 1m in the future")

	// 3. Publish with source_time slightly ahead (+45s, within 1m clock skew tolerance)
	// succeeds, but negative age must NEVER grant extra time beyond 10m from local now.
	_, err = rs.Publish(ctx, "pomerium.io/DirectoryUser", map[string]json.RawMessage{
		"alice": json.RawMessage(`{"id":"alice","group_ids":["eng"]}`),
	}, "", clock().Add(45*time.Second))
	require.NoError(t, err)

	// At +9m59s from local publish time: still valid.
	advance(9*time.Minute + 59*time.Second)
	_, err = rs.Lookup(ctx, "pomerium.io/DirectoryUser", "alice")
	require.NoError(t, err)

	// At +10m01s from local publish time (still only 9m16s past source_time!): MUST expire!
	advance(2 * time.Second)
	_, err = rs.Lookup(ctx, "pomerium.io/DirectoryUser", "alice")
	require.ErrorIs(t, err, ErrEvidenceExpired, "future skew within 1m must never extend directory evidence past 10m from local clock")

	// Cold reader observing the same slightly-future snapshot must also expire it at +10m01s.
	coldReader := NewRecordSnapshotStore(fs, nil)
	coldReader.Now = clock
	_, err = coldReader.Lookup(ctx, "pomerium.io/DirectoryUser", "alice")
	require.ErrorIs(t, err, ErrEvidenceExpired)
}
