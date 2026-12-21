package statecas

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"

	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
)

type lostSessionReply struct{ Store }

func (s lostSessionReply) PutIfNoneMatch(ctx context.Context, key string, b []byte) (string, error) {
	if _, err := s.Store.PutIfNoneMatch(ctx, key, b); err != nil {
		return "", err
	}
	return "", ErrAmbiguous
}

func TestSessionOutrunAndLogout(t *testing.T) {
	ctx := t.Context()
	db, err := OpenSQLite("memory://")
	require.NoError(t, err)
	defer db.Close()
	r := NewRevocationList(db, time.Second, time.Minute, true)
	require.NoError(t, r.Bootstrap(ctx))
	first, err := NewSessionCache(ctx, r)
	require.NoError(t, err)
	second, err := NewSessionCache(ctx, r)
	require.NoError(t, err)
	first.store = lostSessionReply{db}
	h := session.NewHandle("idp")
	h.UserId = "alice"
	s := session.Create(h.IdentityProviderId, h.Id, h.UserId, time.Now(), time.Hour)
	require.NoError(t, first.Save(ctx, h, &SessionView{Session: s, User: &user.User{Id: "alice", Name: "login"}}))
	require.Equal(t, uint64(1), h.GetDatabrokerRecordVersion())
	previous := proto.CloneOf(h)
	old, err := second.Get(ctx, h)
	require.NoError(t, err)
	start := time.Now()
	delayed, err := db.Get(ctx, SessionObjectKey(s.Id))
	require.NoError(t, err)
	updated, err := first.Get(ctx, h)
	require.NoError(t, err)
	updated.User.Name = "updated"
	require.NoError(t, first.Save(ctx, h, updated))
	require.Equal(t, uint64(2), h.GetDatabrokerRecordVersion())
	latest, err := second.Get(ctx, h)
	require.NoError(t, err)
	require.Equal(t, "updated", latest.User.Name)
	require.False(t, second.Current(ctx, old))
	require.NoError(t, second.publish(ctx, h.Id, delayed, start))
	stillFresh, err := second.Get(ctx, previous)
	require.NoError(t, err)
	require.Equal(t, uint64(2), stillFresh.Revision)
	_, err = first.Revoke(ctx, h)
	require.NoError(t, err)
	require.ErrorIs(t, second.Save(ctx, h, latest), ErrConflict)
	_, err = second.Get(ctx, previous)
	require.ErrorIs(t, err, ErrSessionRevoked)
	require.Equal(t, uint64(1), r.Status().Revision, "per-session logout must not write the shared list")
}

func TestSessionStrictIdleCrossReplicaAndNaturalExpiry(t *testing.T) {
	ctx := t.Context()
	db, err := OpenSQLite("memory://")
	require.NoError(t, err)
	defer db.Close()
	r := NewRevocationList(db, time.Second, time.Minute, true)
	require.NoError(t, r.Bootstrap(ctx))
	replicaA, err := NewSessionCache(ctx, r)
	require.NoError(t, err)
	replicaB, err := NewSessionCache(ctx, r)
	require.NoError(t, err)

	// 1. Strict idle continuity: login at t0, activity at 0.4T on Replica A,
	// next request at 1.2T on Replica B (only 0.8T elapsed since real activity).
	const idleT = 5 * time.Second
	t0 := time.Now().UTC()
	h := session.NewHandle("idp")
	h.UserId = "casey"
	s := session.Create(h.IdentityProviderId, h.Id, h.UserId, t0, time.Hour)
	require.NoError(t, replicaA.Save(ctx, h, &SessionView{
		Session:        s,
		User:           &user.User{Id: "casey"},
		LastAccessedAt: t0,
	}))
	// Warm Replica B before the 0.4T activity so B has the older t0 projection.
	vBStale, err := replicaB.Get(ctx, h)
	require.NoError(t, err)

	vA, err := replicaA.Get(ctx, h)
	require.NoError(t, err)
	vA, err = replicaA.EnforceStrictIdle(ctx, vA, idleT, t0.Add(2*time.Second)) // 0.4T
	require.NoError(t, err)
	require.Equal(t, uint64(2), vA.Revision, "activity at 0.4T must persist across replicas")

	// Request on Replica B at 1.2T (only 0.8T = 4s since 0.4T activity).
	vB, err := replicaB.EnforceStrictIdle(ctx, vBStale, idleT, t0.Add(6*time.Second))
	require.NoError(t, err, "active user must not time out on another replica at 1.2T after 0.4T activity")
	require.Equal(t, uint64(3), vB.Revision)

	// 2. Crash-safe, out-of-order sub-second burst without extra cookies, timers,
	// timeout padding, or unthrottled writes to sessions/<sid>.enc:
	// Hit 1 on A at t=2.0s commits session (rev 2); Hit 2a at t=2.1s and Hit 2b
	// at t=2.7s each write an immutable reverse-timestamped idle record (zero
	// overwrites to sessions/<sid>.enc!). Even if 2.1s completes last and A is
	// killed immediately, Replica B at t=7.4s (>5s since 2.0s and 2.1s, <5s since
	// 2.7s) reads the maximum durable activity (2.7s), allows, and commits 7.4s.
	hOOO := session.NewHandle("idp")
	hOOO.UserId = "ooo-case"
	tc0 := time.Now().UTC()
	sOOO := session.Create(hOOO.IdentityProviderId, hOOO.Id, hOOO.UserId, tc0, time.Hour)
	require.NoError(t, replicaA.Save(ctx, hOOO, &SessionView{
		Session:        sOOO,
		User:           &user.User{Id: "ooo-case"},
		LastAccessedAt: tc0,
	}))
	vBInit, err := replicaB.Get(ctx, hOOO)
	require.NoError(t, err)

	// Hit 1 on A at +2.0s -> synchronous session commit (rev 2).
	vA1, err := replicaA.Get(ctx, hOOO)
	require.NoError(t, err)
	t1 := tc0.Add(2 * time.Second)
	vA1, err = replicaA.EnforceStrictIdle(ctx, vA1, idleT, t1)
	require.NoError(t, err)
	require.Equal(t, uint64(2), vA1.Revision)

	// Hit 2b at +2.7s written FIRST, Hit 2a at +2.1s written SECOND (out of order):
	// Neither writes sessions/<sid>.enc (rev stays 2), and maximum (2.7s) sorts first!
	t27 := tc0.Add(2700 * time.Millisecond)
	t21 := tc0.Add(2100 * time.Millisecond)
	vA27, err := replicaA.EnforceStrictIdle(ctx, vA1, idleT, t27)
	require.NoError(t, err)
	require.Equal(t, uint64(2), vA27.Revision)
	vA21, err := replicaA.EnforceStrictIdle(ctx, vA1, idleT, t21)
	require.NoError(t, err)
	require.Equal(t, uint64(2), vA21.Revision)

	// Verify session object itself was NOT overwritten during the sub-second burst.
	obj, err := db.Get(ctx, SessionObjectKey(hOOO.Id))
	require.NoError(t, err)
	var doc sessionDocument
	require.NoError(t, json.Unmarshal(obj.Data, &doc))
	require.Equal(t, uint64(2), doc.Revision)
	require.True(t, doc.LastAccessedAt.Equal(t1))

	// Genuinely idle past 2.7s + 5.0s = 7.7s MUST still expire (zero timeout padding!).
	_, err = replicaB.EnforceStrictIdle(ctx, vBInit, idleT, t27.Add(idleT+50*time.Millisecond))
	require.ErrorIs(t, err, ErrSessionExpired)

	// Hit 3 on Replica B at 7.4s (>5s since 2.0s & 2.1s, 4.7s < 5s since 2.7s) -> succeeds
	// without synchronous request-path pruning; background SweepExpiredIdle cleans up markers.
	t3 := tc0.Add(7400 * time.Millisecond)
	vB3, err := replicaB.EnforceStrictIdle(ctx, vBInit, idleT, t3)
	require.NoError(t, err, "Replica B at 7.4s must preserve 2.7s activity even when 2.1s finished last and A crashed")
	require.Equal(t, uint64(3), vB3.Revision)

	sweptOOO, err := replicaB.SweepExpiredIdle(ctx, t27.Add(idleT+time.Millisecond), 1200*time.Millisecond)
	require.NoError(t, err)
	require.Positive(t, sweptOOO)
	remainingIdle, err := db.List(ctx, replicaB.idleActivityPrefix(hOOO.Id), "", 0)
	require.NoError(t, err)
	require.Empty(t, remainingIdle, "background sweep must remove all idle markers once expired/superseded")

	// Sub-200ms crash continuity: 2.000s commits session, 2.160s (<200ms later) MUST NOT be skipped!
	// After Replica A crashes, Replica B at 7.080s (>5s since 2.0s, <5s since 2.160s) MUST allow,
	// while 7.161s (>5s since 2.160s) MUST expire (zero timeout padding).
	hSub := session.NewHandle("idp")
	hSub.UserId = "sub200"
	sSub := session.Create(hSub.IdentityProviderId, hSub.Id, hSub.UserId, tc0, time.Hour)
	require.NoError(t, replicaA.Save(ctx, hSub, &SessionView{Session: sSub, User: &user.User{Id: "sub200"}, LastAccessedAt: tc0}))
	vSubA, err := replicaA.Get(ctx, hSub)
	require.NoError(t, err)
	vSubA, err = replicaA.EnforceStrictIdle(ctx, vSubA, idleT, tc0.Add(2*time.Second))
	require.NoError(t, err)
	_, err = replicaA.EnforceStrictIdle(ctx, vSubA, idleT, tc0.Add(2160*time.Millisecond))
	require.NoError(t, err)
	vSubB, err := replicaB.Get(ctx, hSub)
	require.NoError(t, err)
	_, err = replicaB.EnforceStrictIdle(ctx, vSubB, idleT, tc0.Add(7161*time.Millisecond))
	require.ErrorIs(t, err, ErrSessionExpired, "7.161s (>5s past 2.160s) must expire with zero padding")
	vSubBAllowed, err := replicaB.EnforceStrictIdle(ctx, vSubB, idleT, tc0.Add(7080*time.Millisecond))
	require.NoError(t, err, "7.080s (<5s past 2.160s) must allow after Replica A crash")
	require.Equal(t, uint64(3), vSubBAllowed.Revision)

	// Separate session where ONLY 2.1s happened (no 2.7s) MUST expire at 7.4s!
	hOnly21 := session.NewHandle("idp")
	hOnly21.UserId = "only21"
	sOnly21 := session.Create(hOnly21.IdentityProviderId, hOnly21.Id, hOnly21.UserId, tc0, time.Hour)
	require.NoError(t, replicaA.Save(ctx, hOnly21, &SessionView{Session: sOnly21, User: &user.User{Id: "only21"}, LastAccessedAt: tc0}))
	vOnly21, err := replicaA.Get(ctx, hOnly21)
	require.NoError(t, err)
	vOnly21, err = replicaA.EnforceStrictIdle(ctx, vOnly21, idleT, t1)
	require.NoError(t, err)
	_, err = replicaA.EnforceStrictIdle(ctx, vOnly21, idleT, t21)
	require.NoError(t, err)
	vBOnly21, err := replicaB.Get(ctx, hOnly21)
	require.NoError(t, err)
	_, err = replicaB.EnforceStrictIdle(ctx, vBOnly21, idleT, t3)
	require.ErrorIs(t, err, ErrSessionExpired, "when only 2.1s occurred, 7.4s (>5s later) must expire")

	// 3. Genuinely idle past T returns ErrSessionExpired (not ErrSessionRevoked).
	_, err = replicaB.EnforceStrictIdle(ctx, vB, idleT, t0.Add(12*time.Second))
	require.ErrorIs(t, err, ErrSessionExpired)

	// 4. Natural absolute expiry returns ErrSessionExpired.
	hAbs := session.NewHandle("idp")
	hAbs.UserId = "alice"
	sAbs := session.Create(hAbs.IdentityProviderId, hAbs.Id, hAbs.UserId, time.Now().Add(-2*time.Minute), time.Minute)
	require.NoError(t, replicaA.Save(ctx, hAbs, &SessionView{Session: sAbs, User: &user.User{Id: "alice"}}))
	_, err = replicaA.Get(ctx, hAbs)
	require.ErrorIs(t, err, ErrSessionExpired)
}

func TestSessionCache_SweepExpiredIdle_AbandonedTab(t *testing.T) {
	ctx := t.Context()
	rawDB, err := OpenSQLite("memory://")
	require.NoError(t, err)
	t.Cleanup(func() { _ = rawDB.Close() })
	cs := NewCountingStore(rawDB)

	rev := NewRevocationList(cs, time.Second, time.Minute, false)
	require.NoError(t, rev.Bootstrap(ctx))
	cache, err := NewSessionCache(ctx, rev)
	require.NoError(t, err)

	const idleT = 5 * time.Second
	t0 := time.Now().UTC().Truncate(time.Millisecond)
	h := session.NewHandle("idp")
	h.UserId = "abandoned"
	s := session.Create(h.IdentityProviderId, h.Id, h.UserId, t0, 12*time.Second)
	require.NoError(t, cache.Save(ctx, h, &SessionView{
		Session:        s,
		User:           &user.User{Id: "abandoned", Email: "abandoned@example.test"},
		LastAccessedAt: t0,
	}))
	v, err := cache.Get(ctx, h)
	require.NoError(t, err)

	// Simulate sub-window burst activity, then user closes tab and never returns.
	_, err = cache.EnforceStrictIdle(ctx, v, idleT, t0.Add(300*time.Millisecond))
	require.NoError(t, err)
	_, err = cache.EnforceStrictIdle(ctx, v, idleT, t0.Add(600*time.Millisecond))
	require.NoError(t, err)

	before, err := rawDB.List(ctx, cache.idleEpochPrefix(), "", 0)
	require.NoError(t, err)
	require.NotEmpty(t, before, "burst must create idle markers")
	require.LessOrEqual(t, len(before), idleRemoteRingSlots, "fixed-slot ring must bound objects per replica")

	// Before idleT elapses, sweep skips active fixed-slot markers with 0 Get calls.
	cs.Reset()
	sweptEarly, err := cache.SweepExpiredIdle(ctx, t0.Add(4*time.Second), 1200*time.Millisecond)
	require.NoError(t, err)
	require.Equal(t, 0, sweptEarly)
	cs.mu.Lock()
	getsEarly := cs.Gets
	cs.mu.Unlock()
	require.Equal(t, 0, getsEarly, "active fixed-slot markers must be skipped without Get calls")
	mid, err := rawDB.List(ctx, cache.idleEpochPrefix(), "", 0)
	require.NoError(t, err)
	require.Len(t, mid, len(before), "active markers must be preserved before idleT elapses")

	// At exact boundary of newest marker (t0+600ms+5s), strict > semantics must still preserve it.
	_, err = cache.SweepExpiredIdle(ctx, t0.Add(600*time.Millisecond+idleT), 1200*time.Millisecond)
	require.NoError(t, err)
	boundary, err := rawDB.List(ctx, cache.idleEpochPrefix(), "", 0)
	require.NoError(t, err)
	require.NotEmpty(t, boundary, "newest marker at exact boundary must be preserved")

	// Once idleT passes (with zero follow-up user requests), sweep removes all remaining abandoned markers.
	swept, err := cache.SweepExpiredIdle(ctx, t0.Add(6*time.Second), 1200*time.Millisecond)
	require.NoError(t, err)
	require.Equal(t, len(boundary), swept)

	after, err := rawDB.List(ctx, cache.idleEpochPrefix(), "", 0)
	require.NoError(t, err)
	require.Empty(t, after, "all abandoned idle markers must be swept without any follow-up fetch")

	// After absolute session expiry (12s), SweepExpired also reclaims sessionDocument from SQLite.
	sweptSess, err := SweepExpired(ctx, rawDB, "sessions/", t0.Add(13*time.Second), 24*time.Hour)
	require.NoError(t, err)
	require.Equal(t, 1, sweptSess)
	remSess, err := rawDB.List(ctx, "sessions/", "", 0)
	require.NoError(t, err)
	require.Empty(t, remSess)
}

type ambiguousOnceStore struct {
	Store
	failCreate bool
}

func (s *ambiguousOnceStore) PutIfNoneMatch(ctx context.Context, key string, data []byte) (string, error) {
	if s.failCreate && strings.HasPrefix(key, "sessions/") {
		s.failCreate = false
		return "", ErrAmbiguous
	}
	return s.Store.PutIfNoneMatch(ctx, key, data)
}

func TestSessionCache_SaveAmbiguousCreateRetry(t *testing.T) {
	ctx := t.Context()
	rawDB, err := OpenSQLite("memory://")
	require.NoError(t, err)
	t.Cleanup(func() { _ = rawDB.Close() })

	amb := &ambiguousOnceStore{Store: rawDB, failCreate: true}
	rev := NewRevocationList(amb, time.Second, time.Minute, false)
	require.NoError(t, rev.Bootstrap(ctx))
	cache, err := NewSessionCache(ctx, rev)
	require.NoError(t, err)

	h := session.NewHandle("idp")
	h.UserId = "retry-user"
	s := session.Create(h.IdentityProviderId, h.Id, h.UserId, time.Now(), time.Hour)
	require.NoError(t, cache.Save(ctx, h, &SessionView{
		Session: s,
		User:    &user.User{Id: "retry-user", Email: "retry@example.test"},
	}))
	got, err := cache.Get(ctx, h)
	require.NoError(t, err)
	require.Equal(t, "retry@example.test", got.User.GetEmail())
}

// ambiguousDropOnceStore drops one PutIfMatch on an idle/ key and returns
// ErrAmbiguous without committing, modeling an unclear write that did not land.
type ambiguousDropOnceStore struct {
	Store
	dropIdlePut atomic.Bool
	injected    atomic.Bool
}

func (s *ambiguousDropOnceStore) PutIfMatch(ctx context.Context, key, expectedVersion string, data []byte) (string, error) {
	if strings.HasPrefix(key, "idle/") && s.dropIdlePut.CompareAndSwap(true, false) {
		s.injected.Store(true)
		return "", ErrAmbiguous
	}
	return s.Store.PutIfMatch(ctx, key, expectedVersion, data)
}

// TestSessionCache_A15_RecordIdleActivity_AmbiguousWriteVerifiesContent covers
// A15: when an idle slot write returns ErrAmbiguous and did NOT land (the slot
// still holds the older timestamp), recordIdleActivity must verify content and
// retry so the newer activity is durably persisted rather than silently lost.
func TestSessionCache_A15_RecordIdleActivity_AmbiguousWriteVerifiesContent(t *testing.T) {
	ctx := t.Context()
	rawDB, err := OpenSQLite("memory://")
	require.NoError(t, err)
	t.Cleanup(func() { _ = rawDB.Close() })

	dropper := &ambiguousDropOnceStore{Store: rawDB}
	// isLocal=true uses a single slot so the second write reuses slot-00 via
	// PutIfMatch while the slot still holds the older t1 timestamp.
	rev := NewRevocationList(dropper, time.Second, time.Minute, true)
	require.NoError(t, rev.Bootstrap(ctx))
	cacheA, err := NewSessionCache(ctx, rev)
	require.NoError(t, err)
	cacheA.isLocal = true
	cacheB, err := NewSessionCache(ctx, rev)
	require.NoError(t, err)

	t0 := time.Now().UTC().Add(-10 * time.Second)
	h := session.NewHandle("idp")
	h.UserId = "a15-user"
	s := session.Create(h.IdentityProviderId, h.Id, h.UserId, t0, time.Hour)
	v := &SessionView{
		Session:        s,
		User:           &user.User{Id: "a15-user"},
		LastAccessedAt: t0,
	}
	require.NoError(t, cacheA.Save(ctx, h, v))

	// First sub-window activity at t1 = t0 + 200ms (< 1.2s writeInterval) commits slot-*-00.enc via PutIfNoneMatch.
	t1 := t0.Add(200 * time.Millisecond)
	v1, err := cacheA.EnforceStrictIdle(ctx, v, 5*time.Second, t1)
	require.NoError(t, err)

	// Second sub-window activity at t2 = t0 + 800ms (< 1.2s writeInterval) reuses slot-*-00.enc via PutIfMatch:
	// inject ErrAmbiguous without committing so the slot still holds t1!
	dropper.dropIdlePut.Store(true)
	t2 := t0.Add(800 * time.Millisecond)
	_, err = cacheA.EnforceStrictIdle(ctx, v1, 5*time.Second, t2)
	require.NoError(t, err)
	require.True(t, dropper.injected.Load(), "test must actually inject ErrAmbiguous on PutIfMatch")

	// Cold replica B checks at t3 = t0 + 5.5s (5.3s after t1 > 5s, 4.7s after t2 < 5s).
	// If t2 was silently lost on ErrAmbiguous, B will wrongly expire the session!
	vB, err := cacheB.Get(ctx, h)
	require.NoError(t, err)
	t3 := t0.Add(5500 * time.Millisecond)
	_, err = cacheB.EnforceStrictIdle(ctx, vB, 5*time.Second, t3)
	require.NoError(t, err, "activity at t2 must be durably persisted after ambiguous write did not land")
}
