package statecas

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
)

// rateLimitedObjectStore simulates GCS/R2's 1-write/sec per-object quota across
// ALL keys (revocations, sessions, grants, etc.) and forces isLocal=false.
type rateLimitedObjectStore struct {
	inner    Store
	mu       sync.Mutex
	lastMut  map[string]time.Time
	minGap   time.Duration
	rev429   atomic.Int64
	sess429  atomic.Int64
	other429 atomic.Int64
}

func newRateLimitedObjectStore(inner Store, minGap time.Duration) *rateLimitedObjectStore {
	return &rateLimitedObjectStore{
		inner:   inner,
		lastMut: make(map[string]time.Time),
		minGap:  minGap,
	}
}

func (r *rateLimitedObjectStore) checkLimit(key string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	if prev, ok := r.lastMut[key]; ok && now.Sub(prev) < r.minGap {
		switch {
		case strings.HasPrefix(key, "revocations/"):
			r.rev429.Add(1)
		case strings.HasPrefix(key, "sessions/"):
			r.sess429.Add(1)
		default:
			r.other429.Add(1)
		}
		return fmt.Errorf("HTTP 429 Too Many Requests: per-object write limit on %s (%v since last write)", key, now.Sub(prev))
	}
	r.lastMut[key] = now
	return nil
}

func (r *rateLimitedObjectStore) Get(ctx context.Context, key string) (*Object, error) {
	return r.inner.Get(ctx, key)
}

func (r *rateLimitedObjectStore) Head(ctx context.Context, key string) (string, time.Time, error) {
	return r.inner.Head(ctx, key)
}

func (r *rateLimitedObjectStore) PutIfNoneMatch(ctx context.Context, key string, data []byte) (string, error) {
	if err := r.checkLimit(key); err != nil {
		return "", err
	}
	return r.inner.PutIfNoneMatch(ctx, key, data)
}

func (r *rateLimitedObjectStore) PutIfMatch(ctx context.Context, key string, expectedVersion string, data []byte) (string, error) {
	if err := r.checkLimit(key); err != nil {
		return "", err
	}
	return r.inner.PutIfMatch(ctx, key, expectedVersion, data)
}

func (r *rateLimitedObjectStore) DeleteIfMatch(ctx context.Context, key string, expectedVersion string) error {
	if err := r.checkLimit(key); err != nil {
		return err
	}
	return r.inner.DeleteIfMatch(ctx, key, expectedVersion)
}

func (r *rateLimitedObjectStore) List(ctx context.Context, prefix, startAfter string, limit int) ([]ListEntry, error) {
	return r.inner.List(ctx, prefix, startAfter, limit)
}

func (r *rateLimitedObjectStore) Close() error {
	return r.inner.Close()
}

func TestSignOutContention_ManyUsers_RateLimitedStore(t *testing.T) {
	ctx := t.Context()
	raw, err := OpenSQLite("memory://")
	require.NoError(t, err)
	defer func() { _ = raw.Close() }()

	// Enforce 1 write/sec per object across revocations, sessions, and all other keys.
	// Using a non-SQLiteStore wrapper ensures IsLocalStore(store) == false (HA mode).
	store := newRateLimitedObjectStore(raw, time.Second)

	// Default production settings: 1 shard, 5s sync interval, 30s max staleness.
	const (
		defaultSyncInterval = 5 * time.Second
		defaultMaxStaleness = 30 * time.Second
		defaultShards       = 1
	)
	revs := make([]*RevocationList, 3)
	caches := make([]*SessionCache, 3)
	for i := range 3 {
		revs[i] = NewShardedRevocationList(store, defaultShards, defaultSyncInterval, defaultMaxStaleness, true)
		if i == 0 {
			require.NoError(t, revs[i].Bootstrap(ctx))
		} else {
			_, err = revs[i].SyncOnce(ctx)
			require.NoError(t, err)
		}
		caches[i], err = NewSessionCache(ctx, revs[i])
		require.NoError(t, err)
		require.False(t, caches[i].IsLocal(), "test must exercise HA (non-local) mode")
	}

	const numUsers = 12
	handles := make([]*session.Handle, numUsers)
	now := time.Now().UTC()
	for i := range numUsers {
		sid := fmt.Sprintf("sess-user-%02d", i)
		uid := fmt.Sprintf("user-%02d", i)
		h := &session.Handle{Id: sid, UserId: uid, IdentityProviderId: "idp-1"}
		s := session.New("idp-1", sid)
		s.UserId = uid
		s.IssuedAt = timestamppb.New(now)
		s.AccessedAt = timestamppb.New(now)
		s.ExpiresAt = timestamppb.New(now.Add(time.Hour))
		u := &user.User{Id: uid, Email: uid + "@example.test"}
		require.NoError(t, caches[i%3].Save(ctx, h, &SessionView{Session: s, User: u}))
		handles[i] = h
		// Warm all 3 replicas before sign-out.
		for rep := range 3 {
			_, gerr := caches[rep].Get(ctx, h)
			require.NoError(t, gerr)
		}
	}
	// Space past initial session creation so each distinct session key is eligible
	// for its own 1-write/sec tombstone without artificial creation-vs-logout overlap.
	time.Sleep(1050 * time.Millisecond)

	var (
		failedSignOuts atomic.Int64
		latMu          sync.Mutex
		latencies      []time.Duration
		wg             sync.WaitGroup
	)
	signOutStart := time.Now()
	for i := range numUsers {
		wg.Go(func() {
			rep := i % 3
			t0 := time.Now()
			_, rerr := caches[rep].Revoke(ctx, handles[i])
			d := time.Since(t0)
			if rerr != nil {
				failedSignOuts.Add(1)
			}
			latMu.Lock()
			latencies = append(latencies, d)
			latMu.Unlock()
		})
	}
	wg.Wait()
	totalElapsed := time.Since(signOutStart)

	slices.Sort(latencies)
	p50 := latencies[len(latencies)/2]
	p95 := latencies[(len(latencies)*95)/100]
	maxLat := latencies[len(latencies)-1]

	// Check how another warm replica behaves immediately after sign-out commit (no shortened poll).
	otherAllowedAfterCommit := 0
	var lastAllowedAt time.Duration
	for i := range numUsers {
		otherRep := (i + 1) % 3
		_, gerr := caches[otherRep].Get(ctx, handles[i])
		if gerr == nil {
			otherAllowedAfterCommit++
			lastAllowedAt = time.Since(signOutStart)
		} else if !errors.Is(gerr, ErrSessionRevoked) {
			t.Logf("unexpected get error for user %d on replica %d: %v", i, otherRep, gerr)
		}
	}

	rev429 := store.rev429.Load()
	sess429 := store.sess429.Load()
	other429 := store.other429.Load()
	t.Logf(
		"CONCURRENT_SIGNOUT_SUMMARY users=%d replicas=3 sync_interval=%v max_staleness=%v shards=%d "+
			"failed_signouts=%d total_429s=%d (revocations=%d sessions=%d other=%d) "+
			"latency_p50=%v latency_p95=%v latency_max=%v batch_elapsed=%v "+
			"warm_other_replica_allowed_immediately=%d/%d last_allowed_after_start=%v",
		numUsers, defaultSyncInterval, defaultMaxStaleness, defaultShards,
		failedSignOuts.Load(), rev429+sess429+other429, rev429, sess429, other429,
		p50, p95, maxLat, totalElapsed,
		otherAllowedAfterCommit, numUsers, lastAllowedAt,
	)

	require.Zero(t, failedSignOuts.Load(), "concurrent sign-outs must not fail")
	require.Zero(t, rev429+sess429+other429, "concurrent distinct-user sign-outs must trigger 0 per-object 429s (revocations=%d, sessions=%d)", rev429, sess429)
}
