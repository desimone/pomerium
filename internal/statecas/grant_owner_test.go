package statecas

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// strictFakeIDP models an RFC 9700 / Okta-grace-0 authorization server that
// rotates refresh tokens on every exchange and revokes the entire grant family
// on any reuse of a previously consumed refresh token.
type strictFakeIDP struct {
	mu           sync.Mutex
	grants       map[string]*fakeIDPGrant
	wireCalls    atomic.Int64
	reuseEvents  atomic.Int64
	exchangeHook func(ctx context.Context, key GrantKey, rt string) (*TokenExchangeResult, error)
}

type fakeIDPGrant struct {
	activeRT string
	usedRTs  map[string]bool
	revoked  bool
	gen      int
}

func newStrictFakeIDP() *strictFakeIDP {
	return &strictFakeIDP{grants: map[string]*fakeIDPGrant{}}
}

func (f *strictFakeIDP) Register(key GrantKey, initialRT string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.grants[key.ID()] = &fakeIDPGrant{
		activeRT: initialRT,
		usedRTs:  map[string]bool{},
		gen:      1,
	}
}

func (f *strictFakeIDP) IsRevoked(key GrantKey) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	g := f.grants[key.ID()]
	return g != nil && g.revoked
}

func (f *strictFakeIDP) Exchange(ctx context.Context, key GrantKey, rt string) (*TokenExchangeResult, error) {
	f.wireCalls.Add(1)
	if f.exchangeHook != nil {
		if res, err := f.exchangeHook(ctx, key, rt); res != nil || err != nil {
			return res, err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	g, ok := f.grants[key.ID()]
	if !ok {
		return nil, &ExchangeError{Outcome: OutcomeRefused, Err: errors.New("unknown grant")}
	}
	if g.revoked {
		return nil, &ExchangeError{Outcome: OutcomeRefused, Err: errors.New("grant family already revoked")}
	}
	if g.usedRTs[rt] {
		f.reuseEvents.Add(1)
		g.revoked = true
		g.activeRT = ""
		return nil, &ExchangeError{Outcome: OutcomeRefused, Err: errors.New("refresh token reuse detected: family revoked")}
	}
	if rt != g.activeRT {
		return nil, &ExchangeError{Outcome: OutcomeRefused, Err: fmt.Errorf("invalid refresh token %q", rt)}
	}
	g.usedRTs[rt] = true
	g.gen++
	g.activeRT = fmt.Sprintf("rt-%s-gen-%d", key.ID()[:6], g.gen)
	return &TokenExchangeResult{
		AccessToken:  fmt.Sprintf("at-%s-gen-%d", key.ID()[:6], g.gen),
		RefreshToken: g.activeRT,
		ExpiresIn:    time.Hour,
	}, nil
}

// faultStore wraps a Store to inject lost acknowledgments (commit succeeds at
// backend, client receives ErrAmbiguous), aborted writes, and partition errors.
type faultStore struct {
	inner            Store
	dropNextPutMatch atomic.Bool
	failNextPutMatch atomic.Bool
	failAllPutMatch  atomic.Bool
	dropNextCreate   atomic.Bool
	partitioned      atomic.Bool
}

func (f *faultStore) Get(ctx context.Context, key string) (*Object, error) {
	if f.partitioned.Load() {
		return nil, errors.New("network partition: storage unreachable")
	}
	return f.inner.Get(ctx, key)
}

func (f *faultStore) Head(ctx context.Context, key string) (string, time.Time, error) {
	if f.partitioned.Load() {
		return "", time.Time{}, errors.New("network partition: storage unreachable")
	}
	return f.inner.Head(ctx, key)
}

func (f *faultStore) PutIfNoneMatch(ctx context.Context, key string, data []byte) (string, error) {
	if f.partitioned.Load() {
		return "", errors.New("network partition: storage unreachable")
	}
	ver, err := f.inner.PutIfNoneMatch(ctx, key, data)
	if err == nil && f.dropNextCreate.CompareAndSwap(true, false) {
		return "", fmt.Errorf("%w: simulated lost create ack", ErrAmbiguous)
	}
	return ver, err
}

func (f *faultStore) PutIfMatch(ctx context.Context, key, expectedVersion string, data []byte) (string, error) {
	if f.partitioned.Load() {
		return "", errors.New("network partition: storage unreachable")
	}
	if f.failAllPutMatch.Load() || f.failNextPutMatch.CompareAndSwap(true, false) {
		return "", errors.New("SIGKILL after IdP consumed RT0 and before saving RT1")
	}
	ver, err := f.inner.PutIfMatch(ctx, key, expectedVersion, data)
	if err == nil && f.dropNextPutMatch.CompareAndSwap(true, false) {
		return "", fmt.Errorf("%w: simulated lost CAS ack", ErrAmbiguous)
	}
	return ver, err
}

func (f *faultStore) DeleteIfMatch(ctx context.Context, key, expectedVersion string) error {
	if f.partitioned.Load() {
		return errors.New("network partition: storage unreachable")
	}
	return f.inner.DeleteIfMatch(ctx, key, expectedVersion)
}

func (f *faultStore) List(ctx context.Context, prefix, startAfter string, limit int) ([]ListEntry, error) {
	if f.partitioned.Load() {
		return nil, errors.New("network partition: storage unreachable")
	}
	return f.inner.List(ctx, prefix, startAfter, limit)
}

func (f *faultStore) Close() error { return f.inner.Close() }

func openTestLocalStore(t *testing.T, dsn string, encrypted bool) Store {
	t.Helper()
	var key []byte
	if encrypted {
		key = make([]byte, 32)
		_, err := rand.Read(key)
		require.NoError(t, err)
	}
	var (
		st  Store
		err error
	)
	if dsn == "memory://" {
		st, err = OpenSQLite("memory://")
		require.NoError(t, err)
		if encrypted {
			ring, rerr := NewKeyRing("", key, nil)
			require.NoError(t, rerr)
			st = WrapEncrypted(st, ring)
		}
	} else {
		st, err = Open(t.Context(), dsn, OpenOptions{EncryptionKey: key})
		require.NoError(t, err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestLocalStores_PreflightAndPersistence(t *testing.T) {
	t.Run("sqlite_wal_preflight_restart_and_perms", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "sqlite-state")
		ss1, err := OpenSQLite("file://" + dir)
		require.NoError(t, err)

		rep, err := RunPreflight(t.Context(), ss1, "test", 32)
		require.NoError(t, err)
		assert.True(t, rep.Passed)
		assert.Equal(t, 1, rep.CreateMaxWinners)
		assert.Equal(t, 1, rep.CASMaxWinners)

		// Verify 0600 permissions on state.db.
		info, err := os.Stat(filepath.Join(dir, "state.db"))
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

		ver, err := ss1.PutIfNoneMatch(t.Context(), "grants/aa/grant-1.json", []byte(`{"gen":1}`))
		require.NoError(t, err)
		assert.NotEmpty(t, ver)

		// Unlike Pebble (which refused a second opener), SQLite WAL allows an
		// overlapping second opener (single-node rolling update) with atomic CAS!
		ss2, err := OpenSQLite("file://" + dir)
		require.NoError(t, err)
		ver2, err := ss2.PutIfMatch(t.Context(), "grants/aa/grant-1.json", ver, []byte(`{"gen":2}`))
		require.NoError(t, err)
		assert.NotEmpty(t, ver2)
		assert.NotEqual(t, ver, ver2)
		require.NoError(t, ss2.Close())
		require.NoError(t, ss1.Close())

		// Reopen after full restart: state and version survive intact.
		ss3, err := OpenSQLite("file://" + dir)
		require.NoError(t, err)
		defer ss3.Close()

		obj, err := ss3.Get(t.Context(), "grants/aa/grant-1.json")
		require.NoError(t, err)
		assert.Equal(t, ver2, obj.Version)
		assert.Equal(t, `{"gen":2}`, string(obj.Data))
	})
}

// TestGrantOwner_100RequestsAcross3Replicas races 100 concurrent requests
// across 3 replicas (representing portal, ext_proc, and MCP consumers) on
// unified SQLite (memory:// & file:// WAL) and proves:
//   - Exactly 1 wire exchange at the strict revoke-on-reuse fake IdP
//   - 0 reuse revocations
//   - 0 double-writes to the same key within 1s (GCS/R2 safe)
func TestGrantOwner_100RequestsAcross3Replicas(t *testing.T) {
	for _, backend := range []string{"sqlite-memory", "sqlite-wal"} {
		t.Run(backend, func(t *testing.T) {
			dsn := "memory://"
			if backend == "sqlite-wal" {
				dsn = "file://" + filepath.Join(t.TempDir(), "state")
			}
			rawStore := openTestLocalStore(t, dsn, true)
			counted := NewCountingStore(rawStore)
			idp := newStrictFakeIDP()
			idp.exchangeHook = func(_ context.Context, _ GrantKey, _ string) (*TokenExchangeResult, error) {
				time.Sleep(35 * time.Millisecond) // realistic IdP RTT
				return nil, nil
			}

			key := GrantKey{ViewerID: "alice", Upstream: "https://okta.example.com", AuthzContext: "mcp:gmail"}
			idp.Register(key, "rt-init")

			replicas := []*GrantOwner{
				NewGrantOwner("replica-portal-1", counted, idp),
				NewGrantOwner("replica-extproc-2", counted, idp),
				NewGrantOwner("replica-mcp-3", counted, idp),
			}
			initial := GrantRecord{Key: key, RefreshToken: "rt-init", IssuedAt: time.Now().UTC()}

			const totalReqs = 100
			start := make(chan struct{})
			var ready, done sync.WaitGroup
			ready.Add(totalReqs)
			done.Add(totalReqs)

			results := make([]GrantRecord, totalReqs)
			errs := make([]error, totalReqs)

			for i := range totalReqs {
				go func(idx int) {
					defer done.Done()
					rep := replicas[idx%len(replicas)]
					ready.Done()
					<-start
					results[idx], errs[idx] = rep.RefreshSession(t.Context(), initial)
				}(i)
			}
			ready.Wait()
			close(start)
			done.Wait()

			for i := range totalReqs {
				require.NoError(t, errs[i], "request %d failed", i)
				assert.Equal(t, uint64(2), results[i].Generation)
				assert.Equal(t, results[0].AccessToken, results[i].AccessToken)
			}
			assert.Equal(t, int64(1), idp.wireCalls.Load(), "must send exactly 1 wire refresh across 100 reqs / 3 replicas")
			assert.Equal(t, int64(0), idp.reuseEvents.Load(), "must trigger 0 reuse revocations")
			assert.False(t, idp.IsRevoked(key))
			assert.Equal(t, 0, counted.SameKeyUnder1Sec, "must not write same key twice within 1s (GCS/R2 limit)")

			t.Logf("backend=%-13s wire_calls=%d gets=%d creates=%d cas=%d conflicts=%d same_key_<1s=%d",
				backend, idp.wireCalls.Load(), counted.Gets, counted.PutIfNoneMatches, counted.PutIfMatches, counted.Conflicts, counted.SameKeyUnder1Sec)
		})
	}
}

// TestGrantOwner_ChaosSuite exercises every failure mode required for release:
//  1. Kill winner BEFORE IdP consumes RT0
//  2. Kill winner AFTER IdP consumes RT0 and BEFORE storage commit
//  3. Lose storage acknowledgment after commit succeeds
//  4. Race logout against in-flight refresh
//  5. Deliver a late response after newer generation / logout
//  6. Transient 503 failure before consumption recovers cleanly
//  7. Separate grant isolation (different viewers, upstreams, authz contexts)
//  8. Supersede revives a revoked or reauth_required grant on fresh login
//  9. ForceRefresh rotates an unexpired token with single-owner semantics
func TestGrantOwner_ChaosSuite(t *testing.T) {
	t.Run("kill_winner_before_idp_consumes_token", func(t *testing.T) {
		st := openTestLocalStore(t, "memory://", false)
		idp := newStrictFakeIDP()
		key := GrantKey{ViewerID: "bob", Upstream: "https://okta.example.com", AuthzContext: "web"}
		idp.Register(key, "rt-1")

		// Inject winner crash right after claiming attempt (before calling IdP)
		// via a test exchanger + aborted PutIfMatch (simulating hard SIGKILL).
		crashBeforeIDP := funcExchanger{fn: func(_ context.Context, _ GrantKey, _ string) (*TokenExchangeResult, error) {
			return nil, errors.New("SIGKILL before IdP call")
		}}
		r1 := NewGrantOwner("replica-1", st, crashBeforeIDP)
		r2 := NewGrantOwner("replica-2", st, idp)
		r1.AttemptTTL = 80 * time.Millisecond
		r2.AttemptTTL = 80 * time.Millisecond
		require.NoError(t, r1.Seed(t.Context(), key, "at-exp", "rt-1", time.Now().Add(-time.Minute)))

		fs1 := &faultStore{inner: st}
		fs1.failNextPutMatch.Store(true)
		r1.Store = fs1
		_, err := r1.GetFreshToken(t.Context(), key)
		require.Error(t, err)
		assert.Equal(t, int64(0), idp.wireCalls.Load())

		// After AttemptTTL expires, r2 cannot prove whether r1 reached the IdP.
		// Conservative policy refuses to replay rt-1 and returns ErrReauthRequired.
		time.Sleep(100 * time.Millisecond)
		_, err = r2.GetFreshToken(t.Context(), key)
		require.ErrorIs(t, err, ErrReauthRequired)
		assert.Equal(t, int64(0), idp.wireCalls.Load(), "must not replay uncertain attempt")
		assert.False(t, idp.IsRevoked(key))
		t.Logf("kill-before-IdP: wire_calls=%d user_err=%q", idp.wireCalls.Load(), err)
	})

	t.Run("kill_winner_after_idp_consumes_token_before_save", func(t *testing.T) {
		raw := openTestLocalStore(t, "memory://", false)
		fs1 := &faultStore{inner: raw}
		idp := newStrictFakeIDP()
		key := GrantKey{ViewerID: "carol", Upstream: "https://okta.example.com", AuthzContext: "mcp:github"}
		idp.Register(key, "rt-1")

		r1 := NewGrantOwner("replica-1", fs1, idp)
		r2 := NewGrantOwner("replica-2", raw, idp)
		r1.AttemptTTL = 80 * time.Millisecond
		r1.WaitTimeout = 120 * time.Millisecond
		r2.AttemptTTL = 80 * time.Millisecond
		r2.PublishGrace = 0
		require.NoError(t, r1.Seed(t.Context(), key, "at-exp", "rt-1", time.Now().Add(-time.Minute)))

		// r1 claims attempt, IdP consumes rt-1 and mints rt-2, then r1 is SIGKILLed before saving.
		fs1.failAllPutMatch.Store(true)
		_, err := r1.GetFreshToken(t.Context(), key)
		require.ErrorContains(t, err, "SIGKILL")
		assert.Equal(t, int64(1), idp.wireCalls.Load())

		// Peer replica waits past AttemptTTL, sees uncheckpointed attempt, refuses to
		// replay consumed rt-1, marks grant ReauthRequired cleanly.
		time.Sleep(180 * time.Millisecond)
		_, err = r2.GetFreshToken(t.Context(), key)
		require.ErrorIs(t, err, ErrReauthRequired)
		assert.Equal(t, int64(1), idp.wireCalls.Load(), "must NEVER replay consumed RT0")
		assert.Equal(t, int64(0), idp.reuseEvents.Load(), "must NOT trigger IdP reuse alarm")
		t.Logf("kill-after-IdP: wire_calls=%d reuse_events=%d user_err=%q", idp.wireCalls.Load(), idp.reuseEvents.Load(), err)
	})

	t.Run("lost_storage_ack_recovers_without_replaying_idp", func(t *testing.T) {
		raw := openTestLocalStore(t, "memory://", false)
		fs := &faultStore{inner: raw}
		idp := newStrictFakeIDP()
		key := GrantKey{ViewerID: "dave", Upstream: "https://okta.example.com", AuthzContext: "mcp:linear"}
		idp.Register(key, "rt-1")

		r1 := NewGrantOwner("replica-1", fs, idp)
		r2 := NewGrantOwner("replica-2", fs, idp)
		require.NoError(t, r1.Seed(t.Context(), key, "at-exp", "rt-1", time.Now().Add(-time.Minute)))

		// Inject lost acknowledgment on the publish PutIfMatch (write succeeds in store,
		// but winner receives ErrAmbiguous).
		fs.dropNextPutMatch.Store(true)

		rec1, err := r1.GetFreshToken(t.Context(), key)
		require.NoError(t, err, "winner must reconcile committed generation after lost ack")
		assert.Equal(t, uint64(2), rec1.Generation)
		assert.Equal(t, int64(1), idp.wireCalls.Load())

		rec2, err := r2.GetFreshToken(t.Context(), key)
		require.NoError(t, err)
		assert.Equal(t, rec1.AccessToken, rec2.AccessToken)
		assert.Equal(t, int64(1), idp.wireCalls.Load(), "peer reads committed result with 0 extra IdP calls")
		t.Logf("lost-ack recovery: gen=%d wire_calls=%d", rec2.Generation, idp.wireCalls.Load())
	})

	t.Run("race_logout_during_inflight_refresh_never_resurrects", func(t *testing.T) {
		st := openTestLocalStore(t, "memory://", false)
		idp := newStrictFakeIDP()
		key := GrantKey{ViewerID: "eve", Upstream: "https://okta.example.com", AuthzContext: "web"}
		idp.Register(key, "rt-1")

		r1 := NewGrantOwner("replica-1", st, idp)
		r2 := NewGrantOwner("replica-2", st, idp)
		initial := GrantRecord{Key: key, RefreshToken: "rt-1", IssuedAt: time.Now().UTC()}

		inIDP := make(chan struct{})
		releaseIDP := make(chan struct{})
		idp.exchangeHook = func(_ context.Context, _ GrantKey, _ string) (*TokenExchangeResult, error) {
			close(inIDP)
			<-releaseIDP
			return nil, nil
		}

		errCh := make(chan error, 1)
		go func() {
			_, err := r1.RefreshSession(t.Context(), initial)
			errCh <- err
		}()
		<-inIDP

		// User logs out on replica-2 while replica-1 is in flight at IdP.
		require.NoError(t, r2.Logout(t.Context(), key, "user signed out"))

		// Replica-1 finishes IdP exchange and attempts conditional publish -> MUST FAIL!
		close(releaseIDP)
		err := <-errCh
		require.ErrorIs(t, err, ErrReauthRequired)

		// Grant remains revoked on all replicas.
		_, err = r2.GetFreshToken(t.Context(), key)
		require.ErrorIs(t, err, ErrReauthRequired)
		t.Logf("race-logout: refresh blocked cleanly with %q", err)
	})

	t.Run("late_response_cannot_overwrite_or_delete_newer_generation", func(t *testing.T) {
		st := openTestLocalStore(t, "memory://", false)
		idp := newStrictFakeIDP()
		key := GrantKey{ViewerID: "frank", Upstream: "https://okta.example.com", AuthzContext: "mcp:gmail"}
		idp.Register(key, "rt-1")

		r1 := NewGrantOwner("replica-1", st, idp)
		r1.NotSentBackoff = 0
		require.NoError(t, r1.Seed(t.Context(), key, "at-exp", "rt-1", time.Now().Add(-time.Minute)))

		// Snapshot gen-1 object version to simulate a slow replica holding a stale
		// pre-refresh version trying to publish a late response or late permanent rejection.
		staleRec, staleVer, err := r1.loadGrant(t.Context(), key.ID())
		require.NoError(t, err)

		// Healthy refresh advances to gen-2.
		fresh, err := r1.GetFreshToken(t.Context(), key)
		require.NoError(t, err)
		require.Equal(t, uint64(2), fresh.Generation)

		// Late stale rejection trying to mark ReauthRequired with staleVer -> fenced!
		lateErr := r1.markReauthRequired(t.Context(), key.ID(), staleRec, staleVer, "late stale invalid_grant")
		require.ErrorIs(t, lateErr, ErrConflict)

		// Current grant is untouched and still gen-2!
		after, _, err := r1.loadGrant(t.Context(), key.ID())
		require.NoError(t, err)
		assert.Equal(t, GrantActive, after.Status)
		assert.Equal(t, fresh.RefreshToken, after.RefreshToken)
		t.Logf("late-response fenced: stale CAS rejected with %v, gen=%d preserved", lateErr, after.Generation)
	})

	t.Run("transient_503_before_consumption_recovers_cleanly", func(t *testing.T) {
		st := openTestLocalStore(t, "memory://", false)
		idp := newStrictFakeIDP()
		key := GrantKey{ViewerID: "grace", Upstream: "https://okta.example.com", AuthzContext: "web"}
		idp.Register(key, "rt-1")

		var failOnce atomic.Bool
		failOnce.Store(true)
		idp.exchangeHook = func(_ context.Context, _ GrantKey, _ string) (*TokenExchangeResult, error) {
			if failOnce.CompareAndSwap(true, false) {
				return nil, &ExchangeError{Outcome: OutcomeNotSent, Err: errors.New("http 429 rate limited before consumption")}
			}
			return nil, nil
		}

		r1 := NewGrantOwner("replica-1", st, idp)
		r1.NotSentBackoff = 0
		require.NoError(t, r1.Seed(t.Context(), key, "at-exp", "rt-1", time.Now().Add(-time.Minute)))

		_, err1 := r1.GetFreshToken(t.Context(), key)
		require.ErrorIs(t, err1, ErrTransientRefresh)

		rec2, err2 := r1.GetFreshToken(t.Context(), key)
		require.NoError(t, err2)
		assert.Equal(t, uint64(2), rec2.Generation)
		t.Logf("recovered cleanly after transient 503: gen=%d wire_calls=%d", rec2.Generation, idp.wireCalls.Load())
	})

	t.Run("supersede_revives_revoked_grant_and_force_refresh_rotates_active_grant", func(t *testing.T) {
		st := openTestLocalStore(t, "memory://", false)
		idp := newStrictFakeIDP()
		crl1 := NewRevocationList(st, 20*time.Millisecond, time.Second, false)
		require.NoError(t, crl1.Bootstrap(t.Context()))
		crl2 := NewRevocationList(st, 20*time.Millisecond, time.Second, false)
		_, err := crl1.SyncOnce(t.Context())
		require.NoError(t, err)
		_, err = crl2.SyncOnce(t.Context())
		require.NoError(t, err)

		r1 := NewGrantOwner("replica-1", st, idp)
		r1.Revocations = crl1
		r2 := NewGrantOwner("replica-2", st, idp)
		r2.Revocations = crl2
		key := GrantKey{ViewerID: "alice", Upstream: "https://okta.example.com", AuthzContext: "mcp:linear"}

		idp.Register(key, "rt-login-1")
		_, err = r1.Supersede(t.Context(), key, "at-1", "rt-login-1", time.Now().Add(time.Hour), time.Now().Add(24*time.Hour))
		require.NoError(t, err)

		// ForceRefresh rotates an unexpired token with single-owner semantics.
		refreshed, err := r2.ForceRefresh(t.Context(), key)
		require.NoError(t, err)
		assert.Equal(t, uint64(2), refreshed.Generation)
		assert.Equal(t, int64(1), idp.wireCalls.Load())

		// Logout tombstones generation 2 and publishes to CRL; once r2 syncs CRL,
		// r2 immediately rejects the warm gen-2 cache entry.
		require.NoError(t, r1.Logout(t.Context(), key, "disconnect"))
		_, err = crl2.SyncOnce(t.Context())
		require.NoError(t, err)
		_, err = r2.GetFreshToken(t.Context(), key)
		require.ErrorIs(t, err, ErrReauthRequired)

		// Interactive reconnect calls Supersede -> Generation=3, GrantActive,
		// NOT blocked by the generation-2 revocation entry!
		idp.Register(key, "rt-login-2")
		revived, err := r2.Supersede(t.Context(), key, "at-fresh", "rt-login-2", time.Now().Add(time.Hour), time.Now().Add(24*time.Hour))
		require.NoError(t, err)
		assert.Equal(t, GrantActive, revived.Status)
		assert.Equal(t, uint64(3), revived.Generation)

		got, err := r1.GetFreshToken(t.Context(), key)
		require.NoError(t, err)
		assert.Equal(t, "at-fresh", got.AccessToken)
		assert.Equal(t, uint64(3), got.Generation)
	})

	t.Run("separate_grants_for_viewer_upstream_and_authz_context", func(t *testing.T) {
		st := openTestLocalStore(t, "memory://", false)
		idp := newStrictFakeIDP()
		r1 := NewGrantOwner("replica-1", st, idp)

		k1 := GrantKey{ViewerID: "alice", Upstream: "https://google.example", AuthzContext: "mcp:gmail:readonly"}
		k2 := GrantKey{ViewerID: "bob", Upstream: "https://google.example", AuthzContext: "mcp:gmail:readonly"}
		k3 := GrantKey{ViewerID: "alice", Upstream: "https://github.example", AuthzContext: "mcp:gmail:readonly"}
		k4 := GrantKey{ViewerID: "alice", Upstream: "https://google.example", AuthzContext: "mcp:gmail:send"}

		all := []GrantKey{k1, k2, k3, k4}
		ids := map[string]bool{}
		for i, k := range all {
			assert.False(t, ids[k.ID()], "grant IDs must be distinct")
			ids[k.ID()] = true
			idp.Register(k, fmt.Sprintf("rt-%d", i))
			require.NoError(t, r1.Seed(t.Context(), k, "at-exp", fmt.Sprintf("rt-%d", i), time.Now().Add(-time.Minute)))
		}

		// Logging out alice's readonly gmail grant must NOT affect bob, github, or gmail:send.
		require.NoError(t, r1.Logout(t.Context(), k1, "disconnect readonly"))
		_, err := r1.GetFreshToken(t.Context(), k1)
		require.ErrorIs(t, err, ErrReauthRequired)

		for _, k := range []GrantKey{k2, k3, k4} {
			rec, err := r1.GetFreshToken(t.Context(), k)
			require.NoError(t, err)
			assert.Equal(t, uint64(2), rec.Generation)
		}
	})
}

// TestLiveBlob_RealPomeriumClientPath runs startup preflight, encrypted
// statecas.Open round-trip, and the 100-request 3-replica single-owner rotation
// race through Pomerium's real providers.OpenBucket path for s3://, gs://, or azblob://.
func TestLiveBlob_RealPomeriumClientPath(t *testing.T) {
	prefix := "spike-" + randomHex(4)
	uri, label, expectFail, bs := openLiveBlobForTest(t, prefix)

	rep, pErr := RunPreflight(t.Context(), bs, "preflight", 32)
	t.Logf("LIVE BLOB [%s] preflight: passed=%v create_winners=%d cas_winners=%d err=%v",
		label, rep.Passed, rep.CreateMaxWinners, rep.CASMaxWinners, pErr)

	if expectFail {
		require.Error(t, pErr, "expected preflight to reject broken store %s", label)
		require.False(t, rep.Passed)
		assert.True(t, rep.CreateMaxWinners > 1 || rep.CASMaxWinners > 1 || strings.Contains(pErr.Error(), "S11_delete_if_match"),
			"expected preflight failure from concurrent CAS violation or S11_delete_if_match for %s (got create=%d cas=%d err=%v)",
			label, rep.CreateMaxWinners, rep.CASMaxWinners, pErr)
		return
	}
	require.NoError(t, pErr)
	require.True(t, rep.Passed)

	// Exercise the exact production statecas.Open path (providers.OpenBucket +
	// AEAD encryptedStore + startup RunPreflight + Head/List/DeleteIfMatch).
	encKey := make([]byte, 32)
	for i := range encKey {
		encKey[i] = byte(i + 1)
	}
	encStore, err := Open(t.Context(), uri, OpenOptions{
		Prefix:        prefix + "-open",
		EncryptionKey: encKey,
	})
	require.NoError(t, err)
	defer encStore.Close()
	v1, err := encStore.PutIfNoneMatch(t.Context(), "open/probe", []byte("secret-v1"))
	require.NoError(t, err)
	obj, err := encStore.Get(t.Context(), "open/probe")
	require.NoError(t, err)
	assert.Equal(t, []byte("secret-v1"), obj.Data)
	hVer, _, err := encStore.Head(t.Context(), "open/probe")
	require.NoError(t, err)
	assert.Equal(t, v1, hVer)
	entries, err := encStore.List(t.Context(), "open/", "", 10)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "open/probe", entries[0].Key)
	assert.Equal(t, v1, entries[0].Version)
	v2, err := encStore.PutIfMatch(t.Context(), "open/probe", entries[0].Version, []byte("secret-v2"))
	require.NoError(t, err)
	obj2, err := encStore.Get(t.Context(), "open/probe")
	require.NoError(t, err)
	assert.Equal(t, []byte("secret-v2"), obj2.Data)
	assert.Equal(t, v2, obj2.Version)
	hVer2, _, err := encStore.Head(t.Context(), "open/probe")
	require.NoError(t, err)
	assert.Equal(t, v2, hVer2)
	require.NoError(t, encStore.DeleteIfMatch(t.Context(), "open/probe", v2))

	// Identical logical plaintext delete-recreate ABA regression via the real
	// encrypted Open store (per-write AEAD nonce guarantees a fresh version even
	// on content-MD5 ETag S3 stores like RustFS/AWS S3).
	v3, err := encStore.PutIfNoneMatch(t.Context(), "open/probe", []byte("secret-v2"))
	require.NoError(t, err)
	require.NotEqual(t, v2, v3, "recreating identical logical plaintext via encrypted Open store must yield a fresh version")
	_, err = encStore.PutIfMatch(t.Context(), "open/probe", v2, []byte("stale-aba-overwrite"))
	require.ErrorIs(t, err, ErrConflict, "stale pre-delete version must fail PutIfMatch after recreate")
	require.ErrorIs(t, encStore.DeleteIfMatch(t.Context(), "open/probe", v2), ErrConflict, "stale pre-delete version must fail DeleteIfMatch after recreate")
	obj3, err := encStore.Get(t.Context(), "open/probe")
	require.NoError(t, err)
	assert.Equal(t, []byte("secret-v2"), obj3.Data)
	assert.Equal(t, v3, obj3.Version)
	require.NoError(t, encStore.DeleteIfMatch(t.Context(), "open/probe", v3))

	// Run the full 100-request, 3-replica single-owner rotation against the LIVE store.
	counted := NewCountingStore(bs)
	idp := newStrictFakeIDP()
	idp.exchangeHook = func(_ context.Context, _ GrantKey, _ string) (*TokenExchangeResult, error) {
		time.Sleep(30 * time.Millisecond)
		return nil, nil
	}
	key := GrantKey{ViewerID: "alice", Upstream: "https://okta.example.com", AuthzContext: "live-blob-" + label}
	idp.Register(key, "rt-live-1")

	replicas := []*GrantOwner{
		NewGrantOwner("pod-a", counted, idp),
		NewGrantOwner("pod-b", counted, idp),
		NewGrantOwner("pod-c", counted, idp),
	}
	initial := GrantRecord{Key: key, RefreshToken: "rt-live-1", IssuedAt: time.Now().UTC()}

	const totalReqs = 100
	start := make(chan struct{})
	var ready, done sync.WaitGroup
	ready.Add(totalReqs)
	done.Add(totalReqs)
	results := make([]GrantRecord, totalReqs)
	errs := make([]error, totalReqs)
	t0 := time.Now()
	for i := range totalReqs {
		go func(idx int) {
			defer done.Done()
			rep := replicas[idx%len(replicas)]
			ready.Done()
			<-start
			results[idx], errs[idx] = rep.RefreshSession(t.Context(), initial)
		}(i)
	}
	ready.Wait()
	close(start)
	done.Wait()
	elapsed := time.Since(t0)

	for i := range totalReqs {
		require.NoError(t, errs[i], "req %d failed", i)
		assert.Equal(t, uint64(2), results[i].Generation)
		assert.Equal(t, results[0].AccessToken, results[i].AccessToken)
	}
	assert.Equal(t, int64(1), idp.wireCalls.Load(), "live blob store must send exactly 1 wire call across 100 reqs / 3 replicas")
	assert.Equal(t, int64(0), idp.reuseEvents.Load())
	assert.Equal(t, 0, counted.SameKeyUnder1Sec)
	t.Logf("LIVE BLOB [%s] 100-req/3-replica: elapsed=%v wire_calls=%d gets=%d creates=%d cas=%d conflicts=%d same_key_<1s=%d",
		label, elapsed.Round(time.Millisecond), idp.wireCalls.Load(),
		counted.Gets, counted.PutIfNoneMatches, counted.PutIfMatches, counted.Conflicts, counted.SameKeyUnder1Sec)
}

// oneWritePerSecStore enforces GCS's documented 1-mutation-per-second-per-object
// limit by returning ErrRateLimited whenever a second mutation hits the same
// key within minInterval of the previous mutation on that key.
type oneWritePerSecStore struct {
	Store
	minInterval time.Duration
	mu          sync.Mutex
	lastWrite   map[string]time.Time
	total429s   atomic.Int64
	c2429s      atomic.Int64
}

func newOneWritePerSecStore(inner Store, minInterval time.Duration) *oneWritePerSecStore {
	return &oneWritePerSecStore{
		Store:       inner,
		minInterval: minInterval,
		lastWrite:   map[string]time.Time{},
	}
}

func (s *oneWritePerSecStore) allowMutation(key string) error {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if prev, ok := s.lastWrite[key]; ok && now.Sub(prev) < s.minInterval {
		s.total429s.Add(1)
		if strings.Contains(key, "/c2-") {
			s.c2429s.Add(1)
		}
		return ErrRateLimited
	}
	return nil
}

func (s *oneWritePerSecStore) recordMutation(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastWrite[key] = time.Now()
}

func (s *oneWritePerSecStore) PutIfNoneMatch(ctx context.Context, key string, data []byte) (string, error) {
	if err := s.allowMutation(key); err != nil {
		return "", err
	}
	ver, err := s.Store.PutIfNoneMatch(ctx, key, data)
	if err == nil {
		s.recordMutation(key)
	}
	return ver, err
}

func (s *oneWritePerSecStore) PutIfMatch(ctx context.Context, key, expectedVersion string, data []byte) (string, error) {
	if err := s.allowMutation(key); err != nil {
		return "", err
	}
	ver, err := s.Store.PutIfMatch(ctx, key, expectedVersion, data)
	if err == nil {
		s.recordMutation(key)
	}
	return ver, err
}

func (s *oneWritePerSecStore) DeleteIfMatch(ctx context.Context, key, expectedVersion string) error {
	if err := s.allowMutation(key); err != nil {
		return err
	}
	err := s.Store.DeleteIfMatch(ctx, key, expectedVersion)
	if err == nil {
		s.recordMutation(key)
	}
	return err
}

func TestRunPreflight_OneWritePerSecondStore(t *testing.T) {
	raw := openTestLocalStore(t, "memory://", false)
	limited := newOneWritePerSecStore(raw, time.Second)

	t0 := time.Now()
	rep, err := RunPreflight(t.Context(), limited, "_preflight", 16)
	elapsed := time.Since(t0)
	require.NoError(t, err)
	require.True(t, rep.Passed)
	assert.Equal(t, 2, rep.Rounds)
	assert.Equal(t, 16, rep.WritersPerRound)
	assert.Equal(t, 2, rep.CreateRoundsPassed)
	assert.Equal(t, 2, rep.CASRoundsPassed)
	assert.Equal(t, 1, rep.CreateMaxWinners)
	assert.Equal(t, 1, rep.CASMaxWinners)
	assert.True(t, rep.DeleteRecreateABASafe)
	for _, name := range []string{
		"S1_create_new", "S2_cas_current", "S3_cas_stale", "S4_create_existing",
		"S6_cas_missing", "S7_cas_deleted", "S9_create_deleted", "S10_delete_recreate_aba",
		"S11_delete_if_match",
	} {
		assert.True(t, rep.Sequential[name], "expected sequential check %s to pass", name)
	}
	t.Logf("one-write/s preflight (16x2): elapsed=%v total_429s=%d c2_429s=%d",
		elapsed.Round(time.Millisecond), limited.total429s.Load(), limited.c2429s.Load())
}

// delayedGrantPublishStore pauses PutIfMatch on grants/ and optionally fails Get.
type delayedGrantPublishStore struct {
	Store
	onGrantPut func(ctx context.Context, key, ver string, data []byte) (string, error, bool)
	onGet      func(ctx context.Context, key string) (*Object, error, bool)
}

func (d *delayedGrantPublishStore) Get(ctx context.Context, key string) (*Object, error) {
	if d.onGet != nil {
		if obj, err, handled := d.onGet(ctx, key); handled {
			return obj, err
		}
	}
	return d.Store.Get(ctx, key)
}

func (d *delayedGrantPublishStore) PutIfMatch(ctx context.Context, key, expectedVersion string, data []byte) (string, error) {
	if strings.HasPrefix(key, "grants/") && d.onGrantPut != nil {
		if ver, err, handled := d.onGrantPut(ctx, key, expectedVersion, data); handled {
			return ver, err
		}
	}
	return d.Store.PutIfMatch(ctx, key, expectedVersion, data)
}

// TestGrantOwner_R1_WinnerReclaimsUncertainSameAttempt_NeverReplacesRevoked
// covers R1: if a peer writes GrantUncertain for the same (Generation, Attempt)
// before the winner finishes publishing, the winner MUST reclaim it via CAS
// and save the rotated token; it must NEVER replace a revoked grant.
func TestGrantOwner_R1_WinnerReclaimsUncertainSameAttempt_NeverReplacesRevoked(t *testing.T) {
	t.Run("winner_reclaims_peer_timeout_uncertain_same_attempt", func(t *testing.T) {
		raw := openTestLocalStore(t, "memory://", false)
		idp := newStrictFakeIDP()
		key := GrantKey{ViewerID: "alice", Upstream: "https://idp.example", AuthzContext: "r1-reclaim"}
		idp.Register(key, "rt-1")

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

		idpDone := make(chan struct{})
		allowWinnerPublish := make(chan struct{})
		idp.exchangeHook = func(_ context.Context, _ GrantKey, _ string) (*TokenExchangeResult, error) {
			return nil, nil
		}

		// Store wrapper for winner A that pauses right before winner A's publish PutIfMatch.
		var pausedOnce sync.Once
		storeA := &delayedGrantPublishStore{
			Store: raw,
			onGrantPut: func(_ context.Context, _ string, _ string, _ []byte) (string, error, bool) {
				pausedOnce.Do(func() {
					close(idpDone)
					<-allowWinnerPublish
				})
				return "", nil, false
			},
		}

		podA := NewGrantOwner("pod-a", storeA, idp)
		podA.Now = clock
		podA.AttemptTTL = 2 * time.Second
		podA.PublishGrace = 2 * time.Second
		podA.WaitTimeout = 10 * time.Second

		podB := NewGrantOwner("pod-b", raw, idp)
		podB.Now = clock
		podB.AttemptTTL = 2 * time.Second
		podB.PublishGrace = 2 * time.Second
		podB.PollInterval = 5 * time.Millisecond
		podB.WaitTimeout = 10 * time.Second

		require.NoError(t, podA.Seed(t.Context(), key, "at-exp", "rt-1", clock().Add(-time.Minute)))

		var recA GrantRecord
		var errA error
		var wg sync.WaitGroup
		wg.Go(func() {
			recA, errA = podA.GetFreshToken(t.Context(), key)
		})

		<-idpDone

		// Peer B joins while A is paused before publish, then clock advances past takeover (4s)
		// so Peer B writes GrantUncertain for A's attempt!
		var errB error
		var wgB sync.WaitGroup
		wgB.Go(func() {
			_, errB = podB.GetFreshToken(t.Context(), key)
		})
		time.Sleep(30 * time.Millisecond)
		advance(5 * time.Second)
		wgB.Wait()
		require.ErrorIs(t, errB, ErrGrantUncertain)

		// Verify store currently holds GrantUncertain.
		mid, gerr := podB.Get(t.Context(), key)
		require.NoError(t, gerr)
		require.Equal(t, GrantUncertain, mid.Status)

		// Now release winner A: it KNOWS the IdP succeeded and MUST reclaim GrantUncertain!
		close(allowWinnerPublish)
		wg.Wait()
		require.NoError(t, errA, "winner must reclaim GrantUncertain for the same (gen, attempt)")
		assert.Equal(t, uint64(2), recA.Generation)
		assert.Equal(t, GrantActive, recA.Status)
		assert.Equal(t, int64(1), idp.wireCalls.Load())

		// Peer B now sees the active rotated gen=2 token.
		finalB, errB2 := podB.GetFreshToken(t.Context(), key)
		require.NoError(t, errB2)
		assert.Equal(t, uint64(2), finalB.Generation)
		assert.Equal(t, recA.AccessToken, finalB.AccessToken)
	})

	t.Run("winner_never_replaces_revoked_grant", func(t *testing.T) {
		raw := openTestLocalStore(t, "memory://", false)
		idp := newStrictFakeIDP()
		key := GrantKey{ViewerID: "bob", Upstream: "https://idp.example", AuthzContext: "r1-revoked"}
		idp.Register(key, "rt-1")

		idpDone := make(chan struct{})
		allowPublish := make(chan struct{})
		var once sync.Once
		storeA := &delayedGrantPublishStore{
			Store: raw,
			onGrantPut: func(_ context.Context, _ string, _ string, _ []byte) (string, error, bool) {
				once.Do(func() {
					close(idpDone)
					<-allowPublish
				})
				return "", nil, false
			},
		}
		podA := NewGrantOwner("pod-a", storeA, idp)
		podB := NewGrantOwner("pod-b", raw, idp)
		require.NoError(t, podA.Seed(t.Context(), key, "at-exp", "rt-1", time.Now().Add(-time.Minute)))

		var errA error
		var wg sync.WaitGroup
		wg.Go(func() {
			_, errA = podA.GetFreshToken(t.Context(), key)
		})
		<-idpDone
		require.NoError(t, podB.Logout(t.Context(), key, "user signed out"))
		close(allowPublish)
		wg.Wait()

		require.ErrorIs(t, errA, ErrReauthRequired, "winner must NEVER replace a revoked grant")
		after, err := podB.Get(t.Context(), key)
		require.NoError(t, err)
		assert.Equal(t, GrantRevoked, after.Status)
	})

	// R9: after a prior rotation (so rec.LastAttemptID is already populated with
	// gen 1's attempt ID), if the gen 2 attempt object cannot be read when peer B
	// times out and writes GrantUncertain, markUncertain MUST clear LastAttemptID
	// (not leave gen 1's stale ID) so winner A can still reclaim and save gen 3.
	t.Run("r9_winner_reclaims_uncertain_after_prior_rotation_when_attempt_unreadable", func(t *testing.T) {
		raw := openTestLocalStore(t, "memory://", false)
		idp := newStrictFakeIDP()
		key := GrantKey{ViewerID: "carol", Upstream: "https://idp.example", AuthzContext: "r9-reclaim"}
		idp.Register(key, "rt-1")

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

		idp2Done := make(chan struct{})
		allowPublish2 := make(chan struct{})
		var pauseSecondPublish atomic.Bool
		var pausedOnce sync.Once
		storeA := &delayedGrantPublishStore{
			Store: raw,
			onGrantPut: func(_ context.Context, _ string, _ string, _ []byte) (string, error, bool) {
				if pauseSecondPublish.Load() {
					pausedOnce.Do(func() {
						close(idp2Done)
						<-allowPublish2
					})
				}
				return "", nil, false
			},
		}
		// Peer B sees an error whenever it tries to read the attempt object for gen 2,
		// so peer B calls markUncertain with prevAttemptID == "".
		var failAttemptRead atomic.Bool
		storeB := &delayedGrantPublishStore{
			Store: raw,
			onGet: func(_ context.Context, k string) (*Object, error, bool) {
				if failAttemptRead.Load() && strings.HasPrefix(k, "attempts/") {
					return nil, errors.New("simulated unreadable attempt object"), true
				}
				return nil, nil, false
			},
		}

		podA := NewGrantOwner("pod-a", storeA, idp)
		podA.Now = clock
		podA.AttemptTTL = 2 * time.Second
		podA.PublishGrace = 2 * time.Second
		podA.WaitTimeout = 10 * time.Second

		podB := NewGrantOwner("pod-b", storeB, idp)
		podB.Now = clock
		podB.AttemptTTL = 2 * time.Second
		podB.PublishGrace = 2 * time.Second
		podB.PollInterval = 5 * time.Millisecond
		podB.WaitTimeout = 10 * time.Second

		// First rotation (gen 1 -> gen 2): populates LastAttemptID with gen 1's attempt ID.
		require.NoError(t, podA.Seed(t.Context(), key, "at-exp-1", "rt-1", clock().Add(-time.Minute)))
		gen2, err := podA.GetFreshToken(t.Context(), key)
		require.NoError(t, err)
		require.Equal(t, uint64(2), gen2.Generation)
		require.NotEmpty(t, gen2.LastAttemptID, "prior rotation must populate LastAttemptID")
		priorAttemptID := gen2.LastAttemptID

		// Expire gen 2's access token so gen 2 -> gen 3 refresh triggers.
		advance(2 * time.Hour)
		pauseSecondPublish.Store(true)
		failAttemptRead.Store(true)

		var recA GrantRecord
		var errA error
		var wg sync.WaitGroup
		wg.Go(func() {
			recA, errA = podA.GetFreshToken(t.Context(), key)
		})
		<-idp2Done

		// Peer B joins, cannot read attempts/... (so attemptID is ""), and writes GrantUncertain.
		var errB error
		var wgB sync.WaitGroup
		wgB.Go(func() {
			_, errB = podB.GetFreshToken(t.Context(), key)
		})
		time.Sleep(30 * time.Millisecond)
		advance(5 * time.Second)
		wgB.Wait()
		require.ErrorIs(t, errB, ErrGrantUncertain)

		mid, gerr := raw.Get(t.Context(), grantObjectKey(key.ID()))
		require.NoError(t, gerr)
		assert.NotContains(t, string(mid.Data), priorAttemptID, "markUncertain must clear stale prior LastAttemptID when attempt is unreadable")

		// Release winner A: must reclaim GrantUncertain and publish gen 3!
		close(allowPublish2)
		wg.Wait()
		require.NoError(t, errA, "R9: winner must reclaim GrantUncertain even after a prior rotation when attempt was unreadable")
		assert.Equal(t, uint64(3), recA.Generation)
		assert.Equal(t, GrantActive, recA.Status)
		assert.Equal(t, int64(2), idp.wireCalls.Load())
	})
}

// TestGrantOwner_R2_PublishRetryAndReadback covers R2:
//  1. first publish returns 503 (ErrAmbiguous) and did not land -> retry succeeds
//  2. first publish returns 503 (ErrAmbiguous) and did land -> read-back succeeds with no extra write
//  3. first two publishes return 429 (ErrRateLimited), third succeeds
func TestGrantOwner_R2_PublishRetryAndReadback(t *testing.T) {
	t.Run("503_did_not_land_retries_and_saves", func(t *testing.T) {
		raw := openTestLocalStore(t, "memory://", false)
		idp := newStrictFakeIDP()
		key := GrantKey{ViewerID: "u1", Upstream: "https://idp.example", AuthzContext: "r2-503-miss"}
		idp.Register(key, "rt-1")

		var calls atomic.Int32
		st := &delayedGrantPublishStore{
			Store: raw,
			onGrantPut: func(_ context.Context, _ string, _ string, _ []byte) (string, error, bool) {
				if calls.Add(1) == 1 {
					return "", fmt.Errorf("%w: http 503 did not land", ErrAmbiguous), true
				}
				return "", nil, false
			},
		}
		owner := NewGrantOwner("pod-1", st, idp)
		require.NoError(t, owner.Seed(t.Context(), key, "at-exp", "rt-1", time.Now().Add(-time.Minute)))

		rec, err := owner.GetFreshToken(t.Context(), key)
		require.NoError(t, err)
		assert.Equal(t, uint64(2), rec.Generation)
		assert.Equal(t, int64(1), idp.wireCalls.Load())
		assert.Equal(t, int32(2), calls.Load())
	})

	t.Run("503_did_land_reconciles_by_last_attempt_id", func(t *testing.T) {
		raw := openTestLocalStore(t, "memory://", false)
		idp := newStrictFakeIDP()
		key := GrantKey{ViewerID: "u2", Upstream: "https://idp.example", AuthzContext: "r2-503-landed"}
		idp.Register(key, "rt-1")

		var calls atomic.Int32
		st := &delayedGrantPublishStore{
			Store: raw,
			onGrantPut: func(ctx context.Context, k, ver string, data []byte) (string, error, bool) {
				if calls.Add(1) == 1 {
					_, werr := raw.PutIfMatch(ctx, k, ver, data)
					require.NoError(t, werr)
					return "", fmt.Errorf("%w: http 503 after commit", ErrAmbiguous), true
				}
				return "", nil, false
			},
		}
		owner := NewGrantOwner("pod-1", st, idp)
		require.NoError(t, owner.Seed(t.Context(), key, "at-exp", "rt-1", time.Now().Add(-time.Minute)))

		rec, err := owner.GetFreshToken(t.Context(), key)
		require.NoError(t, err)
		assert.Equal(t, uint64(2), rec.Generation)
		assert.Equal(t, int64(1), idp.wireCalls.Load())
		assert.Equal(t, int32(1), calls.Load(), "must reconcile via read-back without issuing a second write")
	})

	t.Run("429_twice_then_succeeds", func(t *testing.T) {
		raw := openTestLocalStore(t, "memory://", false)
		idp := newStrictFakeIDP()
		key := GrantKey{ViewerID: "u3", Upstream: "https://idp.example", AuthzContext: "r2-429-twice"}
		idp.Register(key, "rt-1")

		var calls atomic.Int32
		st := &delayedGrantPublishStore{
			Store: raw,
			onGrantPut: func(_ context.Context, _ string, _ string, _ []byte) (string, error, bool) {
				if calls.Add(1) <= 2 {
					return "", ErrRateLimited, true
				}
				return "", nil, false
			},
		}
		owner := NewGrantOwner("pod-1", st, idp)
		require.NoError(t, owner.Seed(t.Context(), key, "at-exp", "rt-1", time.Now().Add(-time.Minute)))

		rec, err := owner.GetFreshToken(t.Context(), key)
		require.NoError(t, err)
		assert.Equal(t, uint64(2), rec.Generation)
		assert.Equal(t, int64(1), idp.wireCalls.Load())
		assert.Equal(t, int32(3), calls.Load())
	})
}

// TestGrantOwner_R3_NotSentBackoff_100Reqs3Replicas covers R3:
// 100 requests across 3 replicas during a 429 must send exactly 1 POST during
// the Retry-After wait period, keep a still-valid access token usable, return
// ErrTransientRefresh when expired without disconnecting, and succeed once the
// wait period passes.
func TestGrantOwner_R3_NotSentBackoff_100Reqs3Replicas(t *testing.T) {
	raw := openTestLocalStore(t, "memory://", false)
	counted := NewCountingStore(raw)
	idp := newStrictFakeIDP()
	key := GrantKey{ViewerID: "r3-user", Upstream: "https://idp.example", AuthzContext: "r3-429"}
	idp.Register(key, "rt-1")

	var mu sync.Mutex
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	var rateLimited atomic.Bool
	rateLimited.Store(true)
	idp.exchangeHook = func(_ context.Context, _ GrantKey, _ string) (*TokenExchangeResult, error) {
		if rateLimited.Load() {
			return nil, &ExchangeError{
				Outcome:    OutcomeNotSent,
				RetryAfter: 5 * time.Second,
				Err:        errors.New("http 429 too many requests"),
			}
		}
		return nil, nil
	}

	replicas := []*GrantOwner{
		NewGrantOwner("pod-a", counted, idp),
		NewGrantOwner("pod-b", counted, idp),
		NewGrantOwner("pod-c", counted, idp),
	}
	for _, r := range replicas {
		r.Now = clock
		r.RefreshMargin = time.Minute
	}

	// Case 1: Expired access token — 100 requests across 3 replicas during 5s Retry-After -> 1 POST total.
	require.NoError(t, replicas[0].Seed(t.Context(), key, "at-exp", "rt-1", clock().Add(-time.Minute)))
	for i := range 100 {
		_, err := replicas[i%3].GetFreshToken(t.Context(), key)
		require.ErrorIs(t, err, ErrTransientRefresh)
	}
	assert.Equal(t, int64(1), idp.wireCalls.Load(), "100 requests during 429 cooldown must make exactly 1 IdP POST")

	// Advance past Retry-After, turn off 429 -> next request rotates cleanly to gen=2.
	mu.Lock()
	now = now.Add(6 * time.Second)
	mu.Unlock()
	rateLimited.Store(false)
	rec, err := replicas[1].GetFreshToken(t.Context(), key)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), rec.Generation)
	assert.Equal(t, int64(2), idp.wireCalls.Load())

	// Case 2: Valid access token inside early-refresh margin hitting 429 stays usable during wait!
	key2 := GrantKey{ViewerID: "r3-early", Upstream: "https://idp.example", AuthzContext: "r3-early"}
	idp.Register(key2, "rt-early-1")
	rateLimited.Store(true)
	require.NoError(t, replicas[0].Seed(t.Context(), key2, "at-still-valid", "rt-early-1", clock().Add(20*time.Second)))
	// Advance 18s (2s left, inside 20% = 4s early margin, still unexpired!).
	mu.Lock()
	now = now.Add(18 * time.Second)
	mu.Unlock()
	for i := range 10 {
		got, gerr := replicas[i%3].GetFreshToken(t.Context(), key2)
		require.NoError(t, gerr, "still-valid access token must stay in use during 429 wait")
		assert.Equal(t, "at-still-valid", got.AccessToken)
	}
	// Early refresh runs in the background while the access token is valid; wait
	// for that single background attempt to land and confirm 10 more hits do not
	// send a second POST during the 429 cooldown.
	require.Eventually(t, func() bool { return idp.wireCalls.Load() == 3 }, 2*time.Second, 10*time.Millisecond)
	for i := range 10 {
		got, gerr := replicas[i%3].GetFreshToken(t.Context(), key2)
		require.NoError(t, gerr)
		assert.Equal(t, "at-still-valid", got.AccessToken)
	}
	assert.Equal(t, int64(3), idp.wireCalls.Load(), "early-refresh 429 across hits must make only 1 extra POST")
}

type untracedRoundTripper struct {
	err error
}

func (u untracedRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, u.err
}

// TestClassifyTokenExchangeError_R5_TLSAndUntracedClient covers R5:
//  1. TLS handshake/cert error with traced http.Client -> OutcomeNotSent (0 bytes sent)
//  2. Custom RoundTripper that does not run httptrace -> OutcomeUnknown
func TestClassifyTokenExchangeError_R5_TLSAndUntracedClient(t *testing.T) {
	t.Run("tls_cert_failure_is_not_sent", func(t *testing.T) {
		var serverHits atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			serverHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()

		// Standard transport rejects the self-signed test cert during TLS handshake
		// before any HTTP request bytes are written.
		client := &http.Client{Transport: http.DefaultTransport.(*http.Transport).Clone()}
		traceCtx, traceState := TrackHTTPRequestSent(t.Context())
		req, err := http.NewRequestWithContext(traceCtx, http.MethodPost, srv.URL, nil)
		require.NoError(t, err)
		_, err = client.Do(req)
		require.Error(t, err)
		assert.True(t, traceState.Attempted.Load(), "trace must observe connection/TLS start")
		assert.False(t, traceState.Sent.Load(), "no request bytes must be written on TLS cert failure")
		assert.Equal(t, int32(0), serverHits.Load())

		ee := ClassifyTokenExchangeError(0, traceState, 0, err)
		assert.Equal(t, OutcomeNotSent, ee.Outcome, "TLS handshake failure must be OutcomeNotSent")
	})

	t.Run("untraced_custom_client_is_unknown", func(t *testing.T) {
		client := &http.Client{Transport: untracedRoundTripper{err: errors.New("custom transport failed")}}
		traceCtx, traceState := TrackHTTPRequestSent(t.Context())
		req, err := http.NewRequestWithContext(traceCtx, http.MethodPost, "https://idp.example/token", nil)
		require.NoError(t, err)
		_, err = client.Do(req)
		require.Error(t, err)
		assert.False(t, traceState.Attempted.Load())
		assert.False(t, traceState.Sent.Load())

		ee := ClassifyTokenExchangeError(0, traceState, 0, err)
		assert.Equal(t, OutcomeUnknown, ee.Outcome, "untraced failure must remain OutcomeUnknown")
	})
}

func TestGrantOwner_SlowProvider5sAnd20s_CallerDeadlineAndValidTokenNoWait(t *testing.T) {
	t.Run("5s_provider_delay_and_caller_deadline", func(t *testing.T) {
		t.Parallel()
		store, err := OpenSQLite("memory://")
		require.NoError(t, err)
		defer store.Close()

		var calls atomic.Int32
		idp := &funcExchanger{fn: func(ctx context.Context, _ GrantKey, _ string) (*TokenExchangeResult, error) {
			calls.Add(1)
			select {
			case <-time.After(5 * time.Second):
				return &TokenExchangeResult{
					AccessToken:  "at-slow-5s",
					RefreshToken: "rt-slow-5s",
					ExpiresIn:    time.Hour,
				}, nil
			case <-ctx.Done():
				return nil, &ExchangeError{Outcome: OutcomeUnknown, Err: ctx.Err()}
			}
		}}

		owner := NewGrantOwner("pod-a", store, idp)
		key := GrantKey{ViewerID: "u-slow5", Upstream: "https://idp.example", AuthzContext: "s-slow5"}
		require.NoError(t, owner.Seed(t.Context(), key, "at-exp", "rt-1", time.Now().Add(-time.Minute)))

		// Caller 1 hits its own short deadline: must get a temporary error, NOT ErrReauthRequired,
		// while the detached exchange continues to completion.
		shortCtx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		_, err = owner.GetFreshToken(shortCtx, key)
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrReauthRequired)
		require.ErrorIs(t, err, ErrTransientRefresh)

		// Caller 2 joins / awaits completion of the same 5s exchange: 1 IdP call total, gen=2.
		rec, err := owner.GetFreshToken(t.Context(), key)
		require.NoError(t, err)
		assert.Equal(t, "at-slow-5s", rec.AccessToken)
		assert.Equal(t, uint64(2), rec.Generation)
		assert.Equal(t, int32(1), calls.Load(), "must make exactly 1 provider call")
	})

	t.Run("20s_provider_delay", func(t *testing.T) {
		t.Parallel()
		store, err := OpenSQLite("memory://")
		require.NoError(t, err)
		defer store.Close()

		var calls atomic.Int32
		idp := &funcExchanger{fn: func(ctx context.Context, _ GrantKey, _ string) (*TokenExchangeResult, error) {
			calls.Add(1)
			select {
			case <-time.After(20 * time.Second):
				return &TokenExchangeResult{
					AccessToken:  "at-slow-20s",
					RefreshToken: "rt-slow-20s",
					ExpiresIn:    time.Hour,
				}, nil
			case <-ctx.Done():
				return nil, &ExchangeError{Outcome: OutcomeUnknown, Err: ctx.Err()}
			}
		}}

		owner := NewGrantOwner("pod-a", store, idp)
		key := GrantKey{ViewerID: "u-slow20", Upstream: "https://idp.example", AuthzContext: "s-slow20"}
		require.NoError(t, owner.Seed(t.Context(), key, "at-exp", "rt-1", time.Now().Add(-time.Minute)))

		rec, err := owner.GetFreshToken(t.Context(), key)
		require.NoError(t, err)
		assert.Equal(t, "at-slow-20s", rec.AccessToken)
		assert.Equal(t, uint64(2), rec.Generation)
		assert.Equal(t, int32(1), calls.Load(), "must make exactly 1 provider call")
	})

	t.Run("valid_access_token_does_not_wait_for_exchange", func(t *testing.T) {
		t.Parallel()
		store, err := OpenSQLite("memory://")
		require.NoError(t, err)
		defer store.Close()

		release := make(chan struct{})
		var calls atomic.Int32
		idp := &funcExchanger{fn: func(ctx context.Context, _ GrantKey, _ string) (*TokenExchangeResult, error) {
			calls.Add(1)
			select {
			case <-release:
				return &TokenExchangeResult{
					AccessToken:  "at-bg-new",
					RefreshToken: "rt-bg-new",
					ExpiresIn:    time.Hour,
				}, nil
			case <-ctx.Done():
				return nil, &ExchangeError{Outcome: OutcomeUnknown, Err: ctx.Err()}
			}
		}}

		owner := NewGrantOwner("pod-a", store, idp)
		owner.RefreshMargin = time.Minute
		key := GrantKey{ViewerID: "u-nowait", Upstream: "https://idp.example", AuthzContext: "s-nowait"}
		// Lifetime 60s, expires in 8s -> inside 20% (12s) early refresh window, still valid.
		now := time.Now().UTC()
		seed := newGrantRecord(key, 1, "at-still-valid", "rt-1", now.Add(8*time.Second), now.Add(time.Hour), now.Add(-52*time.Second), now.Add(-52*time.Second), GrantMetadata{}, nil)
		_, err = owner.writeGrant(t.Context(), key.ID(), "", seed)
		require.NoError(t, err)

		start := time.Now()
		rec, err := owner.GetFreshToken(t.Context(), key)
		elapsed := time.Since(start)
		require.NoError(t, err)
		assert.Equal(t, "at-still-valid", rec.AccessToken)
		assert.Less(t, elapsed, 250*time.Millisecond, "request with valid access token must not wait for background exchange")

		require.Eventually(t, func() bool { return calls.Load() == 1 }, 2*time.Second, 10*time.Millisecond)
		close(release)
		require.Eventually(t, func() bool {
			got, gerr := owner.Get(t.Context(), key)
			return gerr == nil && got.Generation == 2 && got.AccessToken == "at-bg-new"
		}, 2*time.Second, 10*time.Millisecond)
		assert.Equal(t, int32(1), calls.Load())
	})
}
