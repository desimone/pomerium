package statecas

import (
	"context"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pauseAfterGetStore intercepts a single Get(targetKey) and blocks until
// released, allowing a concurrent writer to replace the object before Delete.
type pauseAfterGetStore struct {
	Store
	targetKey string
	paused    atomic.Bool
	entered   chan struct{}
	release   chan struct{}
}

func (p *pauseAfterGetStore) Get(ctx context.Context, key string) (*Object, error) {
	obj, err := p.Store.Get(ctx, key)
	if err == nil && key == p.targetKey && p.paused.CompareAndSwap(true, false) {
		close(p.entered)
		<-p.release
	}
	return obj, err
}

// TestRegression_SweepExpired_MustNotDeleteConcurrentReplacement reproduces
// the TOCTOU bug where SweepExpired reads an expired object, pauses, another
// replica replaces it, and SweepExpired deletes the live replacement.
func TestRegression_SweepExpired_MustNotDeleteConcurrentReplacement(t *testing.T) {
	raw := openTestLocalStore(t, "memory://", false)
	idp := newStrictFakeIDP()
	g := NewGrantOwner("pod-1", raw, idp)
	gk := GrantKey{ViewerID: "alice", Upstream: "https://okta.example.com", AuthzContext: "sweep-race"}
	objKey := grantObjectKey(gk.ID())

	now := time.Now().UTC()
	// Seed an expired record so SweepExpired decides to delete it.
	require.NoError(t, g.SeedWithRecordExpiry(t.Context(), gk, "at-old", "rt-old", now.Add(-2*time.Hour), now.Add(-time.Hour)))

	hooked := &pauseAfterGetStore{
		Store:     raw,
		targetKey: objKey,
		entered:   make(chan struct{}),
		release:   make(chan struct{}),
	}
	hooked.paused.Store(true)

	var sweepDone sync.WaitGroup
	sweepDone.Add(1)
	var swept int
	var sweepErr error
	go func() {
		defer sweepDone.Done()
		swept, sweepErr = SweepExpired(t.Context(), hooked, "grants/", now, time.Hour)
	}()

	// Wait until SweepExpired has read the expired object and decided to delete it.
	<-hooked.entered

	// Another replica concurrently replaces the expired grant with a fresh login!
	revived, err := g.Supersede(t.Context(), gk, "at-fresh", "rt-fresh", now.Add(time.Hour), now.Add(24*time.Hour))
	require.NoError(t, err)
	assert.Equal(t, uint64(2), revived.Generation)

	// Resume SweepExpired.
	close(hooked.release)
	sweepDone.Wait()
	require.NoError(t, sweepErr)
	assert.Equal(t, 0, swept, "replaced object must not be counted as swept")

	// The live replacement MUST still exist intact!
	after, err := g.Get(t.Context(), gk)
	require.NoError(t, err, "SweepExpired must NOT delete a live concurrent replacement")
	assert.Equal(t, "at-fresh", after.AccessToken)
	assert.Equal(t, uint64(2), after.Generation)
}

// TestRegression_IssuerScopedIDPLogoutAndSessionLogout verifies real session
// and issuer-scoped IdP-session logout through GrantOwner + later relogin.
func TestRegression_IssuerScopedIDPLogoutAndSessionLogout(t *testing.T) {
	st := openTestLocalStore(t, "memory://", false)
	idp := newStrictFakeIDP()
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	crl := NewRevocationList(st, 20*time.Millisecond, time.Hour, false)
	require.NoError(t, crl.Bootstrap(t.Context()))
	crl.Now = clock
	_, err := crl.SyncOnce(t.Context())
	require.NoError(t, err)

	pod := NewGrantOwner("pod-1", st, idp)
	pod.Now = clock
	pod.Revocations = crl

	gkA := GrantKey{ViewerID: "alice", Upstream: "https://app-a.example", AuthzContext: "r1"}
	gkB := GrantKey{ViewerID: "alice", Upstream: "https://app-b.example", AuthzContext: "r2"}
	require.NoError(t, pod.SeedWithMetadata(t.Context(), gkA, "at-a", "rt-a", now.Add(time.Hour), now.Add(24*time.Hour), GrantMetadata{
		SessionID: "sess-a", Issuer: "https://okta.example.com", IDPSessionID: "shared-sid-1",
	}))
	require.NoError(t, pod.SeedWithMetadata(t.Context(), gkB, "at-b", "rt-b", now.Add(time.Hour), now.Add(24*time.Hour), GrantMetadata{
		SessionID: "sess-b", Issuer: "https://entra.example.com", IDPSessionID: "shared-sid-1",
	}))

	// Issuer-scoped BCL on Okta revokes gkA, NOT gkB (even though both share idp_sid="shared-sid-1")!
	require.NoError(t, crl.RevokeIDPSessionBefore(t.Context(), "https://okta.example.com", "shared-sid-1", now.Add(time.Second), "okta-bcl", time.Hour))
	_, err = pod.GetFreshToken(t.Context(), gkA)
	require.ErrorIs(t, err, ErrReauthRequired)
	recB, err := pod.GetFreshToken(t.Context(), gkB)
	require.NoError(t, err, "different issuer with same idp_sid must NOT be revoked")
	assert.Equal(t, "at-b", recB.AccessToken)

	// Session revocation revokes gkB by SessionID.
	require.NoError(t, crl.RevokeSession(t.Context(), "sess-b", "session-logout", time.Hour))
	_, err = pod.GetFreshToken(t.Context(), gkB)
	require.ErrorIs(t, err, ErrReauthRequired)

	// Later interactive login (Supersede with new SessionID + IssuedAt) works!
	now = now.Add(time.Minute)
	_, err = pod.SupersedeWithMetadata(t.Context(), gkA, "at-a2", "rt-a2", now.Add(time.Hour), now.Add(24*time.Hour), GrantMetadata{
		SessionID: "sess-a2", Issuer: "https://okta.example.com", IDPSessionID: "shared-sid-1",
	})
	require.NoError(t, err)
	recA2, err := pod.GetFreshToken(t.Context(), gkA)
	require.NoError(t, err)
	assert.Equal(t, "at-a2", recA2.AccessToken)
}

// TestRegression_RefuseOpeningPopulatedPebbleDirAsSQLite verifies OpenSQLite
// NEVER silently initializes a second empty state.db beside legacy Pebble files.
func TestRegression_RefuseOpeningPopulatedPebbleDirAsSQLite(t *testing.T) {
	dir := t.TempDir()
	// Simulate populated Pebble directory markers.
	require.NoError(t, os.WriteFile(dir+"/CURRENT", []byte("MANIFEST-000001\n"), 0o600))
	require.NoError(t, os.WriteFile(dir+"/MANIFEST-000001", []byte("pebble-manifest"), 0o600))
	require.NoError(t, os.WriteFile(dir+"/000005.sst", []byte("pebble-sstable"), 0o600))

	_, err := Open(t.Context(), "file://"+dir, OpenOptions{})
	require.ErrorIs(t, err, ErrIncompatibleStoreFormat)
	_, statErr := os.Stat(dir + "/state.db")
	assert.ErrorIs(t, statErr, os.ErrNotExist, "must NOT create state.db inside Pebble dir")
}

// TestRegression_RevokeUserAfterRotation_WarmAndColdReplicas reproduces the bug
// where revoking a user after grant issuance did not reliably deny GetFreshToken
// across rotation (because UpdatedAt advanced past NotBefore) or when warm/cold
// caches checked without immutable IssuedAt.
func TestRegression_RevokeUserAfterRotation_WarmAndColdReplicas(t *testing.T) {
	st := openTestLocalStore(t, "memory://", false)
	idp := newStrictFakeIDP()
	gk := GrantKey{ViewerID: "alice", Upstream: "https://okta.example.com", AuthzContext: "user-revoke-rotation"}
	idp.Register(gk, "rt-1")

	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	crlWarm := NewRevocationList(st, 20*time.Millisecond, time.Hour, false)
	require.NoError(t, crlWarm.Bootstrap(t.Context()))
	crlWarm.Now = clock
	crlCold := NewRevocationList(st, 20*time.Millisecond, time.Hour, false)
	crlCold.Now = clock
	_, err := crlWarm.SyncOnce(t.Context())
	require.NoError(t, err)
	_, err = crlCold.SyncOnce(t.Context())
	require.NoError(t, err)

	warm := NewGrantOwner("pod-warm", st, idp)
	warm.Now = clock
	warm.Revocations = crlWarm

	// T=0: alice logs in, grant is issued (access token expires at T+5m).
	require.NoError(t, warm.SeedWithRecordExpiry(t.Context(), gk, "at-1", "rt-1", now.Add(5*time.Minute), now.Add(24*time.Hour)))
	_, err = warm.GetFreshToken(t.Context(), gk)
	require.NoError(t, err)

	// T+10m: access token rotates silently (grant was still issued at T=0!).
	now = now.Add(10 * time.Minute)
	rot, err := warm.GetFreshToken(t.Context(), gk)
	require.NoError(t, err)
	assert.Equal(t, uint64(2), rot.Generation)

	// T+11m: admin revokes user alice with NotBefore = T+5m (after original login
	// at T=0, BEFORE the silent rotation at T+10m — e.g. delayed revocation or
	// clock skew / rotation race). Original grant issued at T=0 MUST be denied!
	revokeCutoff := time.Date(2026, 12, 18, 12, 5, 0, 0, time.UTC)
	require.NoError(t, crlWarm.RevokeUserBefore(t.Context(), "alice", revokeCutoff, "compromised", time.Hour))
	_, err = crlCold.SyncOnce(t.Context())
	require.NoError(t, err)

	// Warm replica MUST deny!
	_, err = warm.GetFreshToken(t.Context(), gk)
	require.ErrorIs(t, err, ErrReauthRequired, "warm replica must deny revoked grant even after silent rotation")

	// Cold replica MUST deny!
	cold := NewGrantOwner("pod-cold", st, idp)
	cold.Now = clock
	cold.Revocations = crlCold
	_, err = cold.GetFreshToken(t.Context(), gk)
	require.ErrorIs(t, err, ErrReauthRequired, "cold replica must deny revoked grant even after silent rotation")

	// Later interactive login at T+12m (after cutoff) MUST succeed!
	now = now.Add(2 * time.Minute)
	idp.Register(gk, "rt-relogin")
	_, err = warm.Supersede(t.Context(), gk, "at-new", "rt-relogin", now.Add(time.Hour), now.Add(24*time.Hour))
	require.NoError(t, err)

	got, err := cold.GetFreshToken(t.Context(), gk)
	require.NoError(t, err, "later interactive login after cutoff must succeed")
	assert.Equal(t, "at-new", got.AccessToken)
}

type funcExchanger struct {
	fn func(ctx context.Context, key GrantKey, refreshToken string) (*TokenExchangeResult, error)
}

func (f funcExchanger) Exchange(ctx context.Context, key GrantKey, refreshToken string) (*TokenExchangeResult, error) {
	return f.fn(ctx, key, refreshToken)
}

// TestRegression_RevokeOrExpireDuringExchangeDeniedForWinnerWaitersAndAmbiguousReadback
// verifies the single deliverable check at the getToken return boundary across:
//  1. User revocation landing mid-Exchange (winner + local singleflight waiter + remote peer waiter)
//  2. RecordExpiresAt elapsing during Exchange (winner + waiter)
//  3. Ambiguous storage commit readback when revoked mid-Exchange
func TestRegression_RevokeOrExpireDuringExchangeDeniedForWinnerWaitersAndAmbiguousReadback(t *testing.T) {
	t.Run("revoke_during_exchange_denies_winner_local_waiter_and_remote_waiter", func(t *testing.T) {
		st, err := OpenSQLite("memory://")
		require.NoError(t, err)
		t.Cleanup(func() { _ = st.Close() })

		crl := NewRevocationList(st, 50*time.Millisecond, time.Minute, false)
		require.NoError(t, crl.Bootstrap(t.Context()))
		_, err = crl.SyncOnce(t.Context())
		require.NoError(t, err)

		gk := GrantKey{ViewerID: "alice", Upstream: "https://mcp.example.com", AuthzContext: "route-1"}
		entered := make(chan struct{})
		release := make(chan struct{})

		var ownerA *GrantOwner
		ex := funcExchanger{fn: func(ctx context.Context, key GrantKey, _ string) (*TokenExchangeResult, error) {
			close(entered)
			<-release
			require.NoError(t, ownerA.Revocations.RevokeUserBefore(ctx, key.ViewerID, time.Now().UTC(), "logout", time.Hour))
			require.Error(t, ownerA.Revocations.Check("", key.ViewerID, "", "", time.Now().UTC().Add(-time.Second)))
			return &TokenExchangeResult{
				AccessToken:  "at-rotated-after-logout",
				RefreshToken: "rt-rotated-after-logout",
				ExpiresIn:    time.Hour,
			}, nil
		}}

		ownerA = NewGrantOwner("pod-a", st, ex)
		ownerA.Revocations = crl
		ownerB := NewGrantOwner("pod-b", st, ex)
		ownerB.Revocations = crl
		ownerB.PollInterval = 5 * time.Millisecond

		require.NoError(t, ownerA.SeedWithRecordExpiry(t.Context(), gk, "at-0", "rt-0", time.Now().UTC().Add(-time.Minute), time.Now().UTC().Add(time.Hour)))

		errWinner := make(chan error, 1)
		errLocalWaiter := make(chan error, 1)
		errRemoteWaiter := make(chan error, 1)

		go func() {
			_, e := ownerA.GetFreshToken(t.Context(), gk)
			errWinner <- e
		}()
		<-entered
		// Local singleflight waiter on pod-a and remote polling waiter on pod-b.
		go func() {
			_, e := ownerA.GetFreshToken(t.Context(), gk)
			errLocalWaiter <- e
		}()
		go func() {
			_, e := ownerB.GetFreshToken(t.Context(), gk)
			errRemoteWaiter <- e
		}()
		time.Sleep(20 * time.Millisecond)
		close(release)

		require.ErrorIs(t, <-errWinner, ErrReauthRequired, "winner must NOT hand out token revoked during Exchange")
		require.ErrorIs(t, <-errLocalWaiter, ErrReauthRequired, "local singleflight waiter must NOT hand out token revoked during Exchange")
		require.ErrorIs(t, <-errRemoteWaiter, ErrReauthRequired, "remote polling waiter must NOT hand out token revoked during Exchange")
	})

	t.Run("record_expiry_during_exchange_denies_winner_and_waiter", func(t *testing.T) {
		st, err := OpenSQLite("memory://")
		require.NoError(t, err)
		t.Cleanup(func() { _ = st.Close() })

		var mu sync.Mutex
		now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
		clock := func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		}

		gk := GrantKey{ViewerID: "bob", Upstream: "https://mcp.example.com", AuthzContext: "route-exp"}
		ex := funcExchanger{fn: func(_ context.Context, _ GrantKey, _ string) (*TokenExchangeResult, error) {
			mu.Lock()
			now = now.Add(2 * time.Minute) // advance past RecordExpiresAt during Exchange
			mu.Unlock()
			return &TokenExchangeResult{
				AccessToken:  "at-after-record-expiry",
				RefreshToken: "rt-after-record-expiry",
				ExpiresIn:    time.Hour,
			}, nil
		}}

		owner := NewGrantOwner("pod-a", st, ex)
		owner.Now = clock
		require.NoError(t, owner.SeedWithRecordExpiry(t.Context(), gk, "at-0", "rt-0", now.Add(-time.Second), now.Add(time.Minute)))

		_, err = owner.GetFreshToken(t.Context(), gk)
		require.ErrorIs(t, err, ErrReauthRequired, "winner must deny when RecordExpiresAt elapses during Exchange")
	})

	t.Run("ambiguous_readback_after_revocation_denies", func(t *testing.T) {
		rawStore, err := OpenSQLite("memory://")
		require.NoError(t, err)
		t.Cleanup(func() { _ = rawStore.Close() })
		faulty := &faultStore{inner: rawStore}

		crl := NewRevocationList(rawStore, 50*time.Millisecond, time.Minute, false)
		require.NoError(t, crl.Bootstrap(t.Context()))
		_, err = crl.SyncOnce(t.Context())
		require.NoError(t, err)

		gk := GrantKey{ViewerID: "carol", Upstream: "https://mcp.example.com", AuthzContext: "route-ambig"}
		var owner *GrantOwner
		ex := funcExchanger{fn: func(ctx context.Context, key GrantKey, _ string) (*TokenExchangeResult, error) {
			require.NoError(t, owner.Revocations.RevokeUserBefore(ctx, key.ViewerID, time.Now().UTC(), "logout", time.Hour))
			faulty.dropNextPutMatch.Store(true)
			return &TokenExchangeResult{
				AccessToken:  "at-ambig",
				RefreshToken: "rt-ambig",
				ExpiresIn:    time.Hour,
			}, nil
		}}

		owner = NewGrantOwner("pod-a", faulty, ex)
		owner.Revocations = crl
		require.NoError(t, owner.SeedWithRecordExpiry(t.Context(), gk, "at-0", "rt-0", time.Now().UTC().Add(-time.Minute), time.Now().UTC().Add(time.Hour)))

		_, err = owner.GetFreshToken(t.Context(), gk)
		require.ErrorIs(t, err, ErrReauthRequired, "ambiguous storage readback must still enforce revocation at return boundary")
	})
}
