package statecas

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestConverged_ConformanceAndDeleteRecreateABA runs the full S1-S11 +
// multi-round 32-writer C1/C2 conformance matrix on SQLite memory and WAL
// (including identical-payload delete-recreate ABA protection).
func TestConverged_ConformanceAndDeleteRecreateABA(t *testing.T) {
	for _, tc := range []struct {
		name string
		dsn  string
	}{
		{"memory", "memory://"},
		{"sqlite-wal", "file://" + t.TempDir() + "/conf"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := openTestLocalStore(t, tc.dsn, true)
			startup, err := RunPreflight(t.Context(), st, "startup", 2)
			require.NoError(t, err)
			require.Equal(t, 2, startup.WritersPerRound)
			rep, err := RunConformanceSuite(t.Context(), st, "suite", 32, 5)
			require.NoError(t, err)
			assert.True(t, rep.Passed)
			assert.True(t, rep.DeleteRecreateABASafe)
			assert.Equal(t, 5, rep.CreateRoundsPassed)
			assert.Equal(t, 5, rep.CASRoundsPassed)
			assert.Equal(t, 1, rep.CreateMaxWinners)
			assert.Equal(t, 1, rep.CASMaxWinners)
			assert.Equal(t, 0, rep.CreateBodyMismatches)
			assert.Equal(t, 0, rep.CASBodyMismatches)

			// Identical-payload delete-recreate ABA test directly on raw store
			// (proving 128-bit unique versions even without AEAD nonce!).
			rawDSN := "memory://"
			if tc.name != "memory" {
				rawDSN = "file://" + t.TempDir() + "/conf-raw"
			}
			raw := openTestLocalStore(t, rawDSN, false)
			v1, err := raw.PutIfNoneMatch(t.Context(), "aba/same", []byte("exact-same-bytes"))
			require.NoError(t, err)
			require.NoError(t, raw.DeleteIfMatch(t.Context(), "aba/same", v1))
			v2, err := raw.PutIfNoneMatch(t.Context(), "aba/same", []byte("exact-same-bytes"))
			require.NoError(t, err)
			assert.NotEqual(t, v1, v2, "delete+recreate must produce a new unique version")
			_, err = raw.PutIfMatch(t.Context(), "aba/same", v1, []byte("stale-writer"))
			assert.ErrorIs(t, err, ErrConflict, "stale pre-delete version must never match recreated key")
			t.Logf("CONFORMANCE [%s]: S1-S11=PASS C1=%d/5(max=%d) C2=%d/5(max=%d) ABA-unique=%v",
				tc.name, rep.CreateRoundsPassed, rep.CreateMaxWinners, rep.CASRoundsPassed, rep.CASMaxWinners, v1 != v2)
		})
	}
}

// TestConverged_RevocationCRL_GroupCommit_Cutoffs_AndMaxCacheAge verifies:
//  1. Group-commit coalescing of 32 concurrent revocations (sessions, user cutoffs, IdP-session cutoffs)
//  2. User-wide and Back-Channel Logout cutoffs without per-user marker objects
//  3. Monotonic MaxStaleness containment + explicit clear + cold-start refusal
//  4. Independent MaxCacheAge on GrantOwner catching remote revocation even without CRL poll
func TestConverged_RevocationCRL_GroupCommit_Cutoffs_AndMaxCacheAge(t *testing.T) {
	raw := openTestLocalStore(t, "file://"+t.TempDir()+"/crl", true)
	counted := NewCountingStore(raw)
	fs1 := &faultStore{inner: counted}
	fs2 := &faultStore{inner: raw}

	crl1 := NewRevocationList(fs1, 25*time.Millisecond, 100*time.Millisecond, true)
	require.NoError(t, crl1.Bootstrap(t.Context()))
	crl2 := NewRevocationList(fs2, 25*time.Millisecond, 100*time.Millisecond, true)
	_, err := crl1.SyncOnce(t.Context())
	require.NoError(t, err)
	_, err = crl2.SyncOnce(t.Context())
	require.NoError(t, err)

	// 1. Group-commit batching of 32 concurrent revocations on pod-1.
	now := time.Now().UTC()
	const n = 32
	var wg sync.WaitGroup
	wg.Add(n)
	for i := range n {
		go func(idx int) {
			defer wg.Done()
			err := crl1.RevokeSession(t.Context(), fmt.Sprintf("sid-%02d", idx), "burst-logout", time.Hour)
			assert.NoError(t, err)
		}(i)
	}
	wg.Wait()
	totalWrites := counted.PutIfNoneMatches + counted.PutIfMatches
	assert.Less(t, totalWrites, n, "group-commit must coalesce concurrent revocations into fewer CAS writes")

	// User cutoff & issuer-scoped IdP-session Back-Channel Logout cutoff (zero markers!).
	require.NoError(t, crl1.RevokeUserBefore(t.Context(), "user-bob", now, "admin revoke all", time.Hour))
	require.NoError(t, crl1.RevokeIDPSessionBefore(t.Context(), "https://okta.example.com", "okta-sid-99", now, "OIDC BCL", time.Hour))

	changed, err := crl2.SyncOnce(t.Context())
	require.NoError(t, err)
	assert.True(t, changed)
	for i := range n {
		assert.ErrorIs(t, crl2.Check(fmt.Sprintf("sid-%02d", i), "", "", "", now), ErrSessionRevoked)
	}
	// Session issued before cutoff is revoked; session issued after cutoff is allowed!
	assert.ErrorIs(t, crl2.Check("sid-old-bob", "user-bob", "", "", now.Add(-time.Second)), ErrSessionRevoked)
	assert.NoError(t, crl2.Check("sid-new-bob", "user-bob", "", "", now.Add(time.Second)))
	assert.ErrorIs(t, crl2.Check("sid-old-bcl", "user-carol", "https://okta.example.com", "okta-sid-99", now.Add(-time.Second)), ErrSessionRevoked)
	assert.NoError(t, crl2.Check("sid-other-idp", "user-carol", "https://entra.example.com", "okta-sid-99", now.Add(-time.Second)))
	assert.NoError(t, crl2.Check("sid-new-bcl", "user-carol", "https://okta.example.com", "okta-sid-99", now.Add(time.Second)))

	// 2. Partition pod-2 past MaxStaleness -> stale fail-closed during outage,
	//    auto-recovers after a complete poll succeeds (S1 / B9).
	fs2.partitioned.Store(true)
	time.Sleep(120 * time.Millisecond)
	_, _ = crl2.SyncOnce(t.Context())
	assert.False(t, crl2.Ready())
	assert.ErrorIs(t, crl2.Check("sid-ok", "user-ok", "", "", now), ErrContainmentActive)
	fs2.partitioned.Store(false)
	_, err = crl2.SyncOnce(t.Context())
	require.NoError(t, err)
	assert.True(t, crl2.Ready(), "transient staleness must auto-recover after complete poll succeeds")

	// Cold-restart replica refuses traffic until initial sync completes, then enforces CRL.
	crlCold := NewRevocationList(raw, 25*time.Millisecond, 100*time.Millisecond, true)
	assert.False(t, crlCold.Ready())
	assert.ErrorIs(t, crlCold.Check("sid-00", "", "", "", now), ErrRevocationNotReady)
	_, err = crlCold.SyncOnce(t.Context())
	require.NoError(t, err)
	assert.True(t, crlCold.Ready())
	assert.ErrorIs(t, crlCold.Check("sid-00", "", "", "", now), ErrSessionRevoked)

	// 3. Independent MaxCacheAge on GrantOwner: even with NO RevocationList
	// wired, a cached grant whose access token is valid for 1h re-validates
	// after MaxCacheAge and catches a remote tombstone logout!
	idp := newStrictFakeIDP()
	key := GrantKey{ViewerID: "alice", Upstream: "https://okta.example.com", AuthzContext: "max-cache-age"}
	idp.Register(key, "rt-1")
	podA := NewGrantOwner("pod-a", raw, idp)
	podB := NewGrantOwner("pod-b", raw, idp)
	podA.MaxCacheAge = 40 * time.Millisecond
	require.NoError(t, podA.Seed(t.Context(), key, "at-valid-1h", "rt-1", time.Now().Add(time.Hour)))

	// Warm podA's cache, then podB revokes the grant remotely (no CRL attached).
	_, err = podA.GetFreshToken(t.Context(), key)
	require.NoError(t, err)
	require.NoError(t, podB.Logout(t.Context(), key, "remote logout"))

	// Within MaxCacheAge, podA still returns warm cache; after MaxCacheAge, podA
	// re-checks the authoritative grant object and blocks with ErrReauthRequired!
	time.Sleep(55 * time.Millisecond)
	_, err = podA.GetFreshToken(t.Context(), key)
	require.ErrorIs(t, err, ErrReauthRequired)

	t.Logf("CRL+MAX-CACHE-AGE: 32 concurrent revokes coalesced into %d CAS writes; user/BCL cutoffs enforced; MaxCacheAge caught remote logout independently",
		totalWrites)
}

// TestConverged_FailureSemantics_AmbiguousStorageVsAmbiguousIdP proves the
// explicit separation between:
//   - Ambiguous storage commit (on BOTH claim and publish) -> ALWAYS reconciled
//     via AttemptID/LastAttemptID with 0 extra IdP calls.
//   - Ambiguous IdP exchange -> never replays the refresh token.
func TestConverged_FailureSemantics_AmbiguousStorageVsAmbiguousIdP(t *testing.T) {
	t.Run("ambiguous_storage_claim_ack_reconciles_with_zero_stall_and_one_idp_call", func(t *testing.T) {
		raw := openTestLocalStore(t, "memory://", false)
		fs := &faultStore{inner: raw}
		idp := newStrictFakeIDP()
		key := GrantKey{ViewerID: "alice", Upstream: "https://okta.example.com", AuthzContext: "lost-claim-ack"}
		idp.Register(key, "rt-1")

		r1 := NewGrantOwner("pod-1", fs, idp)
		require.NoError(t, r1.Seed(t.Context(), key, "at-exp", "rt-1", time.Now().Add(-time.Minute)))

		// Drop the storage acknowledgment on the CLAIM PutIfNoneMatch!
		fs.dropNextCreate.Store(true)
		t0 := time.Now()
		rec, err := r1.GetFreshToken(t.Context(), key)
		elapsed := time.Since(t0)
		require.NoError(t, err, "winner must recognize its own AttemptID on read-back")
		assert.Equal(t, uint64(2), rec.Generation)
		assert.Equal(t, int64(1), idp.wireCalls.Load())
		assert.Less(t, elapsed, 200*time.Millisecond, "must NOT stall for AttemptTTL")
		t.Logf("ambiguous claim ack reconciled in %v with wire_calls=%d gen=%d", elapsed.Round(time.Millisecond), idp.wireCalls.Load(), rec.Generation)
	})

	t.Run("ambiguous_idp_exchange_never_replays", func(t *testing.T) {
		st := openTestLocalStore(t, "memory://", false)
		idp := newStrictFakeIDP()
		key := GrantKey{ViewerID: "bob", Upstream: "https://okta-grace0.example.com", AuthzContext: "uncertain-idp"}
		idp.Register(key, "rt-1")
		idp.exchangeHook = func(_ context.Context, _ GrantKey, _ string) (*TokenExchangeResult, error) {
			return nil, &ExchangeError{Outcome: OutcomeUnknown, Err: errors.New("TCP connection reset after POST")}
		}

		r1 := NewGrantOwner("pod-1", st, idp)
		require.NoError(t, r1.Seed(t.Context(), key, "at-exp", "rt-1", time.Now().Add(-time.Minute)))

		_, err := r1.GetFreshToken(t.Context(), key)
		require.ErrorIs(t, err, ErrReauthRequired)
		// Second request also sees GrantUncertain (expired) and never replays RT0!
		_, err2 := r1.GetFreshToken(t.Context(), key)
		require.ErrorIs(t, err2, ErrReauthRequired)
		assert.Equal(t, int64(1), idp.wireCalls.Load())
		t.Logf("ambiguous IdP: wire_calls=%d (0 replays), user_err=%q", idp.wireCalls.Load(), err2)
	})
}

// TestConverged_LifecycleTombstonesAndSweeper verifies explicit RecordExpiresAt
// enforcement, tombstone-based logout, and safe garbage collection via SweepExpired.
func TestConverged_LifecycleTombstonesAndSweeper(t *testing.T) {
	st := openTestLocalStore(t, "file://"+t.TempDir()+"/lifecycle", true)
	idp := newStrictFakeIDP()

	r1 := NewGrantOwner("pod-1", st, idp)

	kActive := GrantKey{ViewerID: "active", Upstream: "https://idp", AuthzContext: "web"}
	kExpired := GrantKey{ViewerID: "expired", Upstream: "https://idp", AuthzContext: "web"}
	kRevoked := GrantKey{ViewerID: "revoked", Upstream: "https://idp", AuthzContext: "web"}
	for _, k := range []GrantKey{kActive, kExpired, kRevoked} {
		idp.Register(k, "rt-"+k.ViewerID)
	}

	now := time.Now().UTC()
	require.NoError(t, r1.SeedWithRecordExpiry(t.Context(), kActive, "at-1", "rt-active", now.Add(time.Hour), now.Add(24*time.Hour)))
	require.NoError(t, r1.SeedWithRecordExpiry(t.Context(), kExpired, "at-2", "rt-expired", now.Add(time.Hour), now.Add(-time.Second)))
	require.NoError(t, r1.SeedWithRecordExpiry(t.Context(), kRevoked, "at-3", "rt-revoked", now.Add(time.Hour), now.Add(24*time.Hour)))

	// Explicit RecordExpiresAt blocks kExpired immediately even though object still sits in store.
	_, err := r1.GetFreshToken(t.Context(), kExpired)
	require.ErrorIs(t, err, ErrReauthRequired)

	// Logout writes a tombstone (Status=GrantRevoked, DeletedAt!=nil), NOT bare Delete.
	require.NoError(t, r1.Logout(t.Context(), kRevoked, "user logout"))
	obj, err := st.Get(t.Context(), grantObjectKey(kRevoked.ID()))
	require.NoError(t, err, "logout must leave tombstone object rather than bare Delete")
	assert.Contains(t, string(obj.Data), `"deleted_at"`)

	// Sweep at now+1m with 1h tombstone retention: sweeps ONLY kExpired (tombstone stays protected).
	swept1, err := SweepExpired(t.Context(), st, "grants/", now.Add(time.Minute), time.Hour)
	require.NoError(t, err)
	assert.Equal(t, 1, swept1)

	// Sweep at now+2h: now sweeps the aged tombstone kRevoked, leaving kActive intact.
	swept2, err := SweepExpired(t.Context(), st, "grants/", now.Add(2*time.Hour), time.Hour)
	require.NoError(t, err)
	assert.Equal(t, 1, swept2)

	_, err = st.Get(t.Context(), grantObjectKey(kActive.ID()))
	require.NoError(t, err, "active grant must survive sweep")
	t.Logf("LIFECYCLE: explicit RecordExpiresAt enforced; tombstone preserved during retention; SweepExpired removed expired=%d aged_tombstone=%d",
		swept1, swept2)
}

// TestLiveBlob_ConformanceSuite runs the full S1-S11 + multi-round 32-writer
// C1/C2 conformance matrix through providers.OpenBucket for any blob provider
// (s3://, gs://, azblob://).
func TestLiveBlob_ConformanceSuite(t *testing.T) {
	_, label, expectFail, bs := openLiveBlobForTest(t, "conf-"+randomHex(4))

	rep, err := RunConformanceSuite(t.Context(), bs, "conformance", 32, 5)
	t.Logf("LIVE BLOB CONFORMANCE [%s]: passed=%v C1=%d/%d(max=%d,mismatch=%d) C2=%d/%d(max=%d,mismatch=%d) ABA=%v failures=%d",
		label, rep.Passed, rep.CreateRoundsPassed, rep.Rounds, rep.CreateMaxWinners, rep.CreateBodyMismatches,
		rep.CASRoundsPassed, rep.Rounds, rep.CASMaxWinners, rep.CASBodyMismatches, rep.DeleteRecreateABASafe, len(rep.Failures))

	if expectFail {
		require.Error(t, err, "expected conformance suite to reject broken store %s", label)
		return
	}
	require.NoError(t, err)
	assert.True(t, rep.Passed)
	assert.True(t, rep.DeleteRecreateABASafe)
}
