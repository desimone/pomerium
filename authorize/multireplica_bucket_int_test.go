//go:build !windows

package authorize_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/internal/testutil"
	"github.com/pomerium/pomerium/internal/testutil/mockidp"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
)

// Pinned independent GCS emulator image (version tag 1.52.3 alongside its exact digest).
const fakeGCSServerImage = "fsouza/fake-gcs-server:1.52.3@sha256:666f86b873120818b10a5e68d99401422fcf8b00c1f27fe89599c35236f48b4c"

// TestTwoReplicaConvergenceBucket runs the exact same five two-replica
// convergence cases and budgets (60 s startup, 30 s convergence) as
// TestTwoReplicaConvergence, with the legacy DataBroker disabled
// (databroker_storage_type: none) against:
//   - bucket-file: shared local file:// SQLite WAL store with outage injection
//   - bucket-gcs-emulator: in-process HTTP GCS fake (kept for zero-Docker fault
//     injection and request-count instrumentation)
//   - bucket-gcs-fake-server: independent fsouza/fake-gcs-server container via
//     testcontainers with a reverse-proxy outage switch (no cloud credentials)
func TestTwoReplicaConvergenceBucket(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping multi-replica bucket integration test in short mode")
	}

	type bucketBackend struct {
		name  string
		setup func(t *testing.T) (dsn, prefix string, outageToggle func(bool), ops *bucketOpCounter)
	}

	backends := []bucketBackend{
		{
			name: "file",
			setup: func(t *testing.T) (string, string, func(bool), *bucketOpCounter) {
				dir := t.TempDir()
				outageMarker := filepath.Join(dir, "sqlite.outage")
				t.Setenv("POMERIUM_TEST_SQLITE_OUTAGE_FILE", outageMarker)
				t.Cleanup(func() { _ = os.Remove(outageMarker) })
				return "file://" + filepath.Join(dir, "state"), "", func(down bool) {
					if down {
						require.NoError(t, os.WriteFile(outageMarker, []byte("outage"), 0o600))
					} else {
						_ = os.Remove(outageMarker)
					}
				}, nil
			},
		},
		{
			name: "gcs-emulator",
			setup: func(t *testing.T) (string, string, func(bool), *bucketOpCounter) {
				gcs := newLocalGCSEmulator(t)
				t.Setenv("STORAGE_EMULATOR_HOST", gcs.host())
				return "gs://multireplica-test-bucket", "mr", func(down bool) {
					gcs.outage.Store(down)
				}, &gcs.ops
			},
		},
	}

	// This emulator fails conditional create checks. Preflight reports
	// only the first failure, which can be concurrent (C1) or sequential (S4).
	t.Run("storage=bucket-gcs-fake-server-refusal", func(t *testing.T) {
		if os.Getenv("GITHUB_ACTION") != "" && runtime.GOOS == "darwin" {
			t.Skip("GitHub Actions cannot run Docker on macOS")
		}
		host, _, _ := startFakeGCSServer(t, "multireplica-refusal-bucket")
		t.Setenv("STORAGE_EMULATOR_HOST", host)
		_, err := statecas.Open(t.Context(), "gs://multireplica-refusal-bucket", statecas.OpenOptions{
			Prefix:        "mr",
			EncryptionKey: cryptutil.NewKey(),
		})
		require.Error(t, err, "Core must refuse fake-gcs-server 1.52.3 because it lacks conditional write enforcement")
		require.ErrorContains(t, err, "bucket failed CAS startup preflight")
		assert.Regexp(t, `conformance failed .*: (C1 round [0-9]+ (had [0-9]+ winners|final body mismatch)|S4_create_existing:)`, err.Error())
		t.Logf("[bucket-gcs-fake-server-refusal] refused unsafe store as expected: %v", err)
	})

	for _, b := range backends {
		t.Run("storage=bucket-"+b.name, func(t *testing.T) {
			dsn, prefix, setOutage, ops := b.setup(t)
			bc := newMultiReplicaBucketCluster(t, dsn, prefix, 2*time.Second)
			c := bc.cluster

			t.Run("logout converges from A to warm B", func(t *testing.T) {
				aliceA, aliceB := c.signInPair(t, "alice@company.com")
				bobA, bobB := c.signInPair(t, "bob@company.com")

				// Warm both replicas' authorization caches.
				c.assertPairReaches(t, aliceA, aliceB, reportsOrigin+"/warm")
				c.assertPairReaches(t, bobA, bobB, reportsOrigin+"/bob-warm")

				// Snapshot pre-logout cookies so cookie deletion alone cannot pass.
				staleA := c.cloneCookies(t, aliceA, c.replicaA.proxyAddr)
				staleB := c.cloneCookies(t, aliceB, c.replicaB.proxyAddr)

				idpBefore := bc.idpCounter.snapshot()
				opsBefore := ops.snapshot()
				signOutAt := c.signOut(t, aliceA, reportsOrigin)

				// Replica A must stop allowing access immediately.
				probeA := uuid.NewString()
				resA := c.doJSON(t, staleA, reportsOrigin+"/after-logout-a/"+probeA)
				assert.Equal(t, http.StatusUnauthorized, resA.StatusCode, "replica A must deny immediately after sign-out")
				assert.Empty(t, c.upstream.requestsWith(probeA))

				// Warm replica B must converge within 30s.
				dialsBefore := staleB.dials.Load()
				var lastReqID string
				elapsed := pollUntil(t, signOutAt, convergenceBudget, "replica B still allowed pre-logout cookie", func() bool {
					res := c.doJSON(t, staleB, reportsOrigin+"/poll-logout-b")
					lastReqID = res.RequestID
					return res.StatusCode == http.StatusUnauthorized
				})
				idpDelta := bc.idpCounter.snapshot().sub(idpBefore)
				opsDelta := ops.snapshot().sub(opsBefore)
				t.Logf("[bucket-%s] logout convergence on warm replica B: %s (post-signout idp: %s; bucket ops: %s)", b.name, elapsed, idpDelta, opsDelta)

				// Prove the denied request reached replica B and never reached upstream.
				probeB := uuid.NewString()
				resB := c.doJSON(t, staleB, reportsOrigin+"/after-logout-b/"+probeB)
				assert.Equal(t, http.StatusUnauthorized, resB.StatusCode)
				assert.Greater(t, staleB.dials.Load(), dialsBefore, "probe must dial replica B")
				reqID := resB.RequestID
				if reqID == "" {
					reqID = lastReqID
				}
				require.NotEmpty(t, reqID)
				assert.Eventually(t, func() bool {
					return c.replicaB.logsContain(reqID)
				}, 5*time.Second, 50*time.Millisecond, "replica B logs must contain request ID %s", reqID)
				assert.Empty(t, c.upstream.requestsWith(probeB))

				// Independent session stays valid on both replicas.
				c.assertPairReaches(t, bobA, bobB, reportsOrigin+"/bob-still")
			})

			t.Run("administrative revocation converges on both replicas", func(t *testing.T) {
				aliceA, aliceB := c.signInPair(t, "alice@company.com")
				bobA, bobB := c.signInPair(t, "bob@company.com")

				warmA := c.mustGetApp(t, aliceA, reportsOrigin+"/rev-warm-a")
				require.NotEmpty(t, warmA.SessionID)
				assert.Equal(t, "replica-b", c.mustGetApp(t, aliceB, reportsOrigin+"/rev-warm-b").Replica)

				idpBefore := bc.idpCounter.snapshot()
				opsBefore := ops.snapshot()
				revokedAt := time.Now()
				bc.revokeSessionAdmin(t, warmA.SessionID)

				elA := c.waitStatus(t, revokedAt, aliceA, reportsOrigin+"/poll-rev-a", http.StatusUnauthorized, "replica A did not observe session revocation")
				elB := c.waitStatus(t, revokedAt, aliceB, reportsOrigin+"/poll-rev-b", http.StatusUnauthorized, "replica B did not observe session revocation")
				idpDelta := bc.idpCounter.snapshot().sub(idpBefore)
				opsDelta := ops.snapshot().sub(opsBefore)
				t.Logf("[bucket-%s] administrative revocation convergence: A=%s B=%s (idp: %s; bucket ops: %s)", b.name, elA, elB, idpDelta, opsDelta)

				probe := uuid.NewString()
				assert.Equal(t, http.StatusUnauthorized, c.doJSON(t, aliceA, reportsOrigin+"/rev-after-a/"+probe).StatusCode)
				assert.Equal(t, http.StatusUnauthorized, c.doJSON(t, aliceB, reportsOrigin+"/rev-after-b/"+probe).StatusCode)
				assert.Empty(t, c.upstream.requestsWith(probe))
				c.assertPairReaches(t, bobA, bobB, reportsOrigin+"/rev-bob")
			})

			t.Run("changed claims converge on both replicas", func(t *testing.T) {
				email := fmt.Sprintf("claims-%s@company.com", uuid.NewString()[:8])
				c.setUser(email, []string{"engineering", "admins"}, "engineering")
				clientA, clientB := c.signInPair(t, email)
				_, status := c.doHTML(t, clientA, http.MethodGet, financeOrigin+"/claims-sso", "")
				require.Equal(t, http.StatusOK, status)

				assert.Equal(t, "engineering", c.mustGetApp(t, clientA, reportsOrigin+"/claims-init-a").Department)
				assert.Equal(t, "engineering", c.mustGetApp(t, clientB, financeOrigin+"/claims-init-b").Department)

				// Remove one of two groups (leaving admins) and change department.
				idpBefore := bc.idpCounter.snapshot()
				changedAt := time.Now()
				c.setUser(email, []string{"admins"}, "research")

				elA := c.waitStatus(t, changedAt, clientA, reportsOrigin+"/claims-poll-a", http.StatusForbidden, "replica A still allowed reports after group removal")
				elB := c.waitStatus(t, changedAt, clientB, reportsOrigin+"/claims-poll-b", http.StatusForbidden, "replica B still allowed reports after group removal")
				idpDelta := bc.idpCounter.snapshot().sub(idpBefore)
				t.Logf("[bucket-%s] changed claims convergence: A=%s B=%s (post-change idp: %s)", b.name, elA, elB, idpDelta)
				// Must NOT call provider per request or poll UserInfo early (60s limit).
				assert.LessOrEqual(t, idpDelta.refreshToken, int64(2), "must not spam /oidc/token during polling")
				assert.Equal(t, int64(0), idpDelta.userInfo, "must not call /oidc/userinfo before 60s refresh age")

				for _, check := range []struct {
					client  *replicaClient
					replica string
				}{{clientA, "replica-a"}, {clientB, "replica-b"}} {
					fin := c.mustGetApp(t, check.client, financeOrigin+"/claims-after")
					assert.Equal(t, check.replica, fin.Replica)
					assert.Equal(t, "research", fin.Department)
					assert.Equal(t, "admins", fin.Groups)
				}
			})

			t.Run("live policy withdrawal and restoration converge on both replicas", func(t *testing.T) {
				charlieA, charlieB := c.signInPair(t, "charlie@company.com")
				c.assertPairReaches(t, charlieA, charlieB, reportsOrigin+"/pol-init")

				withdrawnAt := time.Now()
				c.setReportsGroup("admins")
				wdA := c.waitStatus(t, withdrawnAt, charlieA, reportsOrigin+"/pol-wd-a", http.StatusForbidden, "replica A did not apply policy withdrawal")
				wdB := c.waitStatus(t, withdrawnAt, charlieB, reportsOrigin+"/pol-wd-b", http.StatusForbidden, "replica B did not apply policy withdrawal")

				probe := uuid.NewString()
				assert.Equal(t, http.StatusForbidden, c.doJSON(t, charlieA, reportsOrigin+"/pol-denied-a/"+probe).StatusCode)
				assert.Equal(t, http.StatusForbidden, c.doJSON(t, charlieB, reportsOrigin+"/pol-denied-b/"+probe).StatusCode)
				assert.Empty(t, c.upstream.requestsWith(probe))

				restoredAt := time.Now()
				c.setReportsGroup("engineering")
				rsA := c.waitStatus(t, restoredAt, charlieA, reportsOrigin+"/pol-rs-a", http.StatusOK, "replica A did not apply policy restoration")
				rsB := c.waitStatus(t, restoredAt, charlieB, reportsOrigin+"/pol-rs-b", http.StatusOK, "replica B did not apply policy restoration")
				t.Logf("[bucket-%s] live policy convergence: withdraw A=%s B=%s; restore A=%s B=%s", b.name, wdA, wdB, rsA, rsB)
			})

			t.Run("persistent restart and outage recovery", func(t *testing.T) {
				aliceA, aliceB := c.signInPair(t, "alice@company.com")
				bobA, bobB := c.signInPair(t, "bob@company.com")

				warmAlice := c.mustGetApp(t, aliceA, reportsOrigin+"/persist-alice-a")
				require.NotEmpty(t, warmAlice.SessionID)
				assert.Equal(t, "replica-b", c.mustGetApp(t, aliceB, reportsOrigin+"/persist-alice-b").Replica)
				assert.Equal(t, "replica-b", c.mustGetApp(t, bobB, reportsOrigin+"/persist-bob-b").Replica)

				// Sign out Bob before the outage/restart and wait for B to converge.
				staleBobB := c.cloneCookies(t, bobB, c.replicaB.proxyAddr)
				bobSignOutAt := c.signOut(t, bobA, reportsOrigin)
				c.waitStatus(t, bobSignOutAt, staleBobB, reportsOrigin+"/persist-bob-poll", http.StatusUnauthorized, "replica B did not converge on Bob sign-out")

				// Every backend MUST run a real store outage and verify reads fail.
				require.NotNil(t, setOutage, "backend %s must exercise outage", b.name)
				sessKey := statecas.SessionObjectKey(warmAlice.SessionID)
				preObj, preErr := bc.adminStore.Get(t.Context(), sessKey)
				require.NoError(t, preErr, "session object %s must be readable before outage", sessKey)
				require.NotEmpty(t, preObj.Data, "session object %s must be non-empty before outage", sessKey)

				setOutage(true)
				outageCtx, cancelOutage := context.WithTimeout(t.Context(), 2*time.Second)
				_, outageErr := bc.adminStore.Get(outageCtx, sessKey)
				cancelOutage()
				require.Error(t, outageErr, "store must be unreachable during outage (file backend requires -tags statecas_faults)")
				assert.NotErrorIs(t, outageErr, statecas.ErrNotFound, "outage read must fail with store error, not ErrNotFound")
				setOutage(false)

				postObj, postErr := bc.adminStore.Get(t.Context(), sessKey)
				require.NoError(t, postErr, "session object %s must be readable again after outage ends", sessKey)
				require.NotEmpty(t, postObj.Data)

				c.replicaB.stop()
				c.replicaB.start()

				c.waitStatus(t, time.Now(), aliceB, reportsOrigin+"/persist-alice-after-b", http.StatusOK, "replica B did not recover Alice after persistent restart")
				assert.Equal(t, "replica-a", c.mustGetApp(t, aliceA, reportsOrigin+"/persist-alice-after-a").Replica)
				assert.Equal(t, http.StatusUnauthorized, c.doJSON(t, staleBobB, reportsOrigin+"/persist-bob-after-b").StatusCode)

				// Post-outage sign-out on A must still converge on B.
				staleAliceB := c.cloneCookies(t, aliceB, c.replicaB.proxyAddr)
				aliceSignOutAt := c.signOut(t, aliceA, reportsOrigin)
				el := c.waitStatus(t, aliceSignOutAt, staleAliceB, reportsOrigin+"/persist-alice-logout-b", http.StatusUnauthorized, "replica B did not converge on Alice sign-out after recovery")
				t.Logf("[bucket-%s] post-outage logout convergence on replica B: %s", b.name, el)
			})
		})
	}
}

// TestBucketParity_LogoutAndRevocationScale measures cold replica startup,
// logout, and administrative revocation convergence with 1,000 and 10,000
// existing sessions and 1,000 revocations already populated in the bucket
// (both file:// WAL and GCS emulator), plus per-prefix bucket operation counts
// proving O(1) reads, zero LIST calls on logout/revocation, and zero scaling
// of startup or revocation with session count.
func TestBucketParity_LogoutAndRevocationScale(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping bucket scale measurement in short mode")
	}

	type scaleCase struct {
		backend     string
		sessions    int
		revocations int
		accessTTL   time.Duration
	}
	cases := []scaleCase{
		{backend: "file", sessions: 1000, revocations: 1000, accessTTL: 2 * time.Second},
		{backend: "file", sessions: 10000, revocations: 1000, accessTTL: 2 * time.Second},
		{backend: "gcs-emulator", sessions: 1000, revocations: 1000, accessTTL: 2 * time.Second},
		{backend: "gcs-emulator", sessions: 10000, revocations: 1000, accessTTL: 2 * time.Second},
		// With a 1h access token, 2s OAuth refreshes do not mask warm-cache
		// sign-out (30s bound per product decision) or add grant PUTs during
		// the 5s CRL poll window.
		{backend: "gcs-emulator", sessions: 1000, revocations: 1000, accessTTL: time.Hour},
		{backend: "gcs-emulator", sessions: 10000, revocations: 1000, accessTTL: time.Hour},
	}

	for _, sc := range cases {
		name := fmt.Sprintf("%s_sessions=%d_revs=%d_access_ttl=%s", sc.backend, sc.sessions, sc.revocations, sc.accessTTL)
		t.Run(name, func(t *testing.T) {
			var (
				dsn, prefix string
				ops         *bucketOpCounter
			)
			switch sc.backend {
			case "file":
				dsn = "file://" + filepath.Join(t.TempDir(), "state")
			case "gcs-emulator":
				gcs := newLocalGCSEmulator(t)
				t.Setenv("STORAGE_EMULATOR_HOST", gcs.host())
				dsn, prefix = "gs://scale-test-bucket", "sc"
				ops = &gcs.ops
			}

			bc, startupElapsed := newMultiReplicaBucketClusterSeeded(t, dsn, prefix, sc.accessTTL, sc.sessions, sc.revocations)
			c := bc.cluster
			assert.Less(t, startupElapsed, startupBudget, "cold replica startup with %d sessions must fit within 60s budget", sc.sessions)
			t.Logf("[%s] cold 2-replica startup with %d sessions + %d revocations: %s", name, sc.sessions, sc.revocations, startupElapsed.Round(time.Millisecond))

			// 1. Measure logout convergence A -> warm B.
			aliceA, aliceB := c.signInPair(t, "alice@company.com")
			c.assertPairReaches(t, aliceA, aliceB, reportsOrigin+"/scale-warm")
			staleB := c.cloneCookies(t, aliceB, c.replicaB.proxyAddr)

			opsBefore := ops.snapshot()
			idpBefore := bc.idpCounter.snapshot()
			signOutAt := c.signOut(t, aliceA, reportsOrigin)
			var lastAllowed time.Duration
			budget := convergenceBudget
			if sc.accessTTL > convergenceBudget {
				// Sign-out commits to sessions/<sid>.enc (not crl.json), so warm B
				// allows requests up to MaxStaleness (30s) and denies on the next poll.
				budget = convergenceBudget + 500*time.Millisecond
			}
			logoutElapsed := pollUntil(t, signOutAt, budget, "scale logout did not converge on B", func() bool {
				res := c.doJSON(t, staleB, reportsOrigin+"/scale-poll-logout")
				if res.StatusCode == http.StatusOK {
					lastAllowed = time.Since(signOutAt)
					return false
				}
				return res.StatusCode == http.StatusUnauthorized
			})
			logoutOps := ops.snapshot().sub(opsBefore)
			logoutIDP := bc.idpCounter.snapshot().sub(idpBefore)
			t.Logf("[%s] logout A->warm B: last_allowed=%s first_denied=%s (bucket ops: %s; idp: %s)",
				name, lastAllowed.Round(time.Millisecond), logoutElapsed.Round(time.Millisecond), logoutOps, logoutIDP)
			assert.LessOrEqual(t, lastAllowed, convergenceBudget, "warm replica B must never allow a request past 30s after sign-out")
			assert.Equal(t, int64(0), logoutOps.lists, "logout must perform zero bucket LIST calls")
			assert.Equal(t, int64(0), logoutOps.crlPuts, "logout must not write to shared revocations/crl.json")

			// 2. Measure administrative revocation convergence A and B.
			bobA, bobB := c.signInPair(t, "bob@company.com")
			warmBob := c.mustGetApp(t, bobA, reportsOrigin+"/scale-rev-warm-a")
			assert.Equal(t, "replica-b", c.mustGetApp(t, bobB, reportsOrigin+"/scale-rev-warm-b").Replica)

			opsBefore = ops.snapshot()
			revokedAt := time.Now()
			bc.revokeSessionAdmin(t, warmBob.SessionID)
			revA := c.waitStatus(t, revokedAt, bobA, reportsOrigin+"/scale-rev-a", http.StatusUnauthorized, "scale admin rev A")
			revB := c.waitStatus(t, revokedAt, bobB, reportsOrigin+"/scale-rev-b", http.StatusUnauthorized, "scale admin rev B")
			revOps := ops.snapshot().sub(opsBefore)
			t.Logf("[%s] admin revocation: A=%s B=%s (bucket ops: %s)", name, revA.Round(time.Millisecond), revB.Round(time.Millisecond), revOps)
			assert.Equal(t, int64(0), revOps.lists, "admin revocation must perform zero bucket LIST calls")
			if ops != nil {
				assert.Equal(t, int64(1), revOps.crlPuts, "admin revocation must perform exactly 1 CRL PUT regardless of session count")
			}
			if sc.accessTTL >= time.Hour && ops != nil {
				assert.Equal(t, int64(1), revOps.puts, "admin revocation with non-expiring token must do only 1 total PUT")
			}
		})
	}
}

// TestBucketParity_ProviderRequestCounts_DatabrokerVsBucket measures exact
// mockidp request counts (/oidc/token auth_code vs refresh_token and
// /oidc/userinfo) for both databroker and bucket paths on the changed-claims
// and logout cases.
func TestBucketParity_ProviderRequestCounts_DatabrokerVsBucket(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping provider count measurement in short mode")
	}

	runCase := func(t *testing.T, label string, c *multiReplicaCluster, idpCounter *idpCountingProxy) {
		t.Helper()
		// 1. Changed claims (2s access token lifetime)
		email := fmt.Sprintf("cnt-%s@company.com", uuid.NewString()[:8])
		c.setUser(email, []string{"engineering", "admins"}, "engineering")
		beforeSignIn := idpCounter.snapshot()
		clientA, clientB := c.signInPair(t, email)
		_, status := c.doHTML(t, clientA, http.MethodGet, financeOrigin+"/claims-sso", "")
		require.Equal(t, http.StatusOK, status)
		assert.Equal(t, "engineering", c.mustGetApp(t, clientA, reportsOrigin+"/cnt-init-a").Department)
		assert.Equal(t, "engineering", c.mustGetApp(t, clientB, financeOrigin+"/cnt-init-b").Department)
		signInDelta := idpCounter.snapshot().sub(beforeSignIn)

		beforeChange := idpCounter.snapshot()
		changedAt := time.Now()
		c.setUser(email, []string{"admins"}, "research")
		elA := c.waitStatus(t, changedAt, clientA, reportsOrigin+"/cnt-poll-a", http.StatusForbidden, "A did not see changed claims")
		elB := c.waitStatus(t, changedAt, clientB, reportsOrigin+"/cnt-poll-b", http.StatusForbidden, "B did not see changed claims")
		changeDelta := idpCounter.snapshot().sub(beforeChange)
		t.Logf("[%s] changed-claims (AccessTokenLifetime=2s): A=%s B=%s | sign-in idp=(%s) | post-change idp=(%s)",
			label, elA, elB, signInDelta, changeDelta)

		// 2. Logout
		aliceA, aliceB := c.signInPair(t, "alice@company.com")
		c.assertPairReaches(t, aliceA, aliceB, reportsOrigin+"/cnt-warm")
		staleB := c.cloneCookies(t, aliceB, c.replicaB.proxyAddr)
		beforeLogout := idpCounter.snapshot()
		signOutAt := c.signOut(t, aliceA, reportsOrigin)
		elLogout := c.waitStatus(t, signOutAt, staleB, reportsOrigin+"/cnt-logout-b", http.StatusUnauthorized, "B did not see logout")
		logoutDelta := idpCounter.snapshot().sub(beforeLogout)
		t.Logf("[%s] logout A->warm B: %s | post-signout idp=(%s)", label, elLogout, logoutDelta)
	}

	t.Run("databroker-memory", func(t *testing.T) {
		certDir := filepath.Join(testutil.ModRoot(), "integration", "tpl", "files")
		caBytes, err := os.ReadFile(filepath.Join(certDir, "ca.pem"))
		require.NoError(t, err)
		caPool := x509.NewCertPool()
		require.True(t, caPool.AppendCertsFromPEM(caBytes))

		idp := mockidp.New(mockidp.Config{AccessTokenLifetime: 2 * time.Second})
		idpProxy := newIDPCountingProxy(t, idp.Start(t))
		c := &multiReplicaCluster{
			t:            t,
			tmpDir:       t.TempDir(),
			certDir:      certDir,
			caPool:       caPool,
			sharedKey:    cryptutil.NewKey(),
			cookieKeyB64: cryptutil.NewBase64Key(),
			storageType:  config.StorageInMemoryName,
			reportsGroup: "engineering",
			idp:          idp,
			idpURL:       idpProxy.srv.URL,
			upstream:     newUpstreamRecorder(t),
		}
		c.setUser("alice@company.com", []string{"engineering", "admins"}, "engineering")
		c.databroker = c.newProc("databroker", func(p *pomeriumProc) map[string]any { return c.procConfig(p, "", "databroker", "") })
		c.databroker.start()
		dbURL := "http://" + c.databroker.grpcAddr
		c.replicaA = c.newProc("replica-a", func(p *pomeriumProc) map[string]any {
			return c.procConfig(p, "replica-a", "authenticate,authorize,proxy", dbURL)
		})
		c.replicaB = c.newProc("replica-b", func(p *pomeriumProc) map[string]any {
			return c.procConfig(p, "replica-b", "authenticate,authorize,proxy", dbURL)
		})
		c.replicaA.start()
		c.replicaB.start()
		runCase(t, "databroker-memory", c, idpProxy)
	})

	t.Run("bucket-file", func(t *testing.T) {
		dsn := "file://" + filepath.Join(t.TempDir(), "state")
		bc := newMultiReplicaBucketCluster(t, dsn, "", 2*time.Second)
		runCase(t, "bucket-file", bc.cluster, bc.idpCounter)
	})

	t.Run("bucket-gcs-emulator", func(t *testing.T) {
		gcs := newLocalGCSEmulator(t)
		t.Setenv("STORAGE_EMULATOR_HOST", gcs.host())
		bc := newMultiReplicaBucketCluster(t, "gs://cnt-test-bucket", "cnt", 2*time.Second)
		runCase(t, "bucket-gcs-emulator", bc.cluster, bc.idpCounter)
	})
}

// --- Bucket cluster harness ---

type idpCounts struct {
	authCode     int64
	refreshToken int64
	userInfo     int64
}

func (a idpCounts) sub(b idpCounts) idpCounts {
	return idpCounts{
		authCode:     a.authCode - b.authCode,
		refreshToken: a.refreshToken - b.refreshToken,
		userInfo:     a.userInfo - b.userInfo,
	}
}

func (a idpCounts) String() string {
	return fmt.Sprintf("auth_code=%d refresh_token=%d userinfo=%d", a.authCode, a.refreshToken, a.userInfo)
}

type idpCountingProxy struct {
	srv          *httptest.Server
	authCode     atomic.Int64
	refreshToken atomic.Int64
	userInfo     atomic.Int64
}

func newIDPCountingProxy(t *testing.T, targetRaw string) *idpCountingProxy {
	t.Helper()
	target, err := url.Parse(targetRaw)
	require.NoError(t, err)
	rp := httputil.NewSingleHostReverseProxy(target)
	p := &idpCountingProxy{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/oidc/userinfo":
			p.userInfo.Add(1)
		case "/oidc/token":
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(body))
			if vals, perr := url.ParseQuery(string(body)); perr == nil {
				switch vals.Get("grant_type") {
				case "refresh_token":
					p.refreshToken.Add(1)
				case "authorization_code":
					p.authCode.Add(1)
				}
			}
		}
		// Keep Host pointing to the proxy so discovery URLs route back through p.srv.
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *idpCountingProxy) snapshot() idpCounts {
	if p == nil {
		return idpCounts{}
	}
	return idpCounts{
		authCode:     p.authCode.Load(),
		refreshToken: p.refreshToken.Load(),
		userInfo:     p.userInfo.Load(),
	}
}

type bucketOps struct {
	gets      int64
	puts      int64
	deletes   int64
	lists     int64
	crlPuts   int64
	sessPuts  int64
	grantPuts int64
}

func (a bucketOps) sub(b bucketOps) bucketOps {
	return bucketOps{
		gets:      a.gets - b.gets,
		puts:      a.puts - b.puts,
		deletes:   a.deletes - b.deletes,
		lists:     a.lists - b.lists,
		crlPuts:   a.crlPuts - b.crlPuts,
		sessPuts:  a.sessPuts - b.sessPuts,
		grantPuts: a.grantPuts - b.grantPuts,
	}
}

func (a bucketOps) String() string {
	return fmt.Sprintf("get=%d put=%d(crl=%d,sess=%d,grant=%d) del=%d list=%d",
		a.gets, a.puts, a.crlPuts, a.sessPuts, a.grantPuts, a.deletes, a.lists)
}

type bucketOpCounter struct {
	gets      atomic.Int64
	puts      atomic.Int64
	deletes   atomic.Int64
	lists     atomic.Int64
	crlPuts   atomic.Int64
	sessPuts  atomic.Int64
	grantPuts atomic.Int64
}

func (c *bucketOpCounter) snapshot() bucketOps {
	if c == nil {
		return bucketOps{}
	}
	return bucketOps{
		gets:      c.gets.Load(),
		puts:      c.puts.Load(),
		deletes:   c.deletes.Load(),
		lists:     c.lists.Load(),
		crlPuts:   c.crlPuts.Load(),
		sessPuts:  c.sessPuts.Load(),
		grantPuts: c.grantPuts.Load(),
	}
}

func (c *bucketOpCounter) recordPutKey(objName string) {
	if c == nil {
		return
	}
	switch {
	case strings.Contains(objName, "revocations/"):
		c.crlPuts.Add(1)
	case strings.Contains(objName, "sessions/"):
		c.sessPuts.Add(1)
	case strings.Contains(objName, "grants/"):
		c.grantPuts.Add(1)
	}
}

func (c *bucketOpCounter) record(r *http.Request) {
	if c == nil {
		return
	}
	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/storage/v1/b/") && strings.HasSuffix(r.URL.Path, "/o"):
		c.lists.Add(1)
	case r.Method == http.MethodGet:
		c.gets.Add(1)
	case r.Method == http.MethodPost || r.Method == http.MethodPut:
		c.puts.Add(1)
		if name := r.URL.Query().Get("name"); name != "" {
			c.recordPutKey(name)
		}
	case r.Method == http.MethodDelete:
		c.deletes.Add(1)
	}
}

type multiReplicaBucketCluster struct {
	cluster    *multiReplicaCluster
	dsn        string
	prefix     string
	adminStore statecas.Store
	adminRev   *statecas.RevocationList
	idpCounter *idpCountingProxy
}

func newMultiReplicaBucketCluster(t *testing.T, dsn, prefix string, tokenTTL time.Duration) *multiReplicaBucketCluster {
	bc, _ := newMultiReplicaBucketClusterSeeded(t, dsn, prefix, tokenTTL, 0, 0)
	return bc
}

func newMultiReplicaBucketClusterSeeded(t *testing.T, dsn, prefix string, tokenTTL time.Duration, seedSessions, seedRevocations int) (*multiReplicaBucketCluster, time.Duration) {
	t.Helper()

	certDir := filepath.Join(testutil.ModRoot(), "integration", "tpl", "files")
	caBytes, err := os.ReadFile(filepath.Join(certDir, "ca.pem"))
	require.NoError(t, err)
	caPool := x509.NewCertPool()
	require.True(t, caPool.AppendCertsFromPEM(caBytes))

	sharedKey := cryptutil.NewKey()
	idp := mockidp.New(mockidp.Config{AccessTokenLifetime: tokenTTL})
	rawIDPURL := idp.Start(t)
	idpProxy := newIDPCountingProxy(t, rawIDPURL)

	c := &multiReplicaCluster{
		t:            t,
		tmpDir:       t.TempDir(),
		certDir:      certDir,
		caPool:       caPool,
		sharedKey:    sharedKey,
		cookieKeyB64: cryptutil.NewBase64Key(),
		storageType:  config.StorageNoneName,
		storageDSN:   dsn,
		reportsGroup: "engineering",
		idp:          idp,
		idpURL:       idpProxy.srv.URL,
		upstream:     newUpstreamRecorder(t),
	}
	c.setUser("alice@company.com", []string{"engineering", "admins"}, "engineering")
	c.setUser("bob@company.com", []string{"engineering"}, "product")
	c.setUser("charlie@company.com", []string{"engineering"}, "engineering")

	// Initialize deployment state once (matching `pomerium-migrate init-state`).
	ctx := t.Context()
	adminStore, err := statecas.Open(ctx, dsn, statecas.OpenOptions{
		Prefix:        prefix,
		EncryptionKey: sharedKey,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = adminStore.Close() })

	adminRev := statecas.NewRevocationList(adminStore, 5*time.Second, 30*time.Second, false)
	require.NoError(t, adminRev.Bootstrap(ctx))
	require.NoError(t, statecas.WriteDeploymentComplete(ctx, adminStore, statecas.DeploymentState{
		Epoch:            adminRev.Epoch(),
		RevocationShards: 1,
		PrimaryKeyID:     statecas.DeriveKeyID(sharedKey),
		Completed:        true,
	}))

	// Keep adminRev fresh in the background (matching a running replica/admin
	// client) while seeding thousands of records before starting Core replicas.
	syncCtx, cancelSync := context.WithCancel(ctx)
	syncDone := adminRev.StartBackgroundSync(syncCtx)
	t.Cleanup(func() {
		cancelSync()
		<-syncDone
	})

	if seedSessions > 0 || seedRevocations > 0 {
		seedStart := time.Now()
		scCache, err := statecas.NewSessionCache(syncCtx, adminRev)
		require.NoError(t, err)
		now := time.Now().UTC()
		for i := range seedSessions {
			sid := fmt.Sprintf("seed-sess-%05d", i)
			h := session.NewHandle("idp")
			h.Id = sid
			h.UserId = fmt.Sprintf("seed-user-%05d", i)
			s := session.Create("idp", sid, h.UserId, now, time.Hour)
			require.NoError(t, scCache.Save(ctx, h, &statecas.SessionView{
				Session: s,
				User:    &user.User{Id: h.UserId},
			}))
		}
		var revWG sync.WaitGroup
		for i := range seedRevocations {
			sid := fmt.Sprintf("rev-seed-%05d", i)
			revWG.Go(func() {
				_ = adminRev.RevokeSession(ctx, sid, "scale-seed", time.Hour)
			})
		}
		revWG.Wait()
		crlObj, err := adminStore.Get(ctx, "revocations/crl.json")
		require.NoError(t, err)
		t.Logf("seeded %d sessions + %d revocations before startup in %s (crl.json=%d bytes)",
			seedSessions, seedRevocations, time.Since(seedStart).Round(time.Millisecond), len(crlObj.Data))
	}

	bc := &multiReplicaBucketCluster{
		cluster:    c,
		dsn:        dsn,
		prefix:     prefix,
		adminStore: adminStore,
		adminRev:   adminRev,
		idpCounter: idpProxy,
	}

	startAt := time.Now()
	c.replicaA = c.newProc("replica-a", func(p *pomeriumProc) map[string]any { return bc.procConfig(p, "replica-a") })
	c.replicaB = c.newProc("replica-b", func(p *pomeriumProc) map[string]any { return bc.procConfig(p, "replica-b") })
	c.replicaA.start()
	c.replicaB.start()
	return bc, time.Since(startAt)
}

func (bc *multiReplicaBucketCluster) procConfig(p *pomeriumProc, replicaName string) map[string]any {
	c := bc.cluster
	cfg := map[string]any{
		"services":                   "all",
		"address":                    p.proxyAddr,
		"grpc_address":               p.grpcAddr,
		"grpc_insecure":              true,
		"envoy_admin_address":        p.adminAddr,
		"health_check_addr":          p.healthAddr,
		"autocert":                   false,
		"log_level":                  "info",
		"proxy_log_level":            "warn",
		"certificate_file":           filepath.Join(c.certDir, "trusted.pem"),
		"certificate_key_file":       filepath.Join(c.certDir, "trusted-key.pem"),
		"certificate_authority_file": filepath.Join(c.certDir, "ca.pem"),
		"shared_secret":              base64.StdEncoding.EncodeToString(c.sharedKey),
		"cookie_secret":              c.cookieKeyB64,
		"authenticate_service_url":   "https://authenticate.localhost.pomerium.io",
		"idp_provider":               "oidc",
		"idp_provider_url":           c.idpURL,
		"idp_client_id":              "test-client",
		"idp_client_secret":          "test-secret",
		"idp_scopes":                 []string{"openid", "profile", "email", "groups", "offline_access"},
		"databroker_storage_type":    config.StorageNoneName,
		"state_storage_dsn":          bc.dsn,
		"jwt_claims_headers": map[string]string{
			"X-Pomerium-Claim-Email":      "email",
			"X-Pomerium-Claim-Groups":     "groups",
			"X-Pomerium-Claim-Department": "department",
		},
	}
	if bc.prefix != "" {
		cfg["state_storage_prefix"] = bc.prefix
	}
	route := func(host, app, group string) map[string]any {
		return map[string]any{
			"from":                  host,
			"to":                    c.upstream.srv.URL,
			"pass_identity_headers": true,
			"set_request_headers":   map[string]string{"X-Test-Replica": replicaName, "X-Test-App": app},
			"policy":                []map[string]any{{"allow": map[string]any{"or": []map[string]any{{"claim/groups": group}}}}},
		}
	}
	cfg["routes"] = []map[string]any{
		route(reportsOrigin, "reports", c.reportsGroup),
		route(financeOrigin, "finance", "admins"),
	}
	return cfg
}

func (bc *multiReplicaBucketCluster) revokeSessionAdmin(t *testing.T, sessionID string) {
	t.Helper()
	require.NoError(t, bc.adminRev.RevokeSession(t.Context(), sessionID, "admin-revocation", time.Hour))
}

// --- Independent fsouza/fake-gcs-server container (testcontainers) ---

func startFakeGCSServer(t *testing.T, bucketName string) (host string, toggleOutage func(bool), ops *bucketOpCounter) {
	t.Helper()
	useGCSTestTracer(t)

	ctx := t.Context()
	container, err := testcontainers.Run(ctx, fakeGCSServerImage,
		testcontainers.WithExposedPorts("4443/tcp"),
		testcontainers.WithCmd("-scheme", "http", "-port", "4443", "-backend", "memory"),
		testcontainers.WithWaitStrategy(wait.ForHTTP("/storage/v1/b").WithPort("4443/tcp")),
	)
	require.NoError(t, err, "start fsouza/fake-gcs-server container")
	t.Cleanup(func() {
		_ = testcontainers.TerminateContainer(container)
	})

	cHost, err := container.Host(ctx)
	require.NoError(t, err)
	cPort, err := container.MappedPort(ctx, "4443/tcp")
	require.NoError(t, err)
	backendURL, err := url.Parse(fmt.Sprintf("http://%s:%s", cHost, cPort.Port()))
	require.NoError(t, err)

	// Create the bucket in fake-gcs-server.
	createReq, err := http.NewRequestWithContext(ctx, http.MethodPost, backendURL.String()+"/storage/v1/b",
		strings.NewReader(fmt.Sprintf(`{"name":%q}`, bucketName)))
	require.NoError(t, err)
	createReq.Header.Set("Content-Type", "application/json")
	createResp, err := http.DefaultClient.Do(createReq)
	require.NoError(t, err)
	_, _ = io.ReadAll(createResp.Body)
	createResp.Body.Close()
	require.Less(t, createResp.StatusCode, 300, "create bucket in fake-gcs-server failed: %d", createResp.StatusCode)

	var outage atomic.Bool
	counter := &bucketOpCounter{}
	rp := httputil.NewSingleHostReverseProxy(backendURL)
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		counter.record(r)
		if outage.Load() {
			http.Error(w, `{"error":{"code":503,"message":"injected bucket outage"}}`, http.StatusServiceUnavailable)
			return
		}
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(proxySrv.Close)

	return strings.TrimPrefix(proxySrv.URL, "http://"), func(down bool) { outage.Store(down) }, counter
}

// --- Self-contained local HTTP GCS emulator (zero-Docker fault injection) ---

type localGCSObj struct {
	gen  int64
	data []byte
}

type localGCSEmulator struct {
	srv     *httptest.Server
	mu      sync.Mutex
	nextGen int64
	objects map[string]localGCSObj
	outage  atomic.Bool
	ops     bucketOpCounter
}

// The GCS SDK uses the global provider. Scope the override to each fixture
// so earlier testenv tests can keep their panic tracer outside the fixture.
func useGCSTestTracer(t *testing.T) {
	t.Helper()
	prev := otel.GetTracerProvider()
	otel.SetTracerProvider(noop.NewTracerProvider())
	t.Cleanup(func() { otel.SetTracerProvider(prev) })
}

func newLocalGCSEmulator(t *testing.T) *localGCSEmulator {
	t.Helper()
	useGCSTestTracer(t)
	g := &localGCSEmulator{objects: make(map[string]localGCSObj)}
	g.srv = httptest.NewServer(http.HandlerFunc(g.handle))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *localGCSEmulator) host() string {
	return strings.TrimPrefix(g.srv.URL, "http://")
}

func (g *localGCSEmulator) handle(w http.ResponseWriter, r *http.Request) {
	g.ops.record(r)
	if g.outage.Load() {
		http.Error(w, `{"error":{"code":503,"message":"injected bucket outage"}}`, http.StatusServiceUnavailable)
		return
	}
	path := r.URL.Path
	switch {
	case r.Method == http.MethodPost && strings.HasPrefix(path, "/upload/storage/v1/b/"):
		var objName string
		var payload []byte
		ct := r.Header.Get("Content-Type")
		if mediaType, params, err := mime.ParseMediaType(ct); err == nil && strings.HasPrefix(mediaType, "multipart/") {
			mr := multipart.NewReader(r.Body, params["boundary"])
			for partIdx := 0; ; partIdx++ {
				p, perr := mr.NextPart()
				if perr == io.EOF {
					break
				}
				if perr != nil {
					http.Error(w, perr.Error(), http.StatusBadRequest)
					return
				}
				b, _ := io.ReadAll(p)
				if partIdx == 0 {
					var meta struct {
						Name string `json:"name"`
					}
					_ = json.Unmarshal(b, &meta)
					objName = meta.Name
				} else {
					payload = b
				}
			}
		} else {
			objName = r.URL.Query().Get("name")
			payload, _ = io.ReadAll(r.Body)
		}
		if objName == "" {
			http.Error(w, "missing object name", http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("name") == "" {
			g.ops.recordPutKey(objName)
		}
		g.mu.Lock()
		cur, exists := g.objects[objName]
		if igm := r.URL.Query().Get("ifGenerationMatch"); igm != "" {
			want, _ := strconv.ParseInt(igm, 10, 64)
			if want == 0 && exists {
				g.mu.Unlock()
				http.Error(w, `{"error":{"code":412,"message":"precondition failed"}}`, http.StatusPreconditionFailed)
				return
			}
			if want != 0 && (!exists || cur.gen != want) {
				g.mu.Unlock()
				http.Error(w, `{"error":{"code":412,"message":"precondition failed"}}`, http.StatusPreconditionFailed)
				return
			}
		}
		g.nextGen++
		gen := g.nextGen
		g.objects[objName] = localGCSObj{gen: gen, data: append([]byte(nil), payload...)}
		g.mu.Unlock()
		crc := crc32.Checksum(payload, crc32.MakeTable(crc32.Castagnoli))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":       objName,
			"generation": strconv.FormatInt(gen, 10),
			"size":       strconv.Itoa(len(payload)),
			"crc32c":     base64.StdEncoding.EncodeToString(binary.BigEndian.AppendUint32(nil, crc)),
		})

	case r.Method == http.MethodGet && strings.HasPrefix(path, "/storage/v1/b/") && strings.HasSuffix(path, "/o"):
		prefix := r.URL.Query().Get("prefix")
		g.mu.Lock()
		var items []map[string]any
		for name, obj := range g.objects {
			if strings.HasPrefix(name, prefix) {
				items = append(items, map[string]any{
					"name":       name,
					"generation": strconv.FormatInt(obj.gen, 10),
					"size":       strconv.Itoa(len(obj.data)),
				})
			}
		}
		g.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"items": items})

	case r.Method == http.MethodGet && strings.HasPrefix(path, "/storage/v1/b/") && strings.Contains(path, "/o/"):
		raw := r.URL.EscapedPath()
		idx := strings.Index(raw, "/o/")
		objName, _ := url.PathUnescape(raw[idx+3:])
		g.mu.Lock()
		obj, ok := g.objects[objName]
		g.mu.Unlock()
		if !ok {
			http.Error(w, `{"error":{"code":404,"message":"not found"}}`, http.StatusNotFound)
			return
		}
		if r.URL.Query().Get("alt") == "media" {
			if genStr := r.URL.Query().Get("generation"); genStr != "" {
				if want, perr := strconv.ParseInt(genStr, 10, 64); perr == nil && want != obj.gen {
					http.Error(w, `{"error":{"code":404,"message":"generation not found"}}`, http.StatusNotFound)
					return
				}
			}
			w.Header().Set("x-goog-generation", strconv.FormatInt(obj.gen, 10))
			w.Header().Set("Content-Length", strconv.Itoa(len(obj.data)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(obj.data)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":       objName,
			"generation": strconv.FormatInt(obj.gen, 10),
			"size":       strconv.Itoa(len(obj.data)),
		})

	case r.Method == http.MethodGet:
		trimmed := strings.TrimPrefix(r.URL.EscapedPath(), "/")
		slash := strings.IndexByte(trimmed, '/')
		if slash < 0 {
			http.NotFound(w, r)
			return
		}
		objName, _ := url.PathUnescape(trimmed[slash+1:])
		g.mu.Lock()
		obj, ok := g.objects[objName]
		g.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		if genStr := r.URL.Query().Get("generation"); genStr != "" {
			if want, perr := strconv.ParseInt(genStr, 10, 64); perr == nil && want != obj.gen {
				http.NotFound(w, r)
				return
			}
		}
		w.Header().Set("x-goog-generation", strconv.FormatInt(obj.gen, 10))
		w.Header().Set("Content-Length", strconv.Itoa(len(obj.data)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(obj.data)

	case r.Method == http.MethodDelete && strings.HasPrefix(path, "/storage/v1/b/") && strings.Contains(path, "/o/"):
		raw := r.URL.EscapedPath()
		idx := strings.Index(raw, "/o/")
		objName, _ := url.PathUnescape(raw[idx+3:])
		g.mu.Lock()
		cur, ok := g.objects[objName]
		if !ok {
			g.mu.Unlock()
			http.Error(w, `{"error":{"code":404,"message":"not found"}}`, http.StatusNotFound)
			return
		}
		if igm := r.URL.Query().Get("ifGenerationMatch"); igm != "" {
			want, _ := strconv.ParseInt(igm, 10, 64)
			if cur.gen != want {
				g.mu.Unlock()
				http.Error(w, `{"error":{"code":412,"message":"precondition failed"}}`, http.StatusPreconditionFailed)
				return
			}
		}
		delete(g.objects, objName)
		g.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)

	default:
		http.Error(w, "unsupported emulator route: "+r.Method+" "+path, http.StatusNotImplemented)
	}
}
