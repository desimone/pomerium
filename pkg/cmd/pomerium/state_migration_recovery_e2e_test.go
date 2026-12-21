package pomerium_test

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/volatiletech/null/v9"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/statemigrate"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/protoutil"
)

func TestStateful_MigrationKeyRotationBackupRestoreAndRollback_WALAndHA(t *testing.T) {
	pomBin := buildOrFindPomeriumBinary(t)
	migBin := buildMigrateBinary(t)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "user="+r.Header.Get("X-Pomerium-Claim-Email"))
	}))
	defer upstream.Close()

	runMode := func(t *testing.T, mode string) {
		ctx := t.Context()
		key1 := make([]byte, 32)
		key2 := make([]byte, 32)
		wrongKey := make([]byte, 32)
		cookieSecret := make([]byte, 32)
		_, _ = rand.Read(key1)
		_, _ = rand.Read(key2)
		_, _ = rand.Read(wrongKey)
		_, _ = rand.Read(cookieSecret)

		key1B64 := base64.StdEncoding.EncodeToString(key1)
		key2B64 := base64.StdEncoding.EncodeToString(key2)
		wrongB64 := base64.StdEncoding.EncodeToString(wrongKey)
		cookieB64 := base64.StdEncoding.EncodeToString(cookieSecret)

		// 1. Seed a populated legacy Pebble DataBroker with SA1 (stays active) and SA2 (will be revoked).
		pebbleDir := filepath.Join(t.TempDir(), "pebble")
		legacy, err := statemigrate.OpenLegacyBackend(ctx, "file", pebbleDir)
		require.NoError(t, err)
		now := time.Now().UTC()
		exp := now.Add(24 * time.Hour)
		sa1 := &user.ServiceAccount{Id: "sa-mig-1", UserId: "u-mig-1", IssuedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(exp)}
		sa2 := &user.ServiceAccount{Id: "sa-mig-2", UserId: "u-mig-2", IssuedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(exp)}
		u1 := &user.User{Id: "u-mig-1", Email: "alice@example.com"}
		u2 := &user.User{Id: "u-mig-2", Email: "bob@example.com"}
		_, err = legacy.Put(ctx, []*databroker.Record{
			{Type: protoutil.GetTypeURL(u1), Id: u1.Id, Data: protoutil.NewAny(u1)},
			{Type: protoutil.GetTypeURL(u2), Id: u2.Id, Data: protoutil.NewAny(u2)},
			{Type: protoutil.GetTypeURL(sa1), Id: sa1.Id, Data: protoutil.NewAny(sa1)},
			{Type: protoutil.GetTypeURL(sa2), Id: sa2.Id, Data: protoutil.NewAny(sa2)},
		})
		require.NoError(t, err)
		require.NoError(t, legacy.Close())

		// Service account JWTs signed with shared_secret (note: service account JWT verification
		// uses shared_secret; here we test state encryption key rotation by updating shared_secret
		// on Pomerium after rotate-keys and re-signing or checking rotated state readability).
		jwtSA1Key1, err := cryptutil.SignServiceAccount(key1, sa1.Id, sa1.UserId, now, null.TimeFrom(exp))
		require.NoError(t, err)
		jwtSA2Key1, err := cryptutil.SignServiceAccount(key1, sa2.Id, sa2.UserId, now, null.TimeFrom(exp))
		require.NoError(t, err)
		jwtSA1Key2, err := cryptutil.SignServiceAccount(key2, sa1.Id, sa1.UserId, now, null.TimeFrom(exp))
		require.NoError(t, err)
		jwtSA2Key2, err := cryptutil.SignServiceAccount(key2, sa2.Id, sa2.UserId, now, null.TimeFrom(exp))
		require.NoError(t, err)

		var dsn, prefix string
		var extraEnv []string
		var walDir string
		if mode == "wal" {
			walDir = filepath.Join(t.TempDir(), "wal")
			dsn = "file://" + walDir
		} else {
			gcs := newTestGCSServer(t)
			dsn = "gs://pomerium-mig-bucket"
			prefix = "mig-ha"
			extraEnv = []string{
				"STORAGE_EMULATOR_HOST=" + gcs.host(),
				"GOOGLE_CLOUD_PROJECT=test-project",
			}
		}

		runMigrate := func(secret, keyID string, moreEnv []string, args ...string) ([]byte, error) {
			cmd := exec.CommandContext(ctx, migBin, args...)
			cmd.Env = append(os.Environ(),
				"SHARED_SECRET="+secret,
				"STATE_STORAGE_DSN="+dsn,
				"STATE_STORAGE_PREFIX="+prefix,
				"STATE_ENCRYPTION_KEY_ID="+keyID,
			)
			cmd.Env = append(cmd.Env, extraEnv...)
			cmd.Env = append(cmd.Env, moreEnv...)
			return cmd.CombinedOutput()
		}

		// 2. Import populated Pebble into statecas under key1.
		out, err := runMigrate(key1B64, "k1", nil, "import-legacy",
			"--source-type", "file", "--source-dsn", pebbleDir, "--target-dsn", dsn)
		require.NoError(t, err, "import-legacy failed: %s", string(out))

		startPomerium := func(t *testing.T, useDSN, secret, keyID string) (int, func()) {
			httpPort := freePort(t)
			grpcPort := freePort(t)
			healthPort := freePort(t)
			cfgPath := filepath.Join(t.TempDir(), "config.yaml")
			cfgYAML := fmt.Sprintf(`address: "127.0.0.1:%d"
grpc_address: "127.0.0.1:%d"
health_check_addr: "127.0.0.1:%d"
insecure_server: true
authenticate_service_url: "https://authenticate.localhost.pomerium.io:%d"
authenticate_internal_service_url: "http://127.0.0.1:%d"
idp_provider: oidc
idp_provider_url: "https://accounts.google.com"
idp_client_id: "test-client"
idp_client_secret: "test-secret"
shared_secret: %q
cookie_secret: %q
databroker_storage_type: none
state_storage_dsn: %q
state_storage_prefix: %q
state_encryption_key_id: %q
state_revocation_sync_interval: 250ms
state_revocation_max_staleness: 10s
routes:
  - from: "http://app.localhost.pomerium.io:%d"
    to: %q
    policy:
      - allow:
          or:
            - user:
                is: "u-mig-1"
            - user:
                is: "u-mig-2"
`, httpPort, grpcPort, healthPort, httpPort, httpPort, secret, cookieB64, useDSN, prefix, keyID, httpPort, upstream.URL)
			require.NoError(t, os.WriteFile(cfgPath, []byte(cfgYAML), 0o600))

			var logs syncBuffer
			stop := startTestPomeriumProcess(t, pomBin, cfgPath, extraEnv, &logs)
			waitReplicaReady(t, "pomerium", healthPort, 30*time.Second, &logs)
			return httpPort, stop
		}

		doReq := func(port int, jwt string) int {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", port), nil)
			require.NoError(t, err)
			req.Host = fmt.Sprintf("app.localhost.pomerium.io:%d", port)
			req.Header.Set("Authorization", "Bearer Pomerium-"+jwt)
			client := &http.Client{
				Timeout: 5 * time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
			resp, err := client.Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			_, _ = io.ReadAll(resp.Body)
			return resp.StatusCode
		}

		// 3. Boot built Pomerium with k1; both migrated SA1 and SA2 succeed!
		port1, stop1 := startPomerium(t, dsn, key1B64, "k1")
		require.Equal(t, http.StatusOK, doReq(port1, jwtSA1Key1))
		require.Equal(t, http.StatusOK, doReq(port1, jwtSA2Key1))

		// 4. Revoke SA2 via pomerium-migrate CLI and verify live rejection.
		out, err = runMigrate(key1B64, "k1", nil, "service-account", "revoke", "--id", "sa-mig-2")
		require.NoError(t, err, "revoke sa2 failed: %s", string(out))
		require.NotEqual(t, http.StatusOK, doReq(port1, jwtSA2Key1), "revoked SA2 must be rejected")
		stop1()

		// 5. Rotate all encrypted objects from k1 -> k2 via pomerium-migrate rotate-keys.
		out, err = runMigrate(key2B64, "k2", []string{"OLD_SHARED_SECRET=" + key1B64},
			"rotate-keys", "--old-key-id", "k1")
		require.NoError(t, err, "rotate-keys failed: %s", string(out))

		// 6. For WAL mode, also run encrypted backup-sqlite, verify wrong key fails restore,
		// and restore into a brand-new directory before booting Pomerium on ONLY k2!
		finalDSN := dsn
		if mode == "wal" {
			backupPath := filepath.Join(t.TempDir(), "wal-backup.enc")
			out, err = runMigrate(key2B64, "k2", nil, "backup-sqlite", "--source", walDir, "--dest", backupPath)
			require.NoError(t, err, "backup-sqlite failed: %s", string(out))

			badDir := filepath.Join(t.TempDir(), "bad-restore")
			_, err = runMigrate(wrongB64, "wrong", nil, "restore-sqlite", "--backup", backupPath, "--target", badDir)
			require.Error(t, err, "wrong key must fail restore-sqlite")

			restoredDir := filepath.Join(t.TempDir(), "restored-wal")
			out, err = runMigrate(key2B64, "k2", nil, "restore-sqlite", "--backup", backupPath, "--target", restoredDir)
			require.NoError(t, err, "restore-sqlite failed: %s", string(out))
			require.Contains(t, string(out), "sa-mig-1", "restore-sqlite must list disabled service account IDs")
			require.Contains(t, string(out), "must be applied again", "restore-sqlite must warn that post-backup user blocks must be applied again")
			finalDSN = "file://" + restoredDir
		} else {
			// Exercise bucket restore-cutoff command on HA bucket as well.
			out, err = runMigrate(key2B64, "k2", nil, "restore-cutoff")
			require.NoError(t, err, "restore-cutoff failed: %s", string(out))
			require.Contains(t, string(out), "sa-mig-1", "restore-cutoff must list disabled service account IDs")
			require.Contains(t, string(out), "must be applied again", "restore-cutoff must warn that post-backup user blocks must be applied again")
		}

		// 7. Boot built Pomerium with ONLY k2 (k1 completely gone!).
		port2, stop2 := startPomerium(t, finalDSN, key2B64, "k2")
		defer stop2()
		// Restored service accounts start disabled until operator explicitly enables them.
		require.NotEqual(t, http.StatusOK, doReq(port2, jwtSA1Key2), "restored sa-mig-1 must be disabled until operator enables it")
		// Re-enabling a revoked SA must fail.
		_, err = runMigrate(key2B64, "k2", []string{"STATE_STORAGE_DSN=" + finalDSN}, "service-account", "enable", "--id", "sa-mig-2")
		require.Error(t, err, "revoked sa-mig-2 must not be re-enableable")
		// Re-enabling verified sa-mig-1 succeeds and restores access!
		out, err = runMigrate(key2B64, "k2", []string{"STATE_STORAGE_DSN=" + finalDSN}, "service-account", "enable", "--id", "sa-mig-1")
		require.NoError(t, err, "service-account enable sa-mig-1 failed: %s", string(out))
		require.Equal(t, http.StatusOK, doReq(port2, jwtSA1Key2), "migrated SA1 must succeed after key rotation/restore+enable")
		require.NotEqual(t, http.StatusOK, doReq(port2, jwtSA2Key2), "revoked SA2 must stay rejected after key rotation/restore")
	}

	t.Run("standalone-wal", func(t *testing.T) { runMode(t, "wal") })
	t.Run("ha-bucket", func(t *testing.T) { runMode(t, "ha") })
}
