package pomerium_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
)

func TestStateful_DirectoryCustomRecordsAndCIDR_WALAndHA_DataBrokerOff(t *testing.T) {
	binPath := buildOrFindPomeriumBinary(t)
	migrateBin := buildMigrateBinary(t)

	for _, mode := range []string{"wal", "ha"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			env := newStateE2EEnv(t, binPath, migrateBin, mode, "rec-test", "rec-e2e")

			// Publish DirectoryUser, DirectoryGroup, custom FeatureFlag, and IP/CIDR table.
			dataDir := t.TempDir()
			writeJSON := func(name, content string) string {
				p := filepath.Join(dataDir, name)
				require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
				return p
			}
			dirUsersFile := writeJSON("dir_users.json", `{"alice-uid":{"id":"alice-uid","email":"alice@example.com","group_ids":["eng-group-id"]}}`)
			dirGroupsFile := writeJSON("dir_groups.json", `{"eng-group-id":{"id":"eng-group-id","name":"Engineering"}}`)
			flagsFile := writeJSON("flags.json", `{"beta":{"status":"enabled"}}`)
			ipFile := writeJSON("ip_intel.json", `{"broad":{"cidr":"10.0.0.0/8","tier":"internal"},"narrow":{"cidr":"10.99.4.0/24","tier":"prod-vpn"}}`)

			srcT1 := time.Now().UTC().Format(time.RFC3339Nano)
			env.runMigrate("records", "publish", "--type", "pomerium.io/DirectoryUser", "--file", dirUsersFile, "--source-time", srcT1)
			env.runMigrate("records", "publish", "--type", "pomerium.io/DirectoryGroup", "--file", dirGroupsFile, "--source-time", srcT1)
			env.runMigrate("records", "publish", "--type", "example.com/FeatureFlag", "--file", flagsFile, "--source-time", srcT1)
			env.runMigrate("records", "publish", "--type", "example.com/IPIntel", "--file", ipFile, "--cidr-field", "cidr", "--source-time", srcT1)

			listOut := env.runMigrate("records", "list")
			assert.Contains(t, listOut, "pomerium.io/DirectoryUser")
			assert.Contains(t, listOut, "example.com/IPIntel")

			// Seed authenticated user session for Alice (WITHOUT group claims in the session itself,
			// proving group policy MUST come from pomerium.io/DirectoryUser!).
			store, err := statecas.Open(ctx, env.dsn, statecas.OpenOptions{Prefix: env.prefix, EncryptionKey: env.sharedKey})
			require.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })
			revList := statecas.NewRevocationList(store, 200*time.Millisecond, 1*time.Second, true)
			require.NoError(t, revList.Bootstrap(ctx))
			sc, err := statecas.NewSessionCache(ctx, revList)
			require.NoError(t, err)

			opts := config.NewDefaultOptions()
			opts.SharedKey = env.sharedKeyB64
			opts.CookieSecret = env.cookieSecretB64
			opts.AuthenticateURLString = "https://authenticate.localhost.pomerium.io"
			opts.Provider = "oidc"
			opts.ProviderURL = "https://accounts.google.com"
			opts.ClientID = "test-client"
			opts.ClientSecret = "test-secret"
			require.NoError(t, opts.Validate())
			idpObj, err := opts.GetIdentityProviderForPolicy(nil)
			require.NoError(t, err)

			now := time.Now().UTC()
			h := session.NewHandle(idpObj.GetId())
			h.UserId = "alice-uid"
			sess := session.Create(idpObj.GetId(), h.Id, "alice-uid", now, time.Hour)
			usr := &user.User{Id: "alice-uid", Email: "alice@example.com"}
			require.NoError(t, sc.Save(ctx, h, &statecas.SessionView{Session: sess, User: usr}))

			ss, err := config.NewSessionStore(opts)
			require.NoError(t, err)
			rec := httptest.NewRecorder()
			require.NoError(t, ss.WriteSessionHandle(rec, h))
			cookies := rec.Result().Cookies()
			require.NotEmpty(t, cookies)

			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = fmt.Fprintf(w, "ok:%s", r.URL.Path)
			}))
			defer upstream.Close()

			replicas := env.startReplicas("rec", false, func(r *e2eReplica) string {
				return fmt.Sprintf(`address: "127.0.0.1:%d"
grpc_address: "127.0.0.1:%d"
health_check_addr: "127.0.0.1:%d"
insecure_server: true
authenticate_service_url: "https://authenticate.localhost.pomerium.io"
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
state_revocation_sync_interval: 200ms
state_revocation_max_staleness: 1s
inspect_socket_path: %q
runtime_flags:
  product_analytics: false
routes:
  - from: "https://dir-group.localhost.pomerium.io:%d"
    to: %q
    policy:
      - allow:
          and:
            - groups:
                has: eng-group-id
  - from: "https://custom-rego.localhost.pomerium.io:%d"
    to: %q
    sub_policies:
      - id: "custom-rego-1"
        name: "Custom Flag and CIDR"
        rego:
          - |
            package pomerium.policy
            import rego.v1
            default allow := false
            allow if {
              flag := get_databroker_record("example.com/FeatureFlag", "beta")
              flag.status == "enabled"
              ip_rec := get_databroker_record("example.com/IPIntel", "10.99.4.42")
              ip_rec.tier == "prod-vpn"
            }
`, r.httpPort, r.grpcPort, r.healthPort, r.httpPort,
					env.sharedKeyB64, env.cookieSecretB64, env.dsn, env.prefix, r.sockPath,
					r.httpPort, upstream.URL,
					r.httpPort, upstream.URL,
				)
			})

			httpClient := &http.Client{
				Timeout: 5 * time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
			hit := func(r *e2eReplica, hostPrefix, path string) (int, string) {
				req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s", r.httpPort, path), nil)
				require.NoError(t, rerr)
				req.Host = fmt.Sprintf("%s.localhost.pomerium.io:%d", hostPrefix, r.httpPort)
				req.Header.Set("X-Forwarded-Proto", "https")
				for _, c := range cookies {
					req.AddCookie(c)
				}
				resp, derr := httpClient.Do(req)
				require.NoError(t, derr)
				defer resp.Body.Close()
				b, _ := io.ReadAll(resp.Body)
				return resp.StatusCode, string(b)
			}

			// 1. Directory group policy, custom Rego + IP/CIDR policy, and /.pomerium/user directory display all work on every replica.
			for i, r := range replicas {
				st, body := hit(r, "dir-group", "/team")
				require.Equal(t, http.StatusOK, st, "replica %d rejected directory group policy: %s\nlogs:\n%s", i, body, r.logs.String())
				assert.Equal(t, "ok:/team", body)

				st, body = hit(r, "custom-rego", "/flag")
				require.Equal(t, http.StatusOK, st, "replica %d rejected custom Rego + CIDR policy: %s\nlogs:\n%s", i, body, r.logs.String())
				assert.Equal(t, "ok:/flag", body)

				st, body = hit(r, "dir-group", "/.pomerium/user")
				require.Equal(t, http.StatusOK, st, "replica %d /.pomerium/user failed", i)
				assert.Contains(t, body, "Engineering")
			}

			// 2. Remove Alice from eng-group-id and disable beta flag -> every replica denies after 1s staleness!
			dirUsersRemoved := writeJSON("dir_users_removed.json", `{"alice-uid":{"id":"alice-uid","email":"alice@example.com","group_ids":[]}}`)
			flagsOff := writeJSON("flags_off.json", `{"beta":{"status":"disabled"}}`)
			srcT2 := time.Now().UTC().Add(time.Second).Format(time.RFC3339Nano)
			env.runMigrate("records", "publish", "--type", "pomerium.io/DirectoryUser", "--file", dirUsersRemoved, "--source-time", srcT2)
			env.runMigrate("records", "publish", "--type", "example.com/FeatureFlag", "--file", flagsOff, "--source-time", srcT2)

			time.Sleep(1200 * time.Millisecond)
			for i, r := range replicas {
				st, _ := hit(r, "dir-group", "/team")
				assert.Equal(t, http.StatusForbidden, st, "replica %d still allowed removed directory group", i)

				st, _ = hit(r, "custom-rego", "/flag")
				assert.Equal(t, http.StatusForbidden, st, "replica %d still allowed disabled custom flag", i)
			}

			// 3. In HA, bucket outage past staleness fails closed with 503.
			if env.gcs != nil {
				env.gcs.outage.Store(true)
				time.Sleep(1200 * time.Millisecond)
				st, _ := hit(replicas[0], "dir-group", "/team")
				assert.Equal(t, http.StatusServiceUnavailable, st, "outage past staleness must fail closed with 503")
				env.gcs.outage.Store(false)
			}

			// 4. DataBroker guard active on every replica.
			env.assertGuardsClean(replicas)
		})
	}
}
