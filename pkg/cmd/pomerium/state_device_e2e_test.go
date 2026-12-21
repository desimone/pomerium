package pomerium_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/grpc/device"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/webauthn"
)

func TestStateful_DeviceTrust_TypesApprovalRevocationAndPolicies_WALAndHA(t *testing.T) {
	binPath := buildOrFindPomeriumBinary(t)
	migrateBin := buildMigrateBinary(t)

	for _, mode := range []string{"wal", "ha"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			env := newStateE2EEnv(t, binPath, migrateBin, mode, "dev-test", "dev-e2e")

			// 1. Register custom device.Type via pomerium-migrate CLI and verify type-list.
			env.runMigrate("device", "type-put", "--id", "corp-key", "--name", "Corp Hardware Key")
			assert.Contains(t, env.runMigrate("device", "type-list"), `"corp-key"`)

			// 2. Seed an authenticated user session + unapproved device credential/enrollment
			// and verify OwnerCredentialRecord rejects a second user claiming the same credential ID.
			store, err := statecas.Open(ctx, env.dsn, statecas.OpenOptions{Prefix: env.prefix, EncryptionKey: env.sharedKey})
			require.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })
			revList := statecas.NewRevocationList(store, 200*time.Millisecond, 1*time.Second, true)
			require.NoError(t, revList.Bootstrap(ctx))
			sc, err := statecas.NewSessionCache(ctx, revList)
			require.NoError(t, err)
			ds := statecas.NewDeviceStore(store, revList)

			rawCredID := []byte("corp-hw-cred-01")
			require.NoError(t, ds.SetCredential(ctx, &webauthn.Credential{
				ID:        rawCredID,
				OwnerID:   []byte("alice-uid"),
				PublicKey: []byte("pk-alice"),
			}))
			require.ErrorIs(t, ds.SetCredential(ctx, &webauthn.Credential{
				ID:        rawCredID,
				OwnerID:   []byte("bob-uid"),
				PublicKey: []byte("pk-bob"),
			}), statecas.ErrCredentialOwnerConflict)

			require.NoError(t, ds.PutDeviceEnrollment(ctx, &device.Enrollment{
				Id:           "enr-corp-1",
				TypeId:       "corp-key",
				UserId:       "alice-uid",
				CredentialId: "cred-corp-1",
			}))
			require.NoError(t, ds.PutDeviceCredential(ctx, &device.Credential{
				Id:           "cred-corp-1",
				TypeId:       "corp-key",
				EnrollmentId: "enr-corp-1",
				UserId:       "alice-uid",
				Specifier: &device.Credential_Webauthn{
					Webauthn: &device.Credential_WebAuthn{Id: rawCredID},
				},
			}))
			require.NoError(t, ds.AddUserDeviceCredentialID(ctx, "alice-uid", "cred-corp-1"))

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
			idpID := idpObj.GetId()

			now := time.Now().UTC()
			h := session.NewHandle(idpID)
			h.UserId = "alice-uid"
			sess := session.Create(idpID, h.Id, "alice-uid", now, time.Hour)
			sess.DeviceCredentials = []*session.Session_DeviceCredential{
				{TypeId: "corp-key", Credential: &session.Session_DeviceCredential_Id{Id: "cred-corp-1"}},
			}
			usr := &user.User{Id: "alice-uid", Email: "alice@example.com", DeviceCredentialIds: []string{"cred-corp-1"}}
			require.NoError(t, sc.Save(ctx, h, &statecas.SessionView{Session: sess, User: usr}))

			// Mint real signed browser session cookie matching Pomerium's session store.
			ss, err := config.NewSessionStore(opts)
			require.NoError(t, err)
			rec := httptest.NewRecorder()
			require.NoError(t, ss.WriteSessionHandle(rec, h))
			cookies := rec.Result().Cookies()
			require.NotEmpty(t, cookies)

			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("device-ok"))
			}))
			defer upstream.Close()

			replicas := env.startReplicas("dev", false, func(r *e2eReplica) string {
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
  - from: "https://approved-dev.localhost.pomerium.io:%d"
    to: %q
    policy:
      - allow:
          and:
            - email:
                is: alice@example.com
            - device:
                type: corp-key
                approved: true
                is: cred-corp-1
`, r.httpPort, r.grpcPort, r.healthPort, r.httpPort,
					env.sharedKeyB64, env.cookieSecretB64, env.dsn, env.prefix, r.sockPath,
					r.httpPort, upstream.URL,
				)
			})

			httpClient := &http.Client{
				Timeout: 5 * time.Second,
				CheckRedirect: func(*http.Request, []*http.Request) error {
					return http.ErrUseLastResponse
				},
			}
			hit := func(r *e2eReplica) (int, http.Header, string) {
				req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/app", r.httpPort), nil)
				require.NoError(t, rerr)
				req.Host = fmt.Sprintf("approved-dev.localhost.pomerium.io:%d", r.httpPort)
				req.Header.Set("X-Forwarded-Proto", "https")
				for _, c := range cookies {
					req.AddCookie(c)
				}
				resp, derr := httpClient.Do(req)
				require.NoError(t, derr)
				defer resp.Body.Close()
				b, _ := io.ReadAll(resp.Body)
				return resp.StatusCode, resp.Header, string(b)
			}

			// 3. Before approval: every replica denies with Pomerium's exact device-unauthorized status (450).
			for i, r := range replicas {
				st, _, _ := hit(r)
				assert.Equal(t, httputil.StatusDeviceUnauthorized, st, "replica %d allowed unapproved device", i)
			}

			// 4. Operator approves via pomerium-migrate CLI -> after cacheTTL (1s), every replica allows (200)!
			env.runMigrate("device", "approve", "--enrollment-id", "enr-corp-1", "--approved-by", "admin-ops")

			time.Sleep(1200 * time.Millisecond)
			for i, r := range replicas {
				st, _, body := hit(r)
				require.Equal(t, http.StatusOK, st, "replica %d rejected approved device: %s\nlogs:\n%s", i, body, r.logs.String())
				assert.Equal(t, "device-ok", body)
			}

			// 5. Operator revokes via pomerium-migrate CLI -> after cacheTTL (1s), every replica redirects to /.pomerium/webauthn (302)
			// and OwnerCredentialRecord still blocks another user from claiming rawCredID!
			env.runMigrate("device", "revoke", "--user-id", "alice-uid", "--credential-id", "cred-corp-1")

			time.Sleep(1200 * time.Millisecond)
			for i, r := range replicas {
				st, hdr, _ := hit(r)
				assert.Equal(t, http.StatusFound, st, "replica %d allowed revoked device", i)
				assert.Contains(t, hdr.Get("Location"), "/.pomerium/webauthn")
			}
			require.ErrorIs(t, ds.SetCredential(ctx, &webauthn.Credential{
				ID:        rawCredID,
				OwnerID:   []byte("carol-uid"),
				PublicKey: []byte("pk-carol"),
			}), statecas.ErrCredentialOwnerConflict)

			// 6. DataBroker guard active on every replica.
			env.assertGuardsClean(replicas)
		})
	}
}
