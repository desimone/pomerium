package pomerium_test

import (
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
	"net/url"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/volatiletech/null/v9"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/user"
)

type testGCSObj struct {
	gen  int64
	data []byte
}

type testGCSServer struct {
	srv     *httptest.Server
	mu      sync.Mutex
	nextGen int64
	objects map[string]testGCSObj
	outage  atomic.Bool
}

func newTestGCSServer(t *testing.T) *testGCSServer {
	t.Helper()
	g := &testGCSServer{objects: make(map[string]testGCSObj)}
	g.srv = httptest.NewServer(http.HandlerFunc(g.handle))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *testGCSServer) host() string {
	return strings.TrimPrefix(g.srv.URL, "http://")
}

func (g *testGCSServer) handle(w http.ResponseWriter, r *http.Request) {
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
		g.objects[objName] = testGCSObj{gen: gen, data: append([]byte(nil), payload...)}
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
			w.Header().Set("x-goog-generation", strconv.FormatInt(obj.gen, 10))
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
		w.Header().Set("x-goog-generation", strconv.FormatInt(obj.gen, 10))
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
		http.Error(w, "unsupported test GCS request: "+r.Method+" "+path, http.StatusNotImplemented)
	}
}

func buildMigrateBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "pomerium-migrate")
	cmd := exec.Command("go", "build", "-o", bin, "../../../cmd/pomerium-migrate")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "build pomerium-migrate: %s", string(out))
	return bin
}

func TestStateful_ServiceAccount_WALAndHA_DataBrokerOff(t *testing.T) {
	binPath := buildOrFindPomeriumBinary(t)
	migrateBin := buildMigrateBinary(t)

	for _, mode := range []string{"wal", "ha"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			env := newStateE2EEnv(t, binPath, migrateBin, mode, "sa-test", "sa-e2e")

			// Issue an active service account via pomerium-migrate CLI
			issueOut := env.runMigrate("service-account", "issue", "--id", "sa-active-1", "--user-id", "alice@example.com", "--ttl", "1h")
			var issued struct {
				ID     string `json:"id"`
				UserID string `json:"user_id"`
				JWT    string `json:"jwt"`
			}
			require.NoError(t, json.Unmarshal([]byte(issueOut), &issued))
			require.Equal(t, "sa-active-1", issued.ID)
			require.NotEmpty(t, issued.JWT)

			// Verify list shows sa-active-1
			assert.Contains(t, env.runMigrate("service-account", "list"), "sa-active-1")

			// Seed an expired service account directly in store
			store, err := statecas.Open(ctx, env.dsn, statecas.OpenOptions{Prefix: env.prefix, EncryptionKey: env.sharedKey})
			require.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })
			saStore := &statecas.ServiceAccountStore{Store: store}
			now := time.Now().UTC()
			saExpired := &user.ServiceAccount{
				Id:        "sa-expired-1",
				UserId:    "alice@example.com",
				IssuedAt:  timestamppb.New(now.Add(-2 * time.Hour)),
				ExpiresAt: timestamppb.New(now.Add(-time.Minute)),
			}
			require.NoError(t, saStore.Issue(ctx, saExpired))
			saExpiredJWT, err := cryptutil.SignServiceAccount(env.sharedKey, saExpired.Id, saExpired.UserId, now.Add(-2*time.Hour), null.Time{})
			require.NoError(t, err)

			// Upstream verifies Pomerium JWT stripping, identity assertion, and empty set_request_headers.
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/empty-auth" {
					vs, ok := r.Header["Authorization"]
					_, _ = fmt.Fprintf(w, "authorization=%q present=%t", vs, ok)
					return
				}
				if r.URL.Path == "/mcp" {
					w.WriteHeader(http.StatusOK)
					_, _ = fmt.Fprintf(w, "mcp-ok auth=%q", r.Header.Get("Authorization"))
					return
				}
				jwtHdr := r.Header.Get("X-Pomerium-Jwt-Assertion")
				if jwtHdr == "" {
					http.Error(w, "missing assertion", http.StatusBadGateway)
					return
				}
				tok, perr := jwt.ParseSigned(jwtHdr, []jose.SignatureAlgorithm{jose.ES256, jose.RS256, jose.EdDSA, jose.HS256})
				if perr != nil {
					http.Error(w, "bad assertion", http.StatusBadGateway)
					return
				}
				var claims map[string]any
				_ = tok.UnsafeClaimsWithoutVerification(&claims)
				_, _ = fmt.Fprintf(w, "sub=%v auth=%q xpa=%q", claims["sub"], r.Header.Get("Authorization"), r.Header.Get("X-Pomerium-Authorization"))
			}))
			defer upstream.Close()

			replicas := env.startReplicas("sa", false, func(r *e2eReplica) string {
				return fmt.Sprintf(`address: "127.0.0.1:%d"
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
pass_identity_headers: true
databroker_storage_type: none
state_storage_dsn: %q
state_storage_prefix: %q
state_revocation_sync_interval: 200ms
state_revocation_max_staleness: 5s
inspect_socket_path: %q
runtime_flags:
  product_analytics: false
  mcp: true
routes:
  - from: "https://sa.localhost.pomerium.io:%d"
    to: %q
    pass_identity_headers: true
    allow_any_authenticated_user: true
  - from: "https://empty-auth.localhost.pomerium.io:%d"
    to: %q
    allow_any_authenticated_user: true
    set_request_headers:
      Authorization: "${pomerium.access_token}"
  - from: "https://mcp-sa.localhost.pomerium.io:%d"
    to: %q
    allow_any_authenticated_user: true
    mcp:
      server: {}
`, r.httpPort, r.grpcPort, r.healthPort, r.httpPort, r.httpPort,
					env.sharedKeyB64, env.cookieSecretB64, env.dsn, env.prefix, r.sockPath,
					r.httpPort, upstream.URL,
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
			call := func(r *e2eReplica, hostPrefix, path string, headers map[string]string) (int, http.Header, string) {
				req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d%s", r.httpPort, path), nil)
				require.NoError(t, rerr)
				req.Host = fmt.Sprintf("%s.localhost.pomerium.io:%d", hostPrefix, r.httpPort)
				req.Header.Set("X-Forwarded-Proto", "https")
				for k, v := range headers {
					req.Header.Set(k, v)
				}
				resp, derr := httpClient.Do(req)
				require.NoError(t, derr)
				defer resp.Body.Close()
				b, _ := io.ReadAll(resp.Body)
				return resp.StatusCode, resp.Header, string(b)
			}

			// 1. All 3 header forms succeed on every replica and NEVER forward the Pomerium JWT upstream.
			headerForms := []map[string]string{
				{"Authorization": "Pomerium " + issued.JWT},
				{"Authorization": "Bearer Pomerium-" + issued.JWT},
				{"X-Pomerium-Authorization": issued.JWT},
			}
			for i, r := range replicas {
				for _, hdrs := range headerForms {
					st, _, body := call(r, "sa", "/api", hdrs)
					require.Equal(t, http.StatusOK, st, "replica %d rejected SA: %s", i, body)
					assert.Equal(t, `sub=alice@example.com auth="" xpa=""`, body)
				}
				// Empty set_request_headers Authorization replaces caller JWT with empty header.
				st, _, body := call(r, "empty-auth", "/empty-auth", map[string]string{"Authorization": "Pomerium " + issued.JWT})
				require.Equal(t, http.StatusOK, st, "replica %d empty-auth failed: %s", i, body)
				assert.Equal(t, `authorization=[""] present=true`, body)

				// MCP server route accepts Bearer Pomerium-<JWT> AND still returns 401+WWW-Authenticate on invalid Bearer.
				st, _, body = call(r, "mcp-sa", "/mcp", map[string]string{"Authorization": "Bearer Pomerium-" + issued.JWT})
				require.Equal(t, http.StatusOK, st, "replica %d MCP SA failed: %s", i, body)
				assert.Equal(t, `mcp-ok auth=""`, body)

				st, hdr, _ := call(r, "mcp-sa", "/mcp", map[string]string{"Authorization": "Bearer not-a-valid-mcp-token"})
				assert.Equal(t, http.StatusUnauthorized, st, "replica %d invalid MCP bearer must return 401", i)
				assert.NotEmpty(t, hdr.Get("Www-Authenticate"), "replica %d invalid MCP bearer must include WWW-Authenticate", i)

				// Expired service account is rejected.
				st, _, _ = call(r, "sa", "/api", map[string]string{"Authorization": "Bearer Pomerium-" + saExpiredJWT})
				assert.Contains(t, []int{http.StatusFound, http.StatusUnauthorized, http.StatusForbidden}, st)
			}

			// 2. HA outage returns 503 fail-closed and recovers when bucket returns.
			if env.gcs != nil {
				env.gcs.outage.Store(true)
				st, _, _ := call(replicas[0], "sa", "/api", map[string]string{"Authorization": "Bearer Pomerium-" + issued.JWT})
				assert.Equal(t, http.StatusServiceUnavailable, st, "bucket outage must fail closed with 503")
				env.gcs.outage.Store(false)
				st, _, body := call(replicas[2], "sa", "/api", map[string]string{"Authorization": "Bearer Pomerium-" + issued.JWT})
				require.Equal(t, http.StatusOK, st, "post-outage recovery failed: %s", body)
			}

			// 3. Revoke via pomerium-migrate CLI and verify EVERY replica rejects immediately.
			env.runMigrate("service-account", "revoke", "--id", "sa-active-1")

			for i, r := range replicas {
				st, _, _ := call(r, "sa", "/api", map[string]string{"Authorization": "Bearer Pomerium-" + issued.JWT})
				assert.Contains(t, []int{http.StatusFound, http.StatusUnauthorized, http.StatusForbidden}, st, "replica %d allowed revoked SA", i)
			}

			// 4. Verify DataBroker guard across every replica: disabled=true, service_registered=false, forbidden_rpcs=0.
			env.assertGuardsClean(replicas)
		})
	}
}
