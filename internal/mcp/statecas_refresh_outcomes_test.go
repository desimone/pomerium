package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/mcp/extproc"
	oauth21proto "github.com/pomerium/pomerium/internal/oauth21/gen"
	rfc7591v1 "github.com/pomerium/pomerium/internal/rfc7591"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/identity"
	idstate "github.com/pomerium/pomerium/pkg/identity/identity"
	"github.com/pomerium/pomerium/pkg/identity/manager"
)

const (
	outcomeTestHost     = "mcp-outcomes.example.com"
	outcomeTestRouteURL = "https://mcp-outcomes.example.com"
	outcomeTestRouteID  = "route-outcomes"
	outcomeTestUserID   = "alice"
	outcomeTestSID      = "sid-alice-1"
	outcomeTestClientID = "mcp-outcomes-client"
	outcomeTestRedirect = "https://client.example.com/cb"
)

type outcomeHarness struct {
	store       statecas.Store
	rev         *statecas.RevocationList
	handler     *Handler
	upstream    *UpstreamAuthHandler
	upstreamURL string
	tokenURL    string
	clientID    string
	postCount   *atomic.Int32
}

func newOutcomeHarness(
	t *testing.T,
	store statecas.Store,
	rev *statecas.RevocationList,
	tokenHandler http.HandlerFunc,
) *outcomeHarness {
	t.Helper()
	ctx := t.Context()

	if store == nil {
		var err error
		store, err = statecas.OpenSQLite("memory://")
		require.NoError(t, err)
		t.Cleanup(func() { _ = store.Close() })
	}
	if rev == nil {
		rev = statecas.NewRevocationList(store, time.Second, time.Minute, true)
		require.NoError(t, rev.Bootstrap(ctx))
	}

	var postCount atomic.Int32
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		postCount.Add(1)
		tokenHandler(w, r)
	}))
	t.Cleanup(tokenSrv.Close)

	// Return 404 for PRM discovery so Authorize/Connect never hang on external DNS.
	discoverySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "no prm", http.StatusNotFound)
	}))
	t.Cleanup(discoverySrv.Close)

	upstreamParsed, err := url.Parse(discoverySrv.URL)
	require.NoError(t, err)

	sharedKey := make([]byte, 32)
	for i := range sharedKey {
		sharedKey[i] = byte(i + 17)
	}
	cfg := testMCPConfig(t, sharedKey, config.Policy{
		ID:   outcomeTestRouteID,
		From: outcomeTestRouteURL,
		To:   config.WeightedURLs{{URL: *upstreamParsed}},
		MCP:  &config.MCP{Server: &config.MCPServer{}},
	})
	cfg.Options.InsecureSkipMCPMetadataSSRFCheck = true
	cfg.Options.MCPAllowedASMetadataDomains = []string{"127.0.0.1", "localhost"}

	h, err := New(ctx, DefaultPrefix, cfg, nil, tokenSrv.Client(), WithGrantStore(store, rev, "rep-A", nil))
	require.NoError(t, err)
	h.asMetadataDomainMatcher = NewDomainMatcher(nil)

	up, err := NewUpstreamAuthHandler(ctx, cfg, tokenSrv.Client(), WithUpstreamGrantStore(store, rev, "rep-A"))
	require.NoError(t, err)

	cid, err := h.storage.RegisterClient(ctx, &rfc7591v1.ClientRegistration{
		ResponseMetadata: &rfc7591v1.Metadata{
			TokenEndpointAuthMethod: new("none"),
			RedirectUris:            []string{outcomeTestRedirect},
		},
	})
	require.NoError(t, err)
	require.NoError(t, h.storage.PutMCPClientConsent(ctx, outcomeTestUserID, outcomeTestRouteID, cid))

	return &outcomeHarness{
		store:       store,
		rev:         rev,
		handler:     h,
		upstream:    up,
		upstreamURL: discoverySrv.URL,
		tokenURL:    tokenSrv.URL,
		clientID:    cid,
		postCount:   &postCount,
	}
}

func (oh *outcomeHarness) seedToken(t *testing.T, accessToken, refreshToken string, expiresAt time.Time) {
	t.Helper()
	require.NoError(t, oh.handler.storage.PutUpstreamMCPToken(t.Context(), &oauth21proto.UpstreamMCPToken{
		UserId:         outcomeTestUserID,
		RouteId:        outcomeTestRouteID,
		UpstreamServer: oh.upstreamURL,
		AccessToken:    accessToken,
		RefreshToken:   refreshToken,
		TokenEndpoint:  oh.tokenURL,
		ClientId:       "upstream-client",
		ExpiresAt:      timestamppb.New(expiresAt),
	}))
}

func (oh *outcomeHarness) callPortalRefresh(t *testing.T, sid string) (int, refreshRoutesResponse) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, DefaultPrefix+"/routes/refresh", strings.NewReader(`{"routes":["`+outcomeTestRouteURL+`"]}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(httputil.HeaderPomeriumJWTAssertion, makeTestJWT(t, sid, outcomeTestUserID))
	w := httptest.NewRecorder()
	oh.handler.RefreshRoutes(w, r)
	var resp refreshRoutesResponse
	if w.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	}
	return w.Code, resp
}

func (oh *outcomeHarness) callListRoutes(t *testing.T, sid string) (int, refreshRoutesResponse) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, DefaultPrefix+"/routes", nil)
	r.Header.Set(httputil.HeaderPomeriumJWTAssertion, makeTestJWT(t, sid, outcomeTestUserID))
	w := httptest.NewRecorder()
	oh.handler.ListRoutes(w, r)
	var resp refreshRoutesResponse
	if w.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	}
	return w.Code, resp
}

func (oh *outcomeHarness) callConnect(t *testing.T, sid string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, DefaultPrefix+"/connect?redirect_url="+url.QueryEscape(outcomeTestRouteURL+"/done"), nil)
	r.Host = outcomeTestHost
	r.Header.Set(httputil.HeaderPomeriumJWTAssertion, makeTestJWT(t, sid, outcomeTestUserID))
	w := httptest.NewRecorder()
	oh.handler.ConnectGet(w, r)
	return w
}

func (oh *outcomeHarness) callAuthorize(t *testing.T, sid string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, makeAuthorizeURL(t, oh.clientID, outcomeTestRedirect), nil)
	r.Host = outcomeTestHost
	r.Header.Set(httputil.HeaderPomeriumJWTAssertion, makeTestJWT(t, sid, outcomeTestUserID))
	w := httptest.NewRecorder()
	oh.handler.Authorize(w, r)
	return w
}

func (oh *outcomeHarness) callGetUpstreamToken(ctx context.Context, sid string) (string, error) {
	return oh.upstream.GetUpstreamToken(ctx, &extproc.RouteContext{
		RouteID:   outcomeTestRouteID,
		UserID:    outcomeTestUserID,
		SessionID: sid,
		IsMCP:     true,
	}, outcomeTestHost)
}

// TestStateCAS_MCPRefreshOutcomes_AllEntryPoints covers A1-A7 through the real
// HTTP handlers: RefreshRoutes, ConnectGet, Authorize, and GetUpstreamToken.
func TestStateCAS_MCPRefreshOutcomes_AllEntryPoints(t *testing.T) {
	type outcomeCase struct {
		name      string
		respond   func(w http.ResponseWriter, r *http.Request, attempt int32)
		isUnknown bool
		is429     bool
		isRefused bool
	}

	cases := []outcomeCase{
		{
			name: "408_request_timeout_unknown",
			respond: func(w http.ResponseWriter, _ *http.Request, _ int32) {
				http.Error(w, "request timeout", http.StatusRequestTimeout)
			},
			isUnknown: true,
		},
		{
			name: "429_rate_limited_not_consumed",
			respond: func(w http.ResponseWriter, _ *http.Request, attempt int32) {
				if attempt == 1 {
					http.Error(w, "slow down", http.StatusTooManyRequests)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"access_token":"at-after-429","refresh_token":"rt-after-429","token_type":"Bearer","expires_in":3600}`))
			},
			is429: true,
		},
		{
			name: "503_service_unavailable_unknown",
			respond: func(w http.ResponseWriter, _ *http.Request, _ int32) {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
			},
			isUnknown: true,
		},
		{
			name: "dropped_connection_unknown",
			respond: func(w http.ResponseWriter, _ *http.Request, _ int32) {
				if hj, ok := w.(http.Hijacker); ok {
					conn, _, err := hj.Hijack()
					if err == nil {
						_ = conn.Close()
						return
					}
				}
				http.Error(w, "no hijack", http.StatusInternalServerError)
			},
			isUnknown: true,
		},
		{
			name: "invalid_grant_400_refused",
			respond: func(w http.ResponseWriter, _ *http.Request, _ int32) {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			},
			isRefused: true,
		},
	}

	for _, tc := range cases {
		t.Run("portal_refresh/"+tc.name, func(t *testing.T) {
			var attempt atomic.Int32
			oh := newOutcomeHarness(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
				tc.respond(w, r, attempt.Add(1))
			})
			// Portal forced refresh runs while the access token is still valid.
			oh.handler.grantCoord.owner.NotSentBackoff = 0
			oh.upstream.grantCoord.owner.NotSentBackoff = 0
			oh.seedToken(t, "at-still-valid", "rt-1", time.Now().Add(time.Hour))

			code, resp := oh.callPortalRefresh(t, outcomeTestSID)
			require.Equal(t, http.StatusOK, code)
			require.Contains(t, resp.Errors, outcomeTestRouteURL)
			require.Equal(t, int32(1), oh.postCount.Load(), "first click must make exactly 1 POST")

			switch {
			case tc.isUnknown:
				assert.NotContains(t, strings.ToLower(resp.Errors[outcomeTestRouteURL]), "try again",
					"unknown outcome must not invite user to resend refresh token")
				require.Len(t, resp.Servers, 1)
				assert.True(t, resp.Servers[0].Connected, "still-valid access token must keep route connected until expiry")
				assert.False(t, resp.Servers[0].RefreshTokenAvailable, "refresh token must be cleared after unknown outcome")

				// A7: still-valid access token must be served on every path with 0 extra POSTs.
				listCode, listResp := oh.callListRoutes(t, outcomeTestSID)
				require.Equal(t, http.StatusOK, listCode)
				require.Len(t, listResp.Servers, 1)
				assert.True(t, listResp.Servers[0].Connected)
				assert.False(t, listResp.Servers[0].RefreshTokenAvailable)

				tok, err := oh.callGetUpstreamToken(t.Context(), outcomeTestSID)
				require.NoError(t, err)
				assert.Equal(t, "at-still-valid", tok)

				connW := oh.callConnect(t, outcomeTestSID)
				assert.Equal(t, http.StatusFound, connW.Code)
				assert.Equal(t, outcomeTestRouteURL+"/done", connW.Header().Get("Location"))

				authW := oh.callAuthorize(t, outcomeTestSID)
				assert.Equal(t, http.StatusFound, authW.Code)
				assert.Contains(t, authW.Header().Get("Location"), "code=")

				// Second portal click must NEVER resend the refresh token.
				code2, resp2 := oh.callPortalRefresh(t, outcomeTestSID)
				require.Equal(t, http.StatusOK, code2)
				require.Contains(t, resp2.Errors, outcomeTestRouteURL)
				assert.NotContains(t, strings.ToLower(resp2.Errors[outcomeTestRouteURL]), "try again")
				assert.Equal(t, int32(1), oh.postCount.Load(), "unknown outcome must never resend on second click")

			case tc.is429:
				require.Len(t, resp.Servers, 1)
				assert.True(t, resp.Servers[0].Connected, "429 must never disconnect the route")
				assert.True(t, resp.Servers[0].RefreshTokenAvailable, "429 must preserve refresh token for retry")

				// Second click retries and succeeds with new token.
				code2, resp2 := oh.callPortalRefresh(t, outcomeTestSID)
				require.Equal(t, http.StatusOK, code2)
				assert.Empty(t, resp2.Errors)
				assert.Equal(t, int32(2), oh.postCount.Load())
				tok, err := oh.callGetUpstreamToken(t.Context(), outcomeTestSID)
				require.NoError(t, err)
				assert.Equal(t, "at-after-429", tok)

			case tc.isRefused:
				require.Len(t, resp.Servers, 1)
				assert.False(t, resp.Servers[0].Connected, "invalid_grant must disconnect route")
				assert.Equal(t, int32(1), oh.postCount.Load())
			}
		})

		for _, entry := range []string{"ext_proc", "connect", "authorize"} {
			t.Run(entry+"/"+tc.name, func(t *testing.T) {
				var attempt atomic.Int32
				oh := newOutcomeHarness(t, nil, nil, func(w http.ResponseWriter, r *http.Request) {
					tc.respond(w, r, attempt.Add(1))
				})
				oh.handler.grantCoord.owner.NotSentBackoff = 0
				oh.upstream.grantCoord.owner.NotSentBackoff = 0
				oh.seedToken(t, "at-expired", "rt-1", time.Now().Add(-time.Minute))

				invoke := func() (ok bool, temporaryErr bool) {
					switch entry {
					case "ext_proc":
						tok, err := oh.callGetUpstreamToken(t.Context(), outcomeTestSID)
						if err != nil {
							return false, true
						}
						return tok != "", false
					case "connect":
						w := oh.callConnect(t, outcomeTestSID)
						if w.Code >= 500 {
							return false, true
						}
						return w.Code == http.StatusFound && w.Header().Get("Location") == outcomeTestRouteURL+"/done", false
					case "authorize":
						w := oh.callAuthorize(t, outcomeTestSID)
						if w.Code >= 500 {
							return false, true
						}
						return w.Code == http.StatusFound && strings.Contains(w.Header().Get("Location"), "code="), false
					}
					return false, false
				}

				ok1, temp1 := invoke()
				require.Equal(t, int32(1), oh.postCount.Load(), "first call must make 1 POST")

				switch {
				case tc.isUnknown:
					assert.False(t, temp1, "expired token after unknown refresh must ask to reconnect, not 500 loop")
					// Second call must NOT resend the refresh token.
					_, _ = invoke()
					assert.Equal(t, int32(1), oh.postCount.Load(), "unknown outcome must never resend on retry")
				case tc.is429:
					assert.False(t, ok1)
					assert.True(t, temp1, "429 must fail transiently and keep refresh token")
					// Retry succeeds.
					ok2, temp2 := invoke()
					assert.False(t, temp2)
					assert.True(t, ok2, "retry after 429 must succeed")
					assert.Equal(t, int32(2), oh.postCount.Load())
				case tc.isRefused:
					assert.False(t, temp1, "invalid_grant must clear token and require reconnect")
					_, _ = invoke()
					assert.Equal(t, int32(1), oh.postCount.Load())
				}
			})
		}
	}
}

// TestStateCAS_PortalRefreshReplicaA_ConcurrentWithExtProcReplicaB covers A6:
// portal forced refresh on replica A racing with an expired-token ext_proc
// request on replica B must execute exactly one POST at the upstream token
// endpoint and deliver the rotated token to both replicas.
func TestStateCAS_PortalRefreshReplicaA_ConcurrentWithExtProcReplicaB(t *testing.T) {
	ctx := t.Context()
	sharedStore, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	t.Cleanup(func() { _ = sharedStore.Close() })

	rev := statecas.NewRevocationList(sharedStore, time.Second, time.Minute, true)
	require.NoError(t, rev.Bootstrap(ctx))

	exchangeEntered := make(chan struct{}, 4)
	releaseExchange := make(chan struct{})
	ohA := newOutcomeHarness(t, sharedStore, rev, func(w http.ResponseWriter, _ *http.Request) {
		exchangeEntered <- struct{}{}
		<-releaseExchange
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"access_token":"at-rotated-shared","refresh_token":"rt-rotated-shared","token_type":"Bearer","expires_in":3600}`))
	})

	// Replica B shares only the statecas.Store + RevocationList (no shared process memory).
	upstreamParsed, err := url.Parse(ohA.upstreamURL)
	require.NoError(t, err)
	sharedKey := make([]byte, 32)
	for i := range sharedKey {
		sharedKey[i] = byte(i + 17)
	}
	cfg := testMCPConfig(t, sharedKey, config.Policy{
		ID:   outcomeTestRouteID,
		From: outcomeTestRouteURL,
		To:   config.WeightedURLs{{URL: *upstreamParsed}},
		MCP:  &config.MCP{Server: &config.MCPServer{}},
	})
	upB, err := NewUpstreamAuthHandler(ctx, cfg, ohA.handler.httpClient, WithUpstreamGrantStore(sharedStore, rev, "rep-B"))
	require.NoError(t, err)

	ohA.seedToken(t, "at-expired", "rt-initial", time.Now().Add(-time.Minute))

	var wg sync.WaitGroup
	var portalCode int
	var portalResp refreshRoutesResponse
	var extTok string
	var extErr error

	wg.Go(func() {
		portalCode, portalResp = ohA.callPortalRefresh(t, outcomeTestSID)
	})
	// Wait until replica A's exchange is actually in flight at the token endpoint,
	// then launch replica B's ext_proc lookup concurrently.
	<-exchangeEntered
	wg.Go(func() {
		extTok, extErr = upB.GetUpstreamToken(ctx, &extproc.RouteContext{
			RouteID:   outcomeTestRouteID,
			UserID:    outcomeTestUserID,
			SessionID: outcomeTestSID,
			IsMCP:     true,
		}, outcomeTestHost)
	})
	time.Sleep(50 * time.Millisecond)
	close(releaseExchange)
	wg.Wait()

	require.Equal(t, http.StatusOK, portalCode)
	assert.Empty(t, portalResp.Errors)
	require.NoError(t, extErr)
	assert.Equal(t, "at-rotated-shared", extTok)
	assert.Equal(t, int32(1), ohA.postCount.Load(), "concurrent portal A + ext_proc B must send exactly 1 POST")
}

// blockingWriteStore wraps a statecas.Store and pauses PutIfMatch on grants/
// so tests can cancel the first caller between the IdP answer and the bucket write.
type blockingWriteStore struct {
	statecas.Store
	onGrantPut func(key string)
}

func (b *blockingWriteStore) PutIfMatch(ctx context.Context, key, expectedVersion string, data []byte) (string, error) {
	if strings.HasPrefix(key, "grants/") && b.onGrantPut != nil {
		b.onGrantPut(key)
	}
	return b.Store.PutIfMatch(ctx, key, expectedVersion, data)
}

// TestStateCAS_CallerCancellation_DoesNotLoseRotatedToken covers A8 for MCP
// upstream grants: cancelling caller 1 either before the IdP answers or between
// the IdP answer and the bucket write must still save the rotated token with
// 1 POST and deliver 200 to caller 2.
func TestStateCAS_CallerCancellation_DoesNotLoseRotatedToken(t *testing.T) {
	for _, cancelPhase := range []string{"before_idp_answer", "between_answer_and_bucket_write"} {
		t.Run(cancelPhase, func(t *testing.T) {
			raw, err := statecas.OpenSQLite("memory://")
			require.NoError(t, err)
			t.Cleanup(func() { _ = raw.Close() })

			idpEntered := make(chan struct{}, 2)
			idpRelease := make(chan struct{})
			writeEntered := make(chan struct{}, 2)
			writeRelease := make(chan struct{})

			var store statecas.Store = raw
			if cancelPhase == "between_answer_and_bucket_write" {
				var once sync.Once
				store = &blockingWriteStore{
					Store: raw,
					onGrantPut: func(_ string) {
						once.Do(func() {
							writeEntered <- struct{}{}
							<-writeRelease
						})
					},
				}
			}

			oh := newOutcomeHarness(t, store, nil, func(w http.ResponseWriter, _ *http.Request) {
				idpEntered <- struct{}{}
				<-idpRelease
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"access_token":"at-survived-cancel","refresh_token":"rt-survived-cancel","token_type":"Bearer","expires_in":3600}`))
			})
			oh.seedToken(t, "at-expired", "rt-1", time.Now().Add(-time.Minute))

			ctx1, cancel1 := context.WithCancel(t.Context())
			var err1, err2 error
			var tok2 string
			var wg sync.WaitGroup

			wg.Go(func() {
				_, err1 = oh.callGetUpstreamToken(ctx1, outcomeTestSID)
			})
			<-idpEntered
			wg.Go(func() {
				tok2, err2 = oh.callGetUpstreamToken(t.Context(), outcomeTestSID)
			})
			time.Sleep(30 * time.Millisecond)

			if cancelPhase == "before_idp_answer" {
				cancel1()
				time.Sleep(30 * time.Millisecond)
				close(idpRelease)
			} else {
				close(idpRelease)
				<-writeEntered
				cancel1()
				time.Sleep(30 * time.Millisecond)
				close(writeRelease)
			}

			wg.Wait()
			require.ErrorIs(t, err1, context.Canceled, "cancelled caller must return promptly")
			require.NoError(t, err2, "waiting caller must succeed")
			assert.Equal(t, "at-survived-cancel", tok2)
			assert.Equal(t, int32(1), oh.postCount.Load(), "must send exactly 1 POST")

			// Verify persisted grant holds the rotated token.
			persisted, perr := oh.callGetUpstreamToken(t.Context(), outcomeTestSID)
			require.NoError(t, perr)
			assert.Equal(t, "at-survived-cancel", persisted)
		})
	}
}

// TestStateCAS_RevocationNotReady_DoesNotDeleteConnection covers A9:
// before the revocation list finishes its initial sync at startup, every MCP
// entry point must fail closed with a temporary error and NEVER delete the
// stored upstream grant.
func TestStateCAS_RevocationNotReady_DoesNotDeleteConnection(t *testing.T) {
	ctx := t.Context()
	store, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	// Bootstrap revocations on a writer, then create a cold un-synced RevocationList.
	bootRev := statecas.NewRevocationList(store, time.Second, time.Minute, true)
	require.NoError(t, bootRev.Bootstrap(ctx))

	coldRev := statecas.NewRevocationList(store, time.Second, time.Minute, true)
	require.False(t, coldRev.Ready(), "cold revocation list must start not-ready")

	oh := newOutcomeHarness(t, store, coldRev, func(w http.ResponseWriter, _ *http.Request) {
		t.Fatal("must not call upstream token endpoint while revocation list is not ready")
	})
	oh.seedToken(t, "at-good", "rt-good", time.Now().Add(time.Hour))

	// All entry points must fail closed temporarily while coldRev is not ready.
	_, upErr := oh.callGetUpstreamToken(ctx, "")
	require.ErrorIs(t, upErr, statecas.ErrRevocationNotReady)

	listCode, _ := oh.callListRoutes(t, outcomeTestSID)
	assert.Equal(t, http.StatusInternalServerError, listCode)

	connW := oh.callConnect(t, outcomeTestSID)
	assert.Equal(t, http.StatusInternalServerError, connW.Code)

	authW := oh.callAuthorize(t, outcomeTestSID)
	assert.Equal(t, http.StatusInternalServerError, authW.Code)

	// Once initial sync completes, the connection must STILL exist and work!
	_, err = coldRev.SyncOnce(ctx)
	require.NoError(t, err)
	require.True(t, coldRev.Ready())

	tok, err := oh.callGetUpstreamToken(ctx, outcomeTestSID)
	require.NoError(t, err)
	assert.Equal(t, "at-good", tok)

	listCode2, listResp2 := oh.callListRoutes(t, outcomeTestSID)
	require.Equal(t, http.StatusOK, listCode2)
	require.Len(t, listResp2.Servers, 1)
	assert.True(t, listResp2.Servers[0].Connected)
}

type stubAuth struct {
	identity.Authenticator
	fn func(ctx context.Context, t *oauth2.Token, v idstate.State) (*oauth2.Token, error)
}

func (s *stubAuth) UpdateUserInfo(context.Context, *oauth2.Token, any) error {
	return nil
}

func (s *stubAuth) Refresh(ctx context.Context, t *oauth2.Token, v idstate.State) (*oauth2.Token, error) {
	return s.fn(ctx, t, v)
}

// TestStateCAS_MCPIDPExchanger_OutcomePolicy covers A10: mcpIDPExchanger uses
// the same shared outcome rule as browser and MCP upstream refresh (local
// authenticator lookup error is not-sent, 400 invalid_grant is refused, 503 is
// unknown).
func TestStateCAS_MCPIDPExchanger_OutcomePolicy(t *testing.T) {
	ctx := t.Context()
	gk := statecas.GrantKey{ViewerID: "u1", Upstream: "idp", AuthzContext: "fam1"}

	t.Run("authenticator_lookup_error_is_not_sent", func(t *testing.T) {
		ex := &mcpIDPExchanger{
			getAuth: func(context.Context, string) (identity.Authenticator, error) {
				return nil, errors.New("idp config reloading")
			},
			idpID: "okta",
		}
		_, err := ex.Exchange(ctx, gk, "rt-1")
		var ee *statecas.ExchangeError
		require.ErrorAs(t, err, &ee)
		assert.Equal(t, statecas.OutcomeNotSent, ee.Outcome)
	})

	t.Run("invalid_grant_400_is_refused", func(t *testing.T) {
		ex := &mcpIDPExchanger{
			getAuth: func(context.Context, string) (identity.Authenticator, error) {
				return &stubAuth{fn: func(context.Context, *oauth2.Token, idstate.State) (*oauth2.Token, error) {
					return nil, &oauth2.RetrieveError{
						Response: &http.Response{StatusCode: http.StatusBadRequest},
						Body:     []byte(`{"error":"invalid_grant"}`),
					}
				}}, nil
			},
			idpID: "okta",
		}
		_, err := ex.Exchange(ctx, gk, "rt-1")
		var ee *statecas.ExchangeError
		require.ErrorAs(t, err, &ee)
		assert.Equal(t, statecas.OutcomeRefused, ee.Outcome)
	})

	t.Run("503_is_unknown", func(t *testing.T) {
		ex := &mcpIDPExchanger{
			getAuth: func(context.Context, string) (identity.Authenticator, error) {
				return &stubAuth{fn: func(context.Context, *oauth2.Token, idstate.State) (*oauth2.Token, error) {
					return nil, &oauth2.RetrieveError{
						Response: &http.Response{StatusCode: http.StatusServiceUnavailable},
					}
				}}, nil
			},
			idpID: "okta",
		}
		_, err := ex.Exchange(ctx, gk, "rt-1")
		var ee *statecas.ExchangeError
		require.ErrorAs(t, err, &ee)
		assert.Equal(t, statecas.OutcomeUnknown, ee.Outcome)
	})

	t.Run("429_is_not_sent", func(t *testing.T) {
		ex := &mcpIDPExchanger{
			getAuth: func(context.Context, string) (identity.Authenticator, error) {
				return &stubAuth{fn: func(context.Context, *oauth2.Token, idstate.State) (*oauth2.Token, error) {
					return nil, &oauth2.RetrieveError{
						Response: &http.Response{StatusCode: http.StatusTooManyRequests},
					}
				}}, nil
			},
			idpID: "okta",
		}
		_, err := ex.Exchange(ctx, gk, "rt-1")
		var ee *statecas.ExchangeError
		require.ErrorAs(t, err, &ee)
		assert.Equal(t, statecas.OutcomeNotSent, ee.Outcome)
	})
}

// TestStateCAS_PerSessionSignOut_PreservesPerUserMCPConnection covers A11:
// matching upstream Core, MCP upstream connections are per-user so signing out
// one browser session does not disconnect them, while an all-session user
// cutoff or explicit route disconnect revokes access (including over
// GrantUncertain).
func TestStateCAS_PerSessionSignOut_PreservesPerUserMCPConnection(t *testing.T) {
	ctx := t.Context()
	oh := newOutcomeHarness(t, nil, nil, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	})
	oh.seedToken(t, "at-user-conn", "rt-user-conn", time.Now().Add(time.Hour))

	// Signing out browser session 1 must NOT disconnect the user's MCP route.
	require.NoError(t, oh.rev.RevokeSession(ctx, "browser-sid-1", "user signed out tab 1", time.Hour))

	tok, err := oh.callGetUpstreamToken(ctx, "browser-sid-2")
	require.NoError(t, err)
	assert.Equal(t, "at-user-conn", tok)

	listCode, listResp := oh.callListRoutes(t, "browser-sid-2")
	require.Equal(t, http.StatusOK, listCode)
	require.Len(t, listResp.Servers, 1)
	assert.True(t, listResp.Servers[0].Connected)

	// Trigger unknown outcome on forced refresh (still-valid access token stays usable),
	// then prove revocation STILL wins over GrantUncertain!
	_, _ = oh.callPortalRefresh(t, "browser-sid-2")
	tok, err = oh.callGetUpstreamToken(ctx, "browser-sid-2")
	require.NoError(t, err)
	assert.Equal(t, "at-user-conn", tok)

	require.NoError(t, oh.rev.RevokeUserBefore(ctx, outcomeTestUserID, time.Now().Add(time.Second), "admin cutoff", time.Hour))
	tokAfterCutoff, err := oh.callGetUpstreamToken(ctx, "browser-sid-2")
	require.NoError(t, err)
	assert.Empty(t, tokAfterCutoff, "user-wide revocation must win over GrantUncertain")

	listCode2, listResp2 := oh.callListRoutes(t, "browser-sid-2")
	require.Equal(t, http.StatusOK, listCode2)
	require.Len(t, listResp2.Servers, 1)
	assert.False(t, listResp2.Servers[0].Connected)
}

// TestStateCAS_A13_MCPTokenExpiry_SlowEndpointTruncatedJWTExpAndEarlyRefresh
// covers A13:
//   - ExpiresAt is counted from before the request was sent and clamped by JWT exp
//   - Early refresh fires inside the 20% margin BEFORE the JWT exp passes
//   - If early refresh hits an unknown outcome (503), the still-valid access token
//     stays in use until exp and no second refresh POST is sent.
func TestStateCAS_A13_MCPTokenExpiry_SlowEndpointTruncatedJWTExpAndEarlyRefresh(t *testing.T) {
	ctx := t.Context()

	var attempt atomic.Int32
	var jwt1Exp, jwt2Exp time.Time
	oh := newOutcomeHarness(t, nil, nil, func(w http.ResponseWriter, _ *http.Request) {
		n := attempt.Add(1)
		// Slow token endpoint (500ms delay) returning expires_in=60s while the
		// signed JWT exp is truncated to only ~2s from now!
		time.Sleep(500 * time.Millisecond)
		if n == 1 {
			jwt1Exp = time.Now().UTC().Add(5 * time.Second).Truncate(time.Second)
			if !jwt1Exp.After(time.Now().UTC().Add(4 * time.Second)) {
				jwt1Exp = time.Now().UTC().Add(6 * time.Second).Truncate(time.Second)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  makeJWTWithExp(jwt1Exp),
				"refresh_token": "rt-2",
				"token_type":    "Bearer",
				"expires_in":    60,
			})
			return
		}
		if n == 2 {
			jwt2Exp = time.Now().UTC().Add(30 * time.Second).Truncate(time.Second)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  makeJWTWithExp(jwt2Exp),
				"refresh_token": "rt-3",
				"token_type":    "Bearer",
				"expires_in":    60,
			})
			return
		}
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	})
	// Seed expired token -> first GetUpstreamToken fetches slow token with truncated JWT exp.
	oh.seedToken(t, "at-expired", "rt-1", time.Now().Add(-time.Minute))

	tok1, err := oh.callGetUpstreamToken(ctx, outcomeTestSID)
	require.NoError(t, err)
	require.Equal(t, int32(1), oh.postCount.Load())

	// Stored expiry must be clamped to jwt1Exp (NOT now + 60s!).
	stored, err := oh.handler.storage.GetUpstreamMCPToken(ctx, outcomeTestUserID, outcomeTestRouteID, oh.upstreamURL)
	require.NoError(t, err)
	require.NotNil(t, stored.GetExpiresAt())
	assert.False(t, stored.GetExpiresAt().AsTime().After(jwt1Exp), "stored ExpiresAt must be clamped to truncated JWT exp")

	// Wait until just inside the 20% early refresh window (lifetime >= 4s -> margin >= 800ms),
	// still 500ms BEFORE jwt1Exp! Because the access token is still valid, the
	// request returns tok1 immediately and triggers the rotation in background.
	waitUntil := jwt1Exp.Add(-500 * time.Millisecond)
	if d := time.Until(waitUntil); d > 0 {
		time.Sleep(d)
	}
	tokTrigger, err := oh.callGetUpstreamToken(ctx, outcomeTestSID)
	require.NoError(t, err)
	assert.Equal(t, tok1, tokTrigger, "still-valid token must be returned without waiting for background early refresh")
	require.Eventually(t, func() bool {
		tok2, gerr := oh.callGetUpstreamToken(ctx, outcomeTestSID)
		return gerr == nil && tok2 != tok1
	}, 3*time.Second, 25*time.Millisecond, "early refresh must rotate in background")
	assert.Equal(t, int32(2), oh.postCount.Load())

	// Now test early refresh hitting 503 while token is still valid (A7 + A13):
	// 6s lifetime => 20% early margin is 1.2s; sleep 4.9s leaves 1.1s remaining.
	shortExp := time.Now().UTC().Add(6 * time.Second)
	oh.seedToken(t, "at-valid-short", "rt-early-503", shortExp)
	time.Sleep(4900 * time.Millisecond)
	tokValid, err := oh.callGetUpstreamToken(ctx, outcomeTestSID)
	require.NoError(t, err, "unknown early refresh must leave still-valid token in use")
	assert.Equal(t, "at-valid-short", tokValid)
	require.Eventually(t, func() bool { return oh.postCount.Load() == 3 }, 2*time.Second, 20*time.Millisecond)
	// Subsequent call before shortExp must NOT resend the refresh token.
	tokValid2, err := oh.callGetUpstreamToken(ctx, outcomeTestSID)
	require.NoError(t, err)
	assert.Equal(t, "at-valid-short", tokValid2)
	assert.Equal(t, int32(3), oh.postCount.Load())
}

func makeJWTWithExp(exp time.Time) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
	payBytes, _ := json.Marshal(map[string]any{"sub": "alice", "exp": exp.Unix()})
	pay := base64.RawURLEncoding.EncodeToString(payBytes)
	return hdr + "." + pay + ".sig"
}

// TestStateCAS_R6_MCPIDPExchanger_WaiterReplicaReceivesClaims covers R6:
// when two replicas concurrently refresh a legacy/migrated MCP refresh family
// through mcpIDPExchanger, the winning replica must save ID token & claims in
// GrantRecord.Extra so the waiting replica's newly created session also has
// those claims for policy evaluation.
func TestStateCAS_R6_MCPIDPExchanger_WaiterReplicaReceivesClaims(t *testing.T) {
	ctx := t.Context()
	store, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	rev := statecas.NewRevocationList(store, time.Second, time.Minute, true)
	require.NoError(t, rev.Bootstrap(ctx))
	sessA, err := statecas.NewSessionCache(ctx, rev)
	require.NoError(t, err)
	sessB, err := statecas.NewSessionCache(ctx, rev)
	require.NoError(t, err)

	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	var calls atomic.Int32
	auth := &stubAuth{
		fn: func(_ context.Context, _ *oauth2.Token, v idstate.State) (*oauth2.Token, error) {
			calls.Add(1)
			entered <- struct{}{}
			<-release
			// Populate ID token claims into the unmarshaler just like real OIDC Refresh.
			if err := json.Unmarshal([]byte(`{"email":"alice@example.com","groups":["eng","admin"]}`), v); err != nil {
				return nil, err
			}
			return &oauth2.Token{
				AccessToken:  "at-idp-claims",
				RefreshToken: "rt-idp-claims-2",
				Expiry:       time.Now().Add(time.Hour),
			}, nil
		},
	}
	getAuth := func(context.Context, string) (identity.Authenticator, error) { return auth, nil }

	sharedKey := make([]byte, 32)
	for i := range sharedKey {
		sharedKey[i] = byte(i + 31)
	}
	cfg := testMCPConfig(t, sharedKey)
	hA, err := New(ctx, DefaultPrefix, cfg, nil, http.DefaultClient,
		WithAuthenticatorGetter(getAuth),
		WithGrantStore(store, rev, "rep-A", sessA),
	)
	require.NoError(t, err)
	hB, err := New(ctx, DefaultPrefix, cfg, nil, http.DefaultClient,
		WithAuthenticatorGetter(getAuth),
		WithGrantStore(store, rev, "rep-B", sessB),
	)
	require.NoError(t, err)

	rec := &oauth21proto.MCPRefreshToken{
		Id:                   "legacy-claims-rt-1",
		UserId:               "alice",
		ClientId:             "client-claims",
		IdpId:                "okta",
		UpstreamRefreshToken: "rt-idp-claims-1",
		IssuedAt:             timestamppb.Now(),
		ExpiresAt:            timestamppb.New(time.Now().Add(time.Hour)),
		Scopes:               []string{"openid"},
	}

	var sA, sB *session.Session
	var errA, errB error
	var wg sync.WaitGroup
	wg.Go(func() {
		sA, _, errA = hA.refreshSessionStateCAS(ctx, rec, "fam-claims", time.Now().Add(time.Hour))
	})
	<-entered
	wg.Go(func() {
		sB, _, errB = hB.refreshSessionStateCAS(ctx, rec, "fam-claims", time.Now().Add(time.Hour))
	})
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()

	require.NoError(t, errA)
	require.NoError(t, errB)
	assert.Equal(t, int32(1), calls.Load(), "must make exactly 1 IdP call across both replicas")
	require.NotNil(t, sA.GetClaims()["email"], "winner replica session must have email claim")
	require.NotNil(t, sB.GetClaims()["email"], "waiter replica session must also receive email claim via Extra")
	assert.Equal(t, "alice@example.com", sB.GetClaims()["email"].GetValues()[0].GetStringValue())
	require.NotNil(t, sB.GetClaims()["groups"], "waiter replica session must also receive groups claim via Extra")
}

type r8FaultStore struct {
	statecas.Store
	onGet      func(ctx context.Context, key string) (*statecas.Object, error, bool)
	onPutMatch func(ctx context.Context, key, ver string, data []byte) (string, error, bool)
}

func (f *r8FaultStore) Get(ctx context.Context, key string) (*statecas.Object, error) {
	if f.onGet != nil {
		if obj, err, handled := f.onGet(ctx, key); handled {
			return obj, err
		}
	}
	return f.Store.Get(ctx, key)
}

func (f *r8FaultStore) PutIfMatch(ctx context.Context, key, ver string, data []byte) (string, error) {
	if f.onPutMatch != nil {
		if v, err, handled := f.onPutMatch(ctx, key, ver, data); handled {
			return v, err
		}
	}
	return f.Store.PutIfMatch(ctx, key, ver, data)
}

// TestStateCAS_R8_MCPRefreshToken_SpendAfterRefresh tests R8 through the real
// HTTP POST /.pomerium/mcp/token endpoint for both source-session and
// legacy-family MCP refresh tokens.
func TestStateCAS_R8_MCPRefreshToken_SpendAfterRefresh(t *testing.T) {
	for _, tokenKind := range []string{"source_session", "legacy_family"} {
		t.Run(tokenKind, func(t *testing.T) {
			type r8Env struct {
				rawStore statecas.Store
				store    *r8FaultStore
				rev      *statecas.RevocationList
				sessA    *statecas.SessionCache
				sessB    *statecas.SessionCache
				hA       *Handler
				hB       *Handler
				clientID string
				rt1      string
				rt1ID    string
				familyID string
				idpCalls *atomic.Int32
				advance  func(time.Duration)
				post     func(ctx context.Context, h *Handler, rt string) *httptest.ResponseRecorder
			}

			setup := func(t *testing.T, idpFn func(ctx context.Context, tok *oauth2.Token, v idstate.State) (*oauth2.Token, error)) *r8Env {
				t.Helper()
				ctx := t.Context()

				var mu sync.Mutex
				now := time.Now().UTC()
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

				raw, err := statecas.OpenSQLite("memory://")
				require.NoError(t, err)
				t.Cleanup(func() { _ = raw.Close() })

				fs := &r8FaultStore{Store: raw}
				rev := statecas.NewRevocationList(fs, time.Second, time.Minute, true)
				require.NoError(t, rev.Bootstrap(ctx))

				sessA, err := statecas.NewSessionCache(ctx, rev)
				require.NoError(t, err)
				sessB, err := statecas.NewSessionCache(ctx, rev)
				require.NoError(t, err)

				var idpCalls atomic.Int32
				auth := &stubAuth{
					fn: func(ctx context.Context, tok *oauth2.Token, v idstate.State) (*oauth2.Token, error) {
						idpCalls.Add(1)
						return idpFn(ctx, tok, v)
					},
				}
				getAuth := func(context.Context, string) (identity.Authenticator, error) { return auth, nil }

				sharedKey := make([]byte, 32)
				for i := range sharedKey {
					sharedKey[i] = byte(i + 41)
				}
				cfg := testMCPConfig(t, sharedKey)

				hA, err := New(ctx, DefaultPrefix, cfg, nil, http.DefaultClient,
					WithAuthenticatorGetter(getAuth),
					WithGrantStore(fs, rev, "rep-A", sessA),
				)
				require.NoError(t, err)
				hA.now = clock

				hB, err := New(ctx, DefaultPrefix, cfg, nil, http.DefaultClient,
					WithAuthenticatorGetter(getAuth),
					WithGrantStore(fs, rev, "rep-B", sessB),
				)
				require.NoError(t, err)
				hB.now = clock

				cid, err := hA.storage.RegisterClient(ctx, &rfc7591v1.ClientRegistration{
					ResponseMetadata: &rfc7591v1.Metadata{
						TokenEndpointAuthMethod: new("none"),
						RedirectUris:            []string{outcomeTestRedirect},
					},
				})
				require.NoError(t, err)

				recID := "rt-r8-" + tokenKind
				famID := "fam-r8-" + tokenKind
				recExp := clock().Add(24 * time.Hour)
				rec := &oauth21proto.MCPRefreshToken{
					Id:        recID,
					UserId:    outcomeTestUserID,
					ClientId:  cid,
					IdpId:     "okta",
					IssuedAt:  timestamppb.New(clock()),
					ExpiresAt: timestamppb.New(recExp),
					Scopes:    []string{"openid"},
				}
				if tokenKind == "source_session" {
					sid := "sid-r8-source"
					s := session.Create("okta", sid, outcomeTestUserID, clock(), 12*time.Hour)
					s.OauthToken = &session.OAuthToken{
						AccessToken:  "at-expired-initial",
						RefreshToken: "idp-rt-1",
						ExpiresAt:    timestamppb.New(clock().Add(-time.Minute)),
					}
					require.NoError(t, sessA.Save(ctx, nil, &statecas.SessionView{
						Session: s,
						User:    &user.User{Id: outcomeTestUserID, Email: "alice@example.com"},
					}))
					rec.SessionId = sid
				} else {
					rec.UpstreamRefreshToken = "idp-rt-1"
				}
				require.NoError(t, hA.stateStorage.PutMCPRefreshTokenInFamily(ctx, rec, famID, 1))

				rt1, err := hA.CreateRefreshToken(recID, cid, recExp)
				require.NoError(t, err)

				post := func(reqCtx context.Context, h *Handler, rt string) *httptest.ResponseRecorder {
					form := url.Values{
						"grant_type":    {"refresh_token"},
						"client_id":     {cid},
						"refresh_token": {rt},
					}
					req := httptest.NewRequestWithContext(reqCtx, http.MethodPost, DefaultPrefix+"/token", strings.NewReader(form.Encode()))
					req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
					w := httptest.NewRecorder()
					h.HandlerFunc().ServeHTTP(w, req)
					return w
				}

				return &r8Env{
					rawStore: raw,
					store:    fs,
					rev:      rev,
					sessA:    sessA,
					sessB:    sessB,
					hA:       hA,
					hB:       hB,
					clientID: cid,
					rt1:      rt1,
					rt1ID:    recID,
					familyID: famID,
					idpCalls: &idpCalls,
					advance:  advance,
					post:     post,
				}
			}

			okToken := func() (*oauth2.Token, error) {
				return &oauth2.Token{
					AccessToken:  "at-idp-fresh-2",
					RefreshToken: "idp-rt-2",
					Expiry:       time.Now().UTC().Add(time.Hour),
				}, nil
			}

			t.Run("429_with_retry_after_then_success", func(t *testing.T) {
				var attempt atomic.Int32
				env := setup(t, func(_ context.Context, _ *oauth2.Token, _ idstate.State) (*oauth2.Token, error) {
					if attempt.Add(1) == 1 {
						return nil, &oauth2.RetrieveError{
							Response: &http.Response{
								StatusCode: http.StatusTooManyRequests,
								Header:     http.Header{"Retry-After": []string{"4"}},
							},
						}
					}
					return okToken()
				})

				w1 := env.post(t.Context(), env.hA, env.rt1)
				require.Equal(t, http.StatusServiceUnavailable, w1.Code, "429 must return 503 without spending client token")
				ra, err := strconv.Atoi(w1.Header().Get("Retry-After"))
				require.NoError(t, err, "503 must propagate Retry-After header")
				assert.GreaterOrEqual(t, ra, 1)

				// Advance past Retry-After and retry with the SAME client refresh token.
				env.advance(5 * time.Second)
				w2 := env.post(t.Context(), env.hB, env.rt1)
				require.Equal(t, http.StatusOK, w2.Code, "same client refresh token must succeed after 429")
				var resp oauth21proto.TokenResponse
				require.NoError(t, json.Unmarshal(w2.Body.Bytes(), &resp))
				assert.NotEmpty(t, resp.GetAccessToken())
				assert.NotEmpty(t, resp.GetRefreshToken())
				assert.Equal(t, int32(2), env.idpCalls.Load())
			})

			t.Run("connection_refused_then_success", func(t *testing.T) {
				var attempt atomic.Int32
				env := setup(t, func(_ context.Context, _ *oauth2.Token, _ idstate.State) (*oauth2.Token, error) {
					if attempt.Add(1) == 1 {
						return nil, syscall.ECONNREFUSED
					}
					return okToken()
				})

				w1 := env.post(t.Context(), env.hA, env.rt1)
				require.Equal(t, http.StatusServiceUnavailable, w1.Code, "connection refused must return 503 without spending client token")

				env.advance(5 * time.Second)
				w2 := env.post(t.Context(), env.hB, env.rt1)
				require.Equal(t, http.StatusOK, w2.Code, "same client refresh token must succeed once IdP is reachable")
				assert.Equal(t, int32(2), env.idpCalls.Load())
			})

			t.Run("bucket_error_then_success", func(t *testing.T) {
				env := setup(t, func(_ context.Context, _ *oauth2.Token, _ idstate.State) (*oauth2.Token, error) {
					return okToken()
				})
				var failBucket atomic.Bool
				failBucket.Store(true)
				env.store.onGet = func(_ context.Context, key string) (*statecas.Object, error, bool) {
					if failBucket.Load() && (strings.HasPrefix(key, "sessions/") || strings.HasPrefix(key, "grants/")) {
						return nil, errors.New("temporary bucket outage"), true
					}
					return nil, nil, false
				}

				w1 := env.post(t.Context(), env.hA, env.rt1)
				require.Equal(t, http.StatusServiceUnavailable, w1.Code, "bucket error during step 2 must return 503 without spending client token")
				assert.Equal(t, int32(0), env.idpCalls.Load())

				failBucket.Store(false)
				w2 := env.post(t.Context(), env.hB, env.rt1)
				require.Equal(t, http.StatusOK, w2.Code, "same client refresh token must succeed once bucket recovers")
				assert.Equal(t, int32(1), env.idpCalls.Load())
			})

			t.Run("client_disconnect_during_step2_then_retry_no_second_idp_call", func(t *testing.T) {
				idpEntered := make(chan struct{}, 2)
				idpRelease := make(chan struct{})
				env := setup(t, func(rctx context.Context, _ *oauth2.Token, _ idstate.State) (*oauth2.Token, error) {
					idpEntered <- struct{}{}
					select {
					case <-idpRelease:
					case <-rctx.Done():
						return nil, rctx.Err()
					}
					return okToken()
				})

				reqCtx, cancel := context.WithCancel(t.Context())
				done1 := make(chan *httptest.ResponseRecorder, 1)
				go func() {
					done1 <- env.post(reqCtx, env.hA, env.rt1)
				}()
				<-idpEntered
				cancel()
				w1 := <-done1
				require.Equal(t, http.StatusServiceUnavailable, w1.Code)
				close(idpRelease)

				// Give the detached background save a moment to commit the rotated grant/session.
				time.Sleep(80 * time.Millisecond)

				// Retry on replica B with the SAME client token: must succeed with 0 extra IdP calls!
				w2 := env.post(t.Context(), env.hB, env.rt1)
				require.Equal(t, http.StatusOK, w2.Code, "retry after client disconnect in step 2 must succeed")
				assert.Equal(t, int32(1), env.idpCalls.Load(), "must make exactly 1 IdP call total")
			})

			t.Run("client_disconnect_after_spend_still_stores_successor", func(t *testing.T) {
				spendStarted := make(chan struct{}, 2)
				spendRelease := make(chan struct{})
				env := setup(t, func(_ context.Context, _ *oauth2.Token, _ idstate.State) (*oauth2.Token, error) {
					return okToken()
				})
				var once sync.Once
				env.store.onPutMatch = func(_ context.Context, key, _ string, _ []byte) (string, error, bool) {
					if strings.HasPrefix(key, "mcp/refresh/") {
						once.Do(func() {
							spendStarted <- struct{}{}
							<-spendRelease
						})
					}
					return "", nil, false
				}

				reqCtx, cancel := context.WithCancel(t.Context())
				done1 := make(chan *httptest.ResponseRecorder, 1)
				go func() {
					done1 <- env.post(reqCtx, env.hA, env.rt1)
				}()
				<-spendStarted
				cancel()
				time.Sleep(30 * time.Millisecond)
				close(spendRelease)
				w1 := <-done1

				require.Equal(t, http.StatusOK, w1.Code, "commit phase must complete detached from client disconnect")
				var resp1 oauth21proto.TokenResponse
				require.NoError(t, json.Unmarshal(w1.Body.Bytes(), &resp1))
				require.NotEmpty(t, resp1.GetRefreshToken())

				// The stored successor token must be valid and usable!
				w2 := env.post(t.Context(), env.hB, resp1.GetRefreshToken())
				require.Equal(t, http.StatusOK, w2.Code, "successor stored during client disconnect must be valid")
			})

			t.Run("process_death_between_step2_and_step3_retry_no_second_idp_call", func(t *testing.T) {
				env := setup(t, func(_ context.Context, _ *oauth2.Token, _ idstate.State) (*oauth2.Token, error) {
					return okToken()
				})
				var killSpend atomic.Bool
				killSpend.Store(true)
				env.store.onPutMatch = func(_ context.Context, key, _ string, _ []byte) (string, error, bool) {
					if killSpend.Load() && strings.HasPrefix(key, "mcp/refresh/") {
						return "", errors.New("simulated crash before spending client token"), true
					}
					return "", nil, false
				}

				w1 := env.post(t.Context(), env.hA, env.rt1)
				require.Equal(t, http.StatusServiceUnavailable, w1.Code)
				assert.Equal(t, int32(1), env.idpCalls.Load())

				killSpend.Store(false)
				w2 := env.post(t.Context(), env.hB, env.rt1)
				require.Equal(t, http.StatusOK, w2.Code, "retry after crash between steps 2 and 3 must succeed")
				assert.Equal(t, int32(1), env.idpCalls.Load(), "must NOT make a second IdP call on retry")
			})

			t.Run("two_replicas_concurrent_one_idp_call_one_winner", func(t *testing.T) {
				idpEntered := make(chan struct{}, 2)
				idpRelease := make(chan struct{})
				env := setup(t, func(_ context.Context, _ *oauth2.Token, _ idstate.State) (*oauth2.Token, error) {
					idpEntered <- struct{}{}
					<-idpRelease
					return okToken()
				})

				var wA, wB *httptest.ResponseRecorder
				var wg sync.WaitGroup
				wg.Go(func() { wA = env.post(t.Context(), env.hA, env.rt1) })
				<-idpEntered
				wg.Go(func() { wB = env.post(t.Context(), env.hB, env.rt1) })
				time.Sleep(50 * time.Millisecond)
				close(idpRelease)
				wg.Wait()

				codes := []int{wA.Code, wB.Code}
				assert.ElementsMatch(t, []int{http.StatusOK, http.StatusBadRequest}, codes,
					"concurrent requests on 2 replicas must produce 1 winner (200) and 1 loser (400 invalid_grant)")
				assert.Equal(t, int32(1), env.idpCalls.Load(), "must make exactly 1 IdP call across both replicas")
			})

			t.Run("real_replay_after_success_revokes_family", func(t *testing.T) {
				env := setup(t, func(_ context.Context, _ *oauth2.Token, _ idstate.State) (*oauth2.Token, error) {
					return okToken()
				})

				w1 := env.post(t.Context(), env.hA, env.rt1)
				require.Equal(t, http.StatusOK, w1.Code)
				var resp1 oauth21proto.TokenResponse
				require.NoError(t, json.Unmarshal(w1.Body.Bytes(), &resp1))
				rt2 := resp1.GetRefreshToken()
				require.NotEmpty(t, rt2)

				// Replaying already-spent rt1 must return 400 invalid_grant and revoke the family.
				wReplay := env.post(t.Context(), env.hB, env.rt1)
				require.Equal(t, http.StatusBadRequest, wReplay.Code)
				assert.Contains(t, wReplay.Body.String(), "invalid_grant")

				// Active descendant rt2 must now be revoked too!
				wDesc := env.post(t.Context(), env.hA, rt2)
				require.Equal(t, http.StatusBadRequest, wDesc.Code)
				assert.Contains(t, wDesc.Body.String(), "invalid_grant")
			})
		})
	}
}

func TestStateCAS_SlowProvider5sAnd20s_BrowserAndMCP(t *testing.T) {
	for _, delay := range []time.Duration{5 * time.Second, 20 * time.Second} {
		t.Run(fmt.Sprintf("delay_%ds", int(delay.Seconds())), func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			store, err := statecas.OpenSQLite("memory://")
			require.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })

			rev := statecas.NewRevocationList(store, time.Second, 30*time.Second, true)
			require.NoError(t, rev.Bootstrap(ctx))
			sc, err := statecas.NewSessionCache(ctx, rev)
			require.NoError(t, err)

			var idpCalls atomic.Int32
			auth := &stubAuth{
				fn: func(rctx context.Context, _ *oauth2.Token, s idstate.State) (*oauth2.Token, error) {
					n := idpCalls.Add(1)
					select {
					case <-time.After(delay):
						s.SetRawIDToken(makeJWTWithExp(time.Now().Add(time.Hour)))
						return &oauth2.Token{
							AccessToken:  fmt.Sprintf("at-rot-%d", n),
							RefreshToken: fmt.Sprintf("rt-rot-%d", n),
							TokenType:    "Bearer",
							Expiry:       time.Now().Add(time.Hour),
						}, nil
					case <-rctx.Done():
						return nil, &statecas.ExchangeError{Outcome: statecas.OutcomeUnknown, Err: rctx.Err()}
					}
				},
			}
			getAuth := func(context.Context, string) (identity.Authenticator, error) { return auth, nil }

			sharedKey := make([]byte, 32)
			for i := range sharedKey {
				sharedKey[i] = byte(i + 71)
			}
			cfg := testMCPConfig(t, sharedKey)
			h, err := New(ctx, DefaultPrefix, cfg, nil, http.DefaultClient,
				WithAuthenticatorGetter(getAuth),
				WithGrantStore(store, rev, "replica-mcp", sc),
			)
			require.NoError(t, err)

			cid, err := h.storage.RegisterClient(ctx, &rfc7591v1.ClientRegistration{
				ResponseMetadata: &rfc7591v1.Metadata{
					TokenEndpointAuthMethod: new("none"),
					RedirectUris:            []string{outcomeTestRedirect},
				},
			})
			require.NoError(t, err)

			// Browser session + MCP refresh token sharing one single grant owner.
			now := time.Now().UTC()
			sessID := fmt.Sprintf("sess-slow-%d", int(delay.Seconds()))
			sess := session.Create("idp-slow", sessID, "slow-user", now.Add(-time.Hour), 24*time.Hour)
			sess.OauthToken = &session.OAuthToken{
				AccessToken:  "at-expired",
				RefreshToken: "rt-initial",
				TokenType:    "Bearer",
				ExpiresAt:    timestamppb.New(now.Add(-time.Minute)),
			}
			require.NoError(t, sc.Save(ctx, nil, &statecas.SessionView{
				Session: sess,
				User:    &user.User{Id: "slow-user", Email: "slow@example.com"},
			}))

			refresher := manager.NewSessionRefresher(store, "replica-browser", rev,
				manager.WithGetAuthenticator(getAuth),
			)
			rtID := fmt.Sprintf("rt-slow-%d", int(delay.Seconds()))
			rec := &oauth21proto.MCPRefreshToken{
				Id:              rtID,
				UserId:          "slow-user",
				ClientId:        cid,
				IdpId:           "idp-slow",
				SessionId: sessID,
				IssuedAt:        timestamppb.New(now),
				ExpiresAt:       timestamppb.New(now.Add(24 * time.Hour)),
				Scopes:          []string{"openid"},
			}
			require.NoError(t, h.stateStorage.PutMCPRefreshTokenInFamily(ctx, rec, "fam-slow", 1))
			encRT, err := h.CreateRefreshToken(rtID, cid, now.Add(24*time.Hour))
			require.NoError(t, err)

			// 1. Browser caller with short 200ms deadline gets temporary failure (NOT ErrReauthRequired),
			//    while the 5s/20s IdP exchange continues in background.
			view0, err := sc.ByID(ctx, sessID, 0)
			require.NoError(t, err)
			shortCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
			defer cancel()
			_, err = refresher.RefreshCached(shortCtx, sc, view0, true, false, 0)
			require.Error(t, err)
			require.NotErrorIs(t, err, statecas.ErrReauthRequired)
			require.ErrorIs(t, err, statecas.ErrTransientRefresh)

			// 2. MCP /token refresh joins the same in-flight slow exchange and succeeds with 200
			//    (no invalid_grant, no sign-in) and strictly 1 provider call total.
			form := url.Values{
				"grant_type":    {"refresh_token"},
				"client_id":     {cid},
				"refresh_token": {encRT},
			}
			req := httptest.NewRequest(http.MethodPost, DefaultPrefix+"/token", strings.NewReader(form.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			w := httptest.NewRecorder()
			h.HandlerFunc().ServeHTTP(w, req)
			require.Equal(t, http.StatusOK, w.Code, "MCP refresh must succeed after %v provider delay: %s", delay, w.Body.String())

			// 3. Browser session is now updated to the rotated token without re-login and with 1 IdP call.
			require.Eventually(t, func() bool {
				v, gerr := sc.ByID(ctx, sessID, 0)
				return gerr == nil && v.Session.GetOauthToken().GetAccessToken() == "at-rot-1"
			}, 2*time.Second, 20*time.Millisecond)
			assert.Equal(t, int32(1), idpCalls.Load(), "must make strictly 1 provider call for %v delay", delay)
		})
	}
}
