package authorize

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	envoy_service_auth_v3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/config/envoyconfig"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/policy/parser"
)

type slowReadStore struct {
	statecas.Store
	readDelay time.Duration
}

func (s *slowReadStore) Get(ctx context.Context, key string) (*statecas.Object, error) {
	if s.readDelay > 0 {
		time.Sleep(s.readDelay)
	}
	return s.Store.Get(ctx, key)
}

func (s *slowReadStore) List(ctx context.Context, prefix, startAfter string, limit int) ([]statecas.ListEntry, error) {
	if s.readDelay > 0 {
		time.Sleep(s.readDelay)
	}
	return s.Store.List(ctx, prefix, startAfter, limit)
}

// TestAuthorize_A14_StrictIdle_UsesArrivalTimeNotPostReadTime covers A14:
// a request arriving before the strict idle limit must NOT be denied just
// because reading the session from the bucket pushes post-read time past T,
// while a request arriving after T must still be refused.
func TestAuthorize_A14_StrictIdle_UsesArrivalTimeNotPostReadTime(t *testing.T) {
	ctx := t.Context()
	raw, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })

	// 100ms delay per store read models real cloud bucket latency.
	slow := &slowReadStore{Store: raw, readDelay: 100 * time.Millisecond}
	rev := statecas.NewRevocationList(raw, time.Second, time.Minute, true)
	require.NoError(t, rev.Bootstrap(ctx))

	// Writer cache uses fast store; authorize replica uses slow store (cold read).
	writerCache, err := statecas.NewSessionCache(ctx, rev)
	require.NoError(t, err)
	revSlow := statecas.NewRevocationList(slow, time.Second, time.Minute, true)
	_, err = revSlow.SyncOnce(ctx)
	require.NoError(t, err)
	replicaCache, err := statecas.NewSessionCache(ctx, revSlow)
	require.NoError(t, err)

	sharedKey := make([]byte, 32)
	cookieSecret := make([]byte, 32)
	for i := range sharedKey {
		sharedKey[i] = byte(i + 11)
		cookieSecret[i] = byte(i + 22)
	}
	upstream, err := url.Parse("http://127.0.0.1:9999")
	require.NoError(t, err)

	opts := config.NewDefaultOptions()
	opts.SharedKey = base64.StdEncoding.EncodeToString(sharedKey)
	opts.CookieSecret = base64.StdEncoding.EncodeToString(cookieSecret)
	opts.AuthenticateURLString = "https://authenticate.example.com"
	opts.Provider = "oidc"
	opts.ProviderURL = "https://accounts.google.com"
	opts.ClientID = "cid"
	opts.ClientSecret = "csec"
	opts.DataBroker.StorageType = config.StorageNoneName
	opts.StateStorageDSN = "file://" + t.TempDir()
	opts.StateStrictIdleTimeout = 500 * time.Millisecond
	opts.Policies = []config.Policy{{
		ID:                        "route-idle",
		From:                      "https://app.example.com",
		To:                        config.WeightedURLs{{URL: *upstream}},
		AllowAnyAuthenticatedUser: true,
	}}
	require.NoError(t, opts.Validate())
	cfg := config.New(opts)

	authz, err := New(ctx, cfg,
		WithStateStore(slow, "rep-a14"),
		WithRevocations(revSlow),
		WithSessionCache(replicaCache),
	)
	require.NoError(t, err)

	idpObj, err := opts.GetIdentityProviderForPolicy(nil)
	require.NoError(t, err)
	ss, err := config.NewSessionStore(opts)
	require.NoError(t, err)

	makeCookie := func(t *testing.T, id string, lastAccess time.Time) string {
		t.Helper()
		h := session.NewHandle(idpObj.GetId())
		h.Id = id
		h.UserId = "alice"
		s := session.Create(idpObj.GetId(), h.Id, "alice", lastAccess, time.Hour)
		s.RefreshDisabled = true
		require.NoError(t, writerCache.Save(ctx, h, &statecas.SessionView{
			Session:        s,
			User:           &user.User{Id: "alice", Email: "alice@example.com"},
			LastAccessedAt: lastAccess,
		}))
		rec := httptest.NewRecorder()
		require.NoError(t, ss.WriteSessionHandle(rec, h))
		var parts []string
		for _, c := range rec.Result().Cookies() {
			parts = append(parts, c.Name+"="+c.Value)
		}
		return parts[0]
	}

	doCheck := func(cookieHeader string) *envoy_service_auth_v3.CheckResponse {
		resp, cerr := authz.Check(ctx, &envoy_service_auth_v3.CheckRequest{
			Attributes: &envoy_service_auth_v3.AttributeContext{
				ContextExtensions: envoyconfig.MakeExtAuthzContextExtensions(false, "route-idle", opts.Policies[0].Checksum()),
				Request: &envoy_service_auth_v3.AttributeContext_Request{
					Http: &envoy_service_auth_v3.AttributeContext_HttpRequest{
						Id:     "req-idle",
						Method: http.MethodGet,
						Host:   "app.example.com",
						Scheme: "https",
						Path:   "/api",
						Headers: map[string]string{
							"accept": "application/json",
							"cookie": cookieHeader,
						},
					},
				},
			},
		})
		require.NoError(t, cerr)
		return resp
	}

	// 1. Request arrives 450ms after last activity (< 500ms limit), while slow
	//    store read takes 100ms (post-read time is 550ms > 500ms). Must ALLOW!
	cookieInWindow := makeCookie(t, "sid-in-window", time.Now().UTC().Add(-450*time.Millisecond))
	respIn := doCheck(cookieInWindow)
	assert.NotNil(t, respIn.GetOkResponse(), "request arriving at 450ms (< 500ms limit) must not be denied due to 100ms storage read latency")

	// 2. Request arrives 520ms after last activity (> 500ms limit). Must DENY (401)!
	cookiePastWindow := makeCookie(t, "sid-past-window", time.Now().UTC().Add(-520*time.Millisecond))
	respPast := doCheck(cookiePastWindow)
	require.NotNil(t, respPast.GetDeniedResponse(), "request arriving after 500ms limit must still be refused")
	assert.Equal(t, int32(http.StatusUnauthorized), int32(respPast.GetDeniedResponse().GetStatus().GetCode()))
}

// TestAuthorize_S3_DirectoryEvidenceAge_RouteIsolationAndDenyFailClosed covers S3:
//   - Directory data is usable for 10m from SourceTime; re-reading does not renew it.
//   - Past 10m, routes whose policy (allow OR deny) or trusted headers use that
//     directory type return 503 and preserve the cookie.
//   - Unrelated routes continue returning 200 OK.
//   - A failed lookup in a deny rule is never treated as an empty set.
func TestAuthorize_S3_DirectoryEvidenceAge_RouteIsolationAndDenyFailClosed(t *testing.T) {
	ctx := t.Context()
	raw, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })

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

	rev := statecas.NewRevocationList(raw, time.Second, 30*time.Second, true)
	require.NoError(t, rev.Bootstrap(ctx))
	sessCache, err := statecas.NewSessionCache(ctx, rev)
	require.NoError(t, err)

	sharedKey := make([]byte, 32)
	cookieSecret := make([]byte, 32)
	for i := range sharedKey {
		sharedKey[i] = byte(i + 51)
		cookieSecret[i] = byte(i + 62)
	}
	upstream, err := url.Parse("http://127.0.0.1:9999")
	require.NoError(t, err)

	passFalse := false
	passTrue := true
	allowGroupPPL := &config.PPLPolicy{Policy: &parser.Policy{
		Rules: []parser.Rule{{
			Action: parser.ActionAllow,
			Or:     []parser.Criterion{{Name: "groups", Data: parser.String("eng")}},
		}},
	}}
	denyGroupPPL := &config.PPLPolicy{Policy: &parser.Policy{
		Rules: []parser.Rule{
			{
				Action: parser.ActionAllow,
				Or:     []parser.Criterion{{Name: "authenticated_user", Data: parser.Number("1")}},
			},
			{
				Action: parser.ActionDeny,
				Or:     []parser.Criterion{{Name: "groups", Data: parser.String("blocked")}},
			},
		},
	}}

	opts := config.NewDefaultOptions()
	opts.SharedKey = base64.StdEncoding.EncodeToString(sharedKey)
	opts.CookieSecret = base64.StdEncoding.EncodeToString(cookieSecret)
	opts.AuthenticateURLString = "https://authenticate.example.com"
	opts.Provider = "oidc"
	opts.ProviderURL = "https://accounts.google.com"
	opts.ClientID = "cid"
	opts.ClientSecret = "csec"
	opts.DataBroker.StorageType = config.StorageNoneName
	opts.StateStorageDSN = "file://" + t.TempDir()
	opts.Policies = []config.Policy{
		{
			ID:                        "route-independent",
			From:                      "https://indep.example.com",
			To:                        config.WeightedURLs{{URL: *upstream}},
			AllowAnyAuthenticatedUser: true,
			PassIdentityHeaders:       &passFalse,
		},
		{
			ID:                  "route-group-allow",
			From:                "https://allow.example.com",
			To:                  config.WeightedURLs{{URL: *upstream}},
			Policy:              allowGroupPPL,
			PassIdentityHeaders: &passFalse,
		},
		{
			ID:                  "route-group-deny",
			From:                "https://deny.example.com",
			To:                  config.WeightedURLs{{URL: *upstream}},
			Policy:              denyGroupPPL,
			PassIdentityHeaders: &passFalse,
		},
		{
			ID:                        "route-trusted-headers",
			From:                      "https://headers.example.com",
			To:                        config.WeightedURLs{{URL: *upstream}},
			AllowAnyAuthenticatedUser: true,
			PassIdentityHeaders:       &passTrue,
		},
	}
	require.NoError(t, opts.Validate())
	cfg := config.New(opts)

	authz, err := New(ctx, cfg,
		WithStateStore(raw, "rep-s3"),
		WithRevocations(rev),
		WithSessionCache(sessCache),
	)
	require.NoError(t, err)
	authz.records.Now = clock

	// Publish fresh DirectoryUser & DirectoryGroup at SourceTime = now.
	srcT0 := clock()
	_, err = authz.records.Publish(ctx, "pomerium.io/DirectoryUser", map[string]json.RawMessage{
		"alice": json.RawMessage(`{"id":"alice","email":"alice@example.com","group_ids":["eng"]}`),
	}, "", srcT0)
	require.NoError(t, err)
	_, err = authz.records.Publish(ctx, "pomerium.io/DirectoryGroup", map[string]json.RawMessage{
		"eng":     json.RawMessage(`{"id":"eng","name":"Engineering"}`),
		"blocked": json.RawMessage(`{"id":"blocked","name":"Blocked"}`),
	}, "", srcT0)
	require.NoError(t, err)

	idpObj, err := opts.GetIdentityProviderForPolicy(nil)
	require.NoError(t, err)
	ss, err := config.NewSessionStore(opts)
	require.NoError(t, err)

	h := session.NewHandle(idpObj.GetId())
	h.Id = "sid-s3-alice"
	h.UserId = "alice"
	s := session.Create(idpObj.GetId(), h.Id, "alice", time.Now().UTC(), time.Hour)
	s.RefreshDisabled = true
	require.NoError(t, sessCache.Save(ctx, h, &statecas.SessionView{
		Session: s,
		User:    &user.User{Id: "alice", Email: "alice@example.com"},
	}))
	rec := httptest.NewRecorder()
	require.NoError(t, ss.WriteSessionHandle(rec, h))
	c := rec.Result().Cookies()[0]
	cookieHeader := c.Name + "=" + c.Value

	checkRoute := func(idx int, host string) *envoy_service_auth_v3.CheckResponse {
		p := opts.Policies[idx]
		resp, cerr := authz.Check(ctx, &envoy_service_auth_v3.CheckRequest{
			Attributes: &envoy_service_auth_v3.AttributeContext{
				ContextExtensions: envoyconfig.MakeExtAuthzContextExtensions(false, p.ID, p.Checksum()),
				Request: &envoy_service_auth_v3.AttributeContext_Request{
					Http: &envoy_service_auth_v3.AttributeContext_HttpRequest{
						Id:     "req-s3-" + p.ID,
						Method: http.MethodGet,
						Host:   host,
						Scheme: "https",
						Path:   "/",
						Headers: map[string]string{
							"accept": "application/json",
							"cookie": cookieHeader,
						},
					},
				},
			},
		})
		require.NoError(t, cerr)
		return resp
	}

	assert503KeepCookie := func(t *testing.T, resp *envoy_service_auth_v3.CheckResponse, label string) {
		t.Helper()
		require.NotNil(t, resp.GetDeniedResponse(), "%s must fail closed", label)
		assert.Equal(t, int32(http.StatusServiceUnavailable), int32(resp.GetDeniedResponse().GetStatus().GetCode()),
			"%s must return 503 temporary error", label)
		for _, hdr := range resp.GetDeniedResponse().GetHeaders() {
			assert.NotEqual(t, "set-cookie", hdr.GetHeader().GetKey(), "%s must keep the user's cookie on 503", label)
		}
	}

	// At +9m: all four routes succeed!
	advance(9 * time.Minute)
	assert.NotNil(t, checkRoute(0, "indep.example.com").GetOkResponse())
	assert.NotNil(t, checkRoute(1, "allow.example.com").GetOkResponse())
	assert.NotNil(t, checkRoute(2, "deny.example.com").GetOkResponse())
	assert.NotNil(t, checkRoute(3, "headers.example.com").GetOkResponse())

	// At +10m05s (past 10m from SourceTime):
	//  - route-independent STILL works (200 OK)
	//  - route-group-allow returns 503 (keeps cookie)
	//  - route-group-deny returns 503 (keeps cookie; failed lookup in deny rule is NEVER empty set!)
	//  - route-trusted-headers returns 503 (keeps cookie)
	advance(1*time.Minute + 5*time.Second)
	assert.NotNil(t, checkRoute(0, "indep.example.com").GetOkResponse(),
		"route independent of directory data must keep working past 10m")
	assert503KeepCookie(t, checkRoute(1, "allow.example.com"), "group allow route")
	assert503KeepCookie(t, checkRoute(2, "deny.example.com"), "group deny route")
	assert503KeepCookie(t, checkRoute(3, "headers.example.com"), "trusted identity headers route")
}
