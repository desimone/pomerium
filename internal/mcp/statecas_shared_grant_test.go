package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/mcp/extproc"
	oauth21proto "github.com/pomerium/pomerium/internal/oauth21/gen"
	"github.com/pomerium/pomerium/internal/opaquetoken"
	rfc7591v1 "github.com/pomerium/pomerium/internal/rfc7591"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/identity"
	idstate "github.com/pomerium/pomerium/pkg/identity/identity"
	"github.com/pomerium/pomerium/pkg/identity/manager"
)

// rotatingTokenServer simulates a strict RFC 9700 rotating OAuth 2.0 token
// endpoint: each refresh token may be exchanged strictly once; any replay
// returns 400 invalid_grant and increments replayCount.
type rotatingTokenServer struct {
	mu           sync.Mutex
	activeTokens map[string]int // refresh_token -> generation
	spentTokens  map[string]bool
	exchanges    atomic.Int32
	replays      atomic.Int32
	srv          *httptest.Server
}

func newRotatingTokenServer(t *testing.T, initialRTs ...string) *rotatingTokenServer {
	t.Helper()
	rs := &rotatingTokenServer{
		activeTokens: map[string]int{},
		spentTokens:  map[string]bool{},
	}
	for _, rt := range initialRTs {
		rs.activeTokens[rt] = 1
	}
	rs.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		rt := r.FormValue("refresh_token")
		rs.mu.Lock()
		defer rs.mu.Unlock()
		if rs.spentTokens[rt] {
			rs.replays.Add(1)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"refresh token reused"}`))
			return
		}
		gen, ok := rs.activeTokens[rt]
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"unknown refresh token"}`))
			return
		}
		delete(rs.activeTokens, rt)
		rs.spentTokens[rt] = true
		n := rs.exchanges.Add(1)
		nextGen := gen + 1
		nextRT := fmt.Sprintf("rt-g%d-%d", nextGen, n)
		rs.activeTokens[nextRT] = nextGen
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  fmt.Sprintf("at-g%d-%d", nextGen, n),
			"refresh_token": nextRT,
			"token_type":    "Bearer",
			"expires_in":    3600,
		})
	}))
	t.Cleanup(rs.srv.Close)
	return rs
}

type httpRotatingAuthenticator struct {
	identity.Authenticator
	tokenURL string
	now      func() time.Time
}

func (a *httpRotatingAuthenticator) UpdateUserInfo(context.Context, *oauth2.Token, any) error {
	return nil
}

func (a *httpRotatingAuthenticator) Refresh(ctx context.Context, tok *oauth2.Token, _ idstate.State) (*oauth2.Token, error) {
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tok.RefreshToken},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token endpoint status %d", resp.StatusCode)
	}
	var body struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	nowFn := a.now
	if nowFn == nil {
		nowFn = time.Now
	}
	return &oauth2.Token{
		AccessToken:  body.AccessToken,
		RefreshToken: body.RefreshToken,
		TokenType:    "Bearer",
		Expiry:       nowFn().Add(time.Duration(body.ExpiresIn) * time.Second),
	}, nil
}

func testMCPConfig(t *testing.T, sharedKey []byte, policies ...config.Policy) *config.Config {
	t.Helper()
	opts := config.NewDefaultOptions()
	opts.SharedKey = base64.StdEncoding.EncodeToString(sharedKey)
	opts.CookieExpire = time.Hour
	opts.AuthenticateURLString = "https://authenticate.example.com"
	opts.RuntimeFlags = config.RuntimeFlags{config.RuntimeFlagMCP: true}
	opts.Policies = policies
	return &config.Config{Options: opts}
}

func TestStateCAS_BrowserAndMCPPublicEndpointRace_SingleIdPExchange_AndReplayDetection(t *testing.T) {
	ctx := t.Context()
	sharedStore, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	defer sharedStore.Close()

	rev := statecas.NewRevocationList(sharedStore, time.Second, time.Minute, true)
	require.NoError(t, rev.Bootstrap(ctx))

	// Two independent replicas with separate disposable SQLite projections.
	sessReplicaA, err := statecas.NewSessionCache(ctx, rev)
	require.NoError(t, err)
	sessReplicaB, err := statecas.NewSessionCache(ctx, rev)
	require.NoError(t, err)

	idpSrv := newRotatingTokenServer(t, "rt-initial-1", "rt-legacy-family-1")
	auth := &httpRotatingAuthenticator{tokenURL: idpSrv.srv.URL}
	authGetter := func(_ context.Context, _ string) (identity.Authenticator, error) { return auth, nil }

	sharedKey := make([]byte, 32)
	for i := range sharedKey {
		sharedKey[i] = byte(i + 1)
	}
	cfg := testMCPConfig(t, sharedKey)

	mcpReplicaB, err := New(ctx, DefaultPrefix, cfg, nil, http.DefaultClient,
		WithAuthenticatorGetter(authGetter),
		WithGrantStore(sharedStore, rev, "replica-B", sessReplicaB),
	)
	require.NoError(t, err)

	browserRefresherA := manager.NewSessionRefresher(sharedStore, "replica-A", rev,
		manager.WithGetAuthenticator(authGetter),
	)

	// 1. Seed browser session on Replica A with an expired access token.
	h := session.NewHandle("okta")
	h.UserId = "alice"
	sess := session.Create("okta", h.Id, "alice", time.Now(), time.Hour)
	sess.OauthToken = &session.OAuthToken{
		AccessToken:  "at-expired",
		RefreshToken: "rt-initial-1",
		ExpiresAt:    timestamppb.New(time.Now().Add(-time.Minute)),
	}
	require.NoError(t, sessReplicaA.Save(ctx, h, &statecas.SessionView{
		Session: sess,
		User:    &user.User{Id: "alice", Email: "alice@example.com"},
	}))

	// 2. Register MCP client & issue authorization code; race 2 concurrent code redemptions.
	clientID, err := mcpReplicaB.storage.RegisterClient(ctx, &rfc7591v1.ClientRegistration{
		ResponseMetadata: &rfc7591v1.Metadata{
			TokenEndpointAuthMethod: new("none"),
			RedirectUris:            []string{"https://client.example/cb"},
		},
	})
	require.NoError(t, err)
	authReqID, err := mcpReplicaB.storage.CreateAuthorizationRequest(ctx, &oauth21proto.AuthorizationRequest{
		ClientId:  clientID,
		SessionId: h.Id,
		UserId:    "alice",
		Scopes:    []string{"openid"},
	})
	require.NoError(t, err)
	codeStr, err := opaquetoken.Seal(opaquetoken.TypeAuthorization, authReqID, time.Now().Add(time.Minute), clientID, mcpReplicaB.cipher, 0)
	require.NoError(t, err)

	redeemCode := func() *httptest.ResponseRecorder {
		form := url.Values{
			"grant_type": {"authorization_code"},
			"client_id":  {clientID},
			"code":       {codeStr},
		}
		req := httptest.NewRequest(http.MethodPost, DefaultPrefix+"/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		mcpReplicaB.HandlerFunc().ServeHTTP(rec, req)
		return rec
	}

	var codeWG sync.WaitGroup
	codeRecs := make([]*httptest.ResponseRecorder, 2)
	codeStart := make(chan struct{})
	for i := range 2 {
		codeWG.Go(func() {
			<-codeStart
			codeRecs[i] = redeemCode()
		})
	}
	close(codeStart)
	codeWG.Wait()

	var okCount int
	var initialMCPRT string
	for _, rec := range codeRecs {
		if rec.Code == http.StatusOK {
			okCount++
			var tr struct {
				RefreshToken string `json:"refresh_token"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &tr))
			initialMCPRT = tr.RefreshToken
		} else {
			require.Equal(t, http.StatusBadRequest, rec.Code)
		}
	}
	require.Equal(t, 1, okCount, "strictly one concurrent auth code redemption may succeed")
	require.NotEmpty(t, initialMCPRT)

	// 3. Race Browser refresh (Replica A) AND MCP public /token refresh (Replica B)
	//    against the EXACT same rotating IdP refresh token!
	viewA, err := sessReplicaA.Get(ctx, h)
	require.NoError(t, err)

	raceStart := make(chan struct{})
	var browserView *statecas.SessionView
	var browserErr error
	var mcpRec *httptest.ResponseRecorder
	var raceWG sync.WaitGroup
	raceWG.Go(func() {
		<-raceStart
		browserView, browserErr = browserRefresherA.RefreshCached(ctx, sessReplicaA, viewA, true, false, 0)
	})
	raceWG.Go(func() {
		<-raceStart
		form := url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {clientID},
			"refresh_token": {initialMCPRT},
		}
		req := httptest.NewRequest(http.MethodPost, DefaultPrefix+"/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		mcpReplicaB.HandlerFunc().ServeHTTP(rec, req)
		mcpRec = rec
	})
	close(raceStart)
	raceWG.Wait()

	require.NoError(t, browserErr)
	require.Equal(t, http.StatusOK, mcpRec.Code, "MCP token refresh body: %s", mcpRec.Body.String())
	require.Equal(t, int32(1), idpSrv.exchanges.Load(), "browser + MCP race must execute strictly ONE IdP exchange")
	require.Equal(t, int32(0), idpSrv.replays.Load(), "zero IdP refresh token replays allowed")
	require.Equal(t, "at-g2-1", browserView.Session.GetOauthToken().GetAccessToken())

	var rotatedResp struct {
		RefreshToken string `json:"refresh_token"`
	}
	require.NoError(t, json.Unmarshal(mcpRec.Body.Bytes(), &rotatedResp))
	require.NotEmpty(t, rotatedResp.RefreshToken)
	require.NotEqual(t, initialMCPRT, rotatedResp.RefreshToken)

	// 4. RFC 9700 §4.14 replay detection: replaying spent initialMCPRT fails AND
	//    immediately revokes the active descendant rotatedResp.RefreshToken!
	postRefresh := func(rt string) *httptest.ResponseRecorder {
		form := url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {clientID},
			"refresh_token": {rt},
		}
		req := httptest.NewRequest(http.MethodPost, DefaultPrefix+"/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		mcpReplicaB.HandlerFunc().ServeHTTP(rec, req)
		return rec
	}
	replayRec := postRefresh(initialMCPRT)
	require.Equal(t, http.StatusBadRequest, replayRec.Code)
	descendantRec := postRefresh(rotatedResp.RefreshToken)
	require.Equal(t, http.StatusBadRequest, descendantRec.Code, "active descendant must be revoked after replay")

	// 5. Legacy migrated token family (SessionId == "", UpstreamRefreshToken set,
	//    outliving any browser session) refreshes via family-scoped GrantOwner.
	legacyRec := &oauth21proto.MCPRefreshToken{
		Id:                   "legacy-rt-1",
		UserId:               "charlie",
		ClientId:             clientID,
		IdpId:                "okta",
		UpstreamRefreshToken: "rt-legacy-family-1",
		IssuedAt:             timestamppb.Now(),
		ExpiresAt:            timestamppb.New(time.Now().Add(time.Hour)),
		Scopes:               []string{"openid"},
	}
	require.NoError(t, mcpReplicaB.storage.PutMCPRefreshToken(ctx, legacyRec))
	legacyTokenStr, err := mcpReplicaB.CreateRefreshToken(legacyRec.Id, clientID, legacyRec.ExpiresAt.AsTime())
	require.NoError(t, err)
	legacyResp := postRefresh(legacyTokenStr)
	require.Equal(t, http.StatusOK, legacyResp.Code, "legacy token migration refresh failed: %s", legacyResp.Body.String())
	require.Equal(t, int32(2), idpSrv.exchanges.Load())
	require.Equal(t, int32(0), idpSrv.replays.Load())
}

func TestStateCAS_SharedAppMultipleUpstreamsTwoViewers_ConsentAndPendingCallback(t *testing.T) {
	ctx := t.Context()
	sharedStore, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	defer sharedStore.Close()

	rev := statecas.NewRevocationList(sharedStore, time.Second, time.Minute, true)
	require.NoError(t, rev.Bootstrap(ctx))

	gmailSrv := newRotatingTokenServer(t, "rt-alice-gmail", "rt-bob-gmail")
	githubSrv := newRotatingTokenServer(t, "rt-alice-github", "rt-bob-github")

	sharedKey := make([]byte, 32)
	for i := range sharedKey {
		sharedKey[i] = byte(i + 7)
	}
	cfg := testMCPConfig(t, sharedKey,
		config.Policy{
			ID:   "route-gmail",
			From: "https://gmail.mcp.example.com",
			To:   config.WeightedURLs{{URL: url.URL{Scheme: "https", Host: "api.gmail.example"}}},
			MCP:  &config.MCP{Server: &config.MCPServer{}},
		},
		config.Policy{
			ID:   "route-github",
			From: "https://github.mcp.example.com",
			To:   config.WeightedURLs{{URL: url.URL{Scheme: "https", Host: "api.github.example"}}},
			MCP:  &config.MCP{Server: &config.MCPServer{}},
		},
	)

	upA, err := NewUpstreamAuthHandler(ctx, cfg, http.DefaultClient, WithUpstreamGrantStore(sharedStore, rev, "rep-A"))
	require.NoError(t, err)
	upB, err := NewUpstreamAuthHandler(ctx, cfg, http.DefaultClient, WithUpstreamGrantStore(sharedStore, rev, "rep-B"))
	require.NoError(t, err)

	// Shared upstream OAuth client registration shared across Alice and Bob.
	require.NoError(t, upA.storage.PutUpstreamOAuthClient(ctx, &oauth21proto.UpstreamOAuthClient{
		Issuer:         "https://accounts.google.com",
		DownstreamHost: "gmail.mcp.example.com",
		ClientId:       "shared-app-client",
	}))
	gotClient, err := upB.storage.GetUpstreamOAuthClient(ctx, "https://accounts.google.com", "gmail.mcp.example.com")
	require.NoError(t, err)
	require.Equal(t, "shared-app-client", gotClient.ClientId)

	// Pending upstream auth callback lookup by state across replicas.
	require.NoError(t, upA.storage.PutPendingUpstreamAuth(ctx, &oauth21proto.PendingUpstreamAuth{
		StateId:        "state-xyz",
		UserId:         "alice",
		DownstreamHost: "gmail.mcp.example.com",
		RouteId:        "route-gmail",
		ExpiresAt:      timestamppb.New(time.Now().Add(time.Minute)),
	}))
	gotPending, err := upB.storage.GetPendingUpstreamAuthByState(ctx, "state-xyz")
	require.NoError(t, err)
	require.Equal(t, "alice", gotPending.UserId)

	// Consent grant and durable withdrawal across replicas.
	require.NoError(t, upA.storage.PutMCPClientConsent(ctx, "alice", "route-gmail", "shared-app-client"))
	hasConsent, err := upB.storage.HasMCPClientConsent(ctx, "alice", "route-gmail", "shared-app-client")
	require.NoError(t, err)
	require.True(t, hasConsent)
	require.NoError(t, upA.stateStorage.WithdrawMCPClientConsent(ctx, "alice", "route-gmail", "shared-app-client"))
	hasConsent, err = upB.storage.HasMCPClientConsent(ctx, "alice", "route-gmail", "shared-app-client")
	require.NoError(t, err)
	require.False(t, hasConsent)

	// Seed independent expired grants for Alice (Gmail + GitHub) and Bob (Gmail + GitHub).
	seed := func(userID, routeID, upstream, tokenURL, rt string) {
		require.NoError(t, upA.storage.PutUpstreamMCPToken(ctx, &oauth21proto.UpstreamMCPToken{
			UserId:                    userID,
			RouteId:                   routeID,
			UpstreamServer:            upstream,
			AccessToken:               "expired-" + userID,
			RefreshToken:              rt,
			ExpiresAt:                 timestamppb.New(time.Now().Add(-time.Minute)),
			IssuedAt:                  timestamppb.Now(),
			TokenEndpoint:             tokenURL,
			ClientId:                  "shared-app-client",
			AuthorizationServerIssuer: tokenURL,
		}))
	}
	seed("alice", "route-gmail", "https://api.gmail.example", gmailSrv.srv.URL, "rt-alice-gmail")
	seed("alice", "route-github", "https://api.github.example", githubSrv.srv.URL, "rt-alice-github")
	seed("bob", "route-gmail", "https://api.gmail.example", gmailSrv.srv.URL, "rt-bob-gmail")
	seed("bob", "route-github", "https://api.github.example", githubSrv.srv.URL, "rt-bob-github")

	// Burst 16 concurrent calls across both replicas for Alice Gmail -> strictly 1 Gmail exchange for Alice.
	var wg sync.WaitGroup
	aliceGmailTokens := make([]string, 16)
	start := make(chan struct{})
	for i := range 16 {
		h := upA
		if i%2 == 1 {
			h = upB
		}
		wg.Go(func() {
			<-start
			tok, gerr := h.GetUpstreamToken(ctx, &extproc.RouteContext{RouteID: "route-gmail", UserID: "alice"}, "gmail.mcp.example.com")
			require.NoError(t, gerr)
			aliceGmailTokens[i] = tok
		})
	}
	close(start)
	wg.Wait()

	for _, tok := range aliceGmailTokens {
		require.Equal(t, aliceGmailTokens[0], tok)
		require.True(t, strings.HasPrefix(tok, "at-g2-"))
	}
	require.Equal(t, int32(1), gmailSrv.exchanges.Load(), "16 concurrent Alice Gmail calls across 2 replicas -> 1 exchange")

	// Alice GitHub, Bob Gmail, Bob GitHub each resolve their own isolated grants.
	aliceGH, err := upB.GetUpstreamToken(ctx, &extproc.RouteContext{RouteID: "route-github", UserID: "alice"}, "github.mcp.example.com")
	require.NoError(t, err)
	bobGmail, err := upB.GetUpstreamToken(ctx, &extproc.RouteContext{RouteID: "route-gmail", UserID: "bob"}, "gmail.mcp.example.com")
	require.NoError(t, err)
	bobGH, err := upA.GetUpstreamToken(ctx, &extproc.RouteContext{RouteID: "route-github", UserID: "bob"}, "github.mcp.example.com")
	require.NoError(t, err)

	require.NotEqual(t, aliceGmailTokens[0], bobGmail)
	require.NotEqual(t, aliceGH, bobGH)
	require.Equal(t, int32(2), gmailSrv.exchanges.Load())
	require.Equal(t, int32(2), githubSrv.exchanges.Load())
	require.Equal(t, int32(0), gmailSrv.replays.Load())
	require.Equal(t, int32(0), githubSrv.replays.Load())
}

func TestStateCAS_MCPLifetime_NaturalExpirySurvivesSweep_AndExplicitSignOutIsTerminal(t *testing.T) {
	ctx := t.Context()
	sharedStore, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	defer sharedStore.Close()

	rev := statecas.NewRevocationList(sharedStore, time.Second, time.Minute, true)
	require.NoError(t, rev.Bootstrap(ctx))

	sessReplicaA, err := statecas.NewSessionCache(ctx, rev)
	require.NoError(t, err)
	sessReplicaB, err := statecas.NewSessionCache(ctx, rev)
	require.NoError(t, err)

	idpSrv := newRotatingTokenServer(t, "rt-exp-1", "rt-signout-1")
	auth := &httpRotatingAuthenticator{tokenURL: idpSrv.srv.URL}
	authGetter := func(_ context.Context, _ string) (identity.Authenticator, error) { return auth, nil }

	sharedKey := make([]byte, 32)
	for i := range sharedKey {
		sharedKey[i] = byte(i + 19)
	}
	cfg := testMCPConfig(t, sharedKey)

	mcpReplicaB, err := New(ctx, DefaultPrefix, cfg, nil, http.DefaultClient,
		WithAuthenticatorGetter(authGetter),
		WithGrantStore(sharedStore, rev, "replica-B", sessReplicaB),
	)
	require.NoError(t, err)

	clientID, err := mcpReplicaB.storage.RegisterClient(ctx, &rfc7591v1.ClientRegistration{
		ResponseMetadata: &rfc7591v1.Metadata{
			TokenEndpointAuthMethod: new("none"),
			RedirectUris:            []string{"https://client.example/cb"},
		},
	})
	require.NoError(t, err)

	issueMCP := func(sessID, userID string) (string, string) {
		authReqID, aerr := mcpReplicaB.storage.CreateAuthorizationRequest(ctx, &oauth21proto.AuthorizationRequest{
			ClientId:  clientID,
			SessionId: sessID,
			UserId:    userID,
			Scopes:    []string{"openid"},
		})
		require.NoError(t, aerr)
		codeStr, serr := opaquetoken.Seal(opaquetoken.TypeAuthorization, authReqID, time.Now().Add(time.Minute), clientID, mcpReplicaB.cipher, 0)
		require.NoError(t, serr)
		form := url.Values{
			"grant_type": {"authorization_code"},
			"client_id":  {clientID},
			"code":       {codeStr},
		}
		req := httptest.NewRequest(http.MethodPost, DefaultPrefix+"/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		mcpReplicaB.HandlerFunc().ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var tr struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &tr))
		require.NotEmpty(t, tr.AccessToken)
		require.NotEmpty(t, tr.RefreshToken)
		return tr.AccessToken, tr.RefreshToken
	}

	postRefresh := func(rt string) *httptest.ResponseRecorder {
		form := url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {clientID},
			"refresh_token": {rt},
		}
		req := httptest.NewRequest(http.MethodPost, DefaultPrefix+"/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		mcpReplicaB.HandlerFunc().ServeHTTP(rec, req)
		return rec
	}

	// Case A: Source browser session naturally expires AND is physically swept
	// from storage by SweepExpired. The single durable grant survives for the
	// authorized MCP lifetime, mints a fresh session without copying the
	// rotating refresh token, and never revives the expired browser session.
	hExp := session.NewHandle("okta")
	hExp.UserId = "alice"
	sExp := session.Create("okta", hExp.Id, "alice", time.Now(), 200*time.Millisecond)
	sExp.OauthToken = &session.OAuthToken{
		AccessToken:  "at-exp-init",
		RefreshToken: "rt-exp-1",
		ExpiresAt:    timestamppb.New(time.Now().Add(time.Minute)),
	}
	require.NoError(t, sessReplicaA.Save(ctx, hExp, &statecas.SessionView{
		Session: sExp,
		User:    &user.User{Id: "alice", Email: "alice@example.com"},
	}))

	_, rt1 := issueMCP(hExp.Id, "alice")
	// Verify MCPRefreshToken did not copy the rotating IdP refresh token.
	rt1Code, err := mcpReplicaB.DecryptRefreshToken(rt1, clientID)
	require.NoError(t, err)
	rt1Rec, err := mcpReplicaB.storage.GetMCPRefreshToken(ctx, rt1Code.Id)
	require.NoError(t, err)
	require.Equal(t, hExp.Id, rt1Rec.GetSessionId())
	require.Empty(t, rt1Rec.GetUpstreamRefreshToken(), "rotating IdP refresh token must not be copied onto MCPRefreshToken")

	time.Sleep(250 * time.Millisecond)
	sweptSess, err := statecas.SweepExpired(ctx, sharedStore, "sessions/", time.Now().UTC().Add(time.Second), 24*time.Hour)
	require.NoError(t, err)
	require.Equal(t, 1, sweptSess, "expired browser session should be swept")
	sweptGrants, err := statecas.SweepExpired(ctx, sharedStore, "grants/", time.Now().UTC().Add(time.Second), 24*time.Hour)
	require.NoError(t, err)
	require.Equal(t, 0, sweptGrants, "durable MCP grant must survive browser session sweep")

	// Old browser session handle is denied before refresh.
	_, err = sessReplicaA.Get(ctx, hExp)
	require.Error(t, err)

	// First MCP refresh after natural browser expiry + sweep succeeds with 1 IdP rotation.
	resp1 := postRefresh(rt1)
	require.Equal(t, http.StatusOK, resp1.Code, resp1.Body.String())
	require.Equal(t, int32(1), idpSrv.exchanges.Load())
	require.Equal(t, int32(0), idpSrv.replays.Load())
	var tr1 struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	require.NoError(t, json.Unmarshal(resp1.Body.Bytes(), &tr1))
	require.NotEqual(t, rt1, tr1.RefreshToken)

	// Recreated session has a brand-new ID, fresh access token, and NO copied refresh token.
	newSessID, newSessVer, err := mcpReplicaB.GetSessionAndVersionFromAccessToken(tr1.AccessToken)
	require.NoError(t, err)
	require.NotEqual(t, hExp.Id, newSessID, "must mint a new session instead of reviving expired browser session")
	newView1, err := sessReplicaA.ByID(ctx, newSessID, newSessVer)
	require.NoError(t, err)
	require.Equal(t, "at-g2-1", newView1.Session.GetOauthToken().GetAccessToken())
	require.Empty(t, newView1.Session.GetOauthToken().GetRefreshToken(), "recreated session must never copy the rotating IdP refresh token")

	// Expired source browser handle stays denied (never revived).
	_, err = sessReplicaA.Get(ctx, hExp)
	require.Error(t, err)
	_, err = sessReplicaB.Get(ctx, hExp)
	require.Error(t, err)

	// Rotated MCPRefreshToken stays anchored to the single durable grant owner
	// (hExp.Id), so a second refresh succeeds against the exact same grant.
	rt2Code, err := mcpReplicaB.DecryptRefreshToken(tr1.RefreshToken, clientID)
	require.NoError(t, err)
	rt2Rec, err := mcpReplicaB.storage.GetMCPRefreshToken(ctx, rt2Code.Id)
	require.NoError(t, err)
	require.Equal(t, hExp.Id, rt2Rec.GetSessionId())
	require.Empty(t, rt2Rec.GetUpstreamRefreshToken())

	resp2 := postRefresh(tr1.RefreshToken)
	require.Equal(t, http.StatusOK, resp2.Code, resp2.Body.String())
	// R8: RecreateSessionFromGrant uses GetFreshToken so an immediate refresh
	// (or retry after process death between steps 2 and 3) reuses the still-valid
	// gen-2 access token instead of burning a second IdP rotation.
	require.Equal(t, int32(1), idpSrv.exchanges.Load())
	require.Equal(t, int32(0), idpSrv.replays.Load())

	// Case B: Explicit browser sign-out terminally revokes the shared grant
	// with zero IdP calls, even if the session record is subsequently gone.
	hOut := session.NewHandle("okta")
	hOut.UserId = "bob"
	sOut := session.Create("okta", hOut.Id, "bob", time.Now(), time.Hour)
	sOut.OauthToken = &session.OAuthToken{
		AccessToken:  "at-signout-init",
		RefreshToken: "rt-signout-1",
		ExpiresAt:    timestamppb.New(time.Now().Add(time.Minute)),
	}
	require.NoError(t, sessReplicaA.Save(ctx, hOut, &statecas.SessionView{
		Session: sOut,
		User:    &user.User{Id: "bob", Email: "bob@example.com"},
	}))
	_, rtOut := issueMCP(hOut.Id, "bob")

	_, err = sessReplicaA.Revoke(ctx, hOut)
	require.NoError(t, err)

	// Even if the tombstoned session object is swept later, the GrantRevoked
	// tombstone keeps MCP refresh terminally denied with 0 IdP exchanges.
	sweptOut, err := statecas.SweepExpired(ctx, sharedStore, "sessions/", time.Now().UTC().Add(48*time.Hour), 24*time.Hour)
	require.NoError(t, err)
	require.GreaterOrEqual(t, sweptOut, 1)

	outResp := postRefresh(rtOut)
	require.Equal(t, http.StatusBadRequest, outResp.Code, outResp.Body.String())
	require.Contains(t, outResp.Body.String(), "invalid_grant")
	require.Equal(t, int32(1), idpSrv.exchanges.Load(), "explicit sign-out must make zero IdP exchanges")
	require.Equal(t, int32(0), idpSrv.replays.Load())
}

type grantWriteCountingStore struct {
	statecas.Store
	grantWrites       atomic.Int32
	onAttemptConflict func()
}

func (s *grantWriteCountingStore) PutIfNoneMatch(ctx context.Context, key string, data []byte) (string, error) {
	if strings.HasPrefix(key, "grants/") {
		s.grantWrites.Add(1)
	}
	ver, err := s.Store.PutIfNoneMatch(ctx, key, data)
	if err != nil && strings.HasPrefix(key, "attempts/") && s.onAttemptConflict != nil {
		s.onAttemptConflict()
	}
	return ver, err
}

func (s *grantWriteCountingStore) PutIfMatch(ctx context.Context, key, expectedVersion string, data []byte) (string, error) {
	if strings.HasPrefix(key, "grants/") {
		s.grantWrites.Add(1)
	}
	return s.Store.PutIfMatch(ctx, key, expectedVersion, data)
}

func (s *grantWriteCountingStore) DeleteIfMatch(ctx context.Context, key, expectedVersion string) error {
	if strings.HasPrefix(key, "grants/") {
		s.grantWrites.Add(1)
	}
	return s.Store.DeleteIfMatch(ctx, key, expectedVersion)
}

type blockingAuthenticator struct {
	*httpRotatingAuthenticator
	inRefresh chan struct{}
	release   chan struct{}
	once      sync.Once
}

func (b *blockingAuthenticator) Refresh(ctx context.Context, tok *oauth2.Token, s idstate.State) (*oauth2.Token, error) {
	b.once.Do(func() { close(b.inRefresh) })
	select {
	case <-b.release:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return b.httpRotatingAuthenticator.Refresh(ctx, tok, s)
}

func TestStateCAS_MCPLifetime_RollingRotationCrossesOriginalDeadline_SingleGrantWrite(t *testing.T) {
	ctx := t.Context()
	rawStore, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	defer rawStore.Close()
	countingStore := &grantWriteCountingStore{Store: rawStore}

	// Deterministic clock starting at current wall time so SessionCache TTL
	// checks pass on Day 0, then advancing cleanly to Day 2 and Day 366.
	t0 := time.Now().UTC()
	var clockMu sync.RWMutex
	now := t0
	clock := func() time.Time {
		clockMu.RLock()
		defer clockMu.RUnlock()
		return now
	}
	setClock := func(ts time.Time) {
		clockMu.Lock()
		now = ts.UTC()
		clockMu.Unlock()
	}

	rev := statecas.NewRevocationList(countingStore, time.Second, time.Minute, true)
	require.NoError(t, rev.Bootstrap(ctx))

	sessReplicaA, err := statecas.NewSessionCache(ctx, rev)
	require.NoError(t, err)
	sessReplicaB, err := statecas.NewSessionCache(ctx, rev)
	require.NoError(t, err)

	idpSrv := newRotatingTokenServer(t, "rt-rolling-exp-1", "rt-rolling-live-1", "rt-race-2h-1", "rt-browser-only-1")
	auth := &httpRotatingAuthenticator{tokenURL: idpSrv.srv.URL, now: clock}
	authGetter := func(_ context.Context, _ string) (identity.Authenticator, error) { return auth, nil }

	sharedKey := make([]byte, 32)
	for i := range sharedKey {
		sharedKey[i] = byte(i + 37)
	}
	cfg := testMCPConfig(t, sharedKey)

	mcpHandler, err := New(ctx, DefaultPrefix, cfg, nil, http.DefaultClient,
		WithAuthenticatorGetter(authGetter),
		WithGrantStore(countingStore, rev, "replica-B", sessReplicaB),
	)
	require.NoError(t, err)
	mcpHandler.now = clock
	mcpHandler.stateStorage.now = clock

	clientID, err := mcpHandler.storage.RegisterClient(ctx, &rfc7591v1.ClientRegistration{
		ResponseMetadata: &rfc7591v1.Metadata{
			TokenEndpointAuthMethod: new("none"),
			RedirectUris:            []string{"https://client.example/cb"},
		},
	})
	require.NoError(t, err)

	issueMCP := func(sessID, userID string) string {
		authReqID, aerr := mcpHandler.storage.CreateAuthorizationRequest(ctx, &oauth21proto.AuthorizationRequest{
			ClientId:  clientID,
			SessionId: sessID,
			UserId:    userID,
			Scopes:    []string{"openid"},
		})
		require.NoError(t, aerr)
		codeStr, serr := opaquetoken.Seal(opaquetoken.TypeAuthorization, authReqID, clock().Add(time.Minute), clientID, mcpHandler.cipher, 0)
		require.NoError(t, serr)
		form := url.Values{
			"grant_type": {"authorization_code"},
			"client_id":  {clientID},
			"code":       {codeStr},
		}
		req := httptest.NewRequest(http.MethodPost, DefaultPrefix+"/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		mcpHandler.HandlerFunc().ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var tr struct {
			RefreshToken string `json:"refresh_token"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &tr))
		require.NotEmpty(t, tr.RefreshToken)
		return tr.RefreshToken
	}

	// --- Subtest A: Expired/swept browser session rotates on Day 2 (valid until Day 367),
	//     then crosses the original Day 365 (+1h) deadline on Day 366.
	//     Each rotation must perform strictly ONE grant write (no second rapid write). ---
	hExp := session.NewHandle("okta")
	hExp.UserId = "alice"
	sExp := session.Create("okta", hExp.Id, "alice", t0, time.Hour)
	sExp.OauthToken = &session.OAuthToken{
		AccessToken:  "at-exp-day0",
		RefreshToken: "rt-rolling-exp-1",
		ExpiresAt:    timestamppb.New(t0.Add(time.Hour)),
	}
	require.NoError(t, sessReplicaA.Save(ctx, hExp, &statecas.SessionView{
		Session: sExp,
		User:    &user.User{Id: "alice", Email: "alice@example.com"},
	}))

	countingStore.grantWrites.Store(0)
	rt1 := issueMCP(hExp.Id, "alice")
	require.Equal(t, int32(1), countingStore.grantWrites.Load(), "initial MCP issue writes grant once")

	// Day 2: browser session expired and swept; cold replica rotates rt1 -> rt2 (valid until Day 367).
	day2 := t0.Add(48 * time.Hour)
	setClock(day2)
	sweptDay2, err := statecas.SweepExpired(ctx, countingStore, "sessions/", day2, 24*time.Hour)
	require.NoError(t, err)
	require.Equal(t, 1, sweptDay2)

	sessDay2, err := statecas.NewSessionCache(ctx, rev)
	require.NoError(t, err)
	mcpDay2, err := New(ctx, DefaultPrefix, cfg, nil, http.DefaultClient,
		WithAuthenticatorGetter(authGetter),
		WithGrantStore(countingStore, rev, "replica-day2", sessDay2),
	)
	require.NoError(t, err)
	mcpDay2.now = clock
	mcpDay2.stateStorage.now = clock
	postRefreshOn := func(h *Handler, rt string) *httptest.ResponseRecorder {
		form := url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {clientID},
			"refresh_token": {rt},
		}
		req := httptest.NewRequest(http.MethodPost, DefaultPrefix+"/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.HandlerFunc().ServeHTTP(rec, req)
		return rec
	}

	countingStore.grantWrites.Store(0)
	respDay2 := postRefreshOn(mcpDay2, rt1)
	require.Equal(t, http.StatusOK, respDay2.Code, respDay2.Body.String())
	require.Equal(t, int32(1), countingStore.grantWrites.Load(), "Day 2 rotation must update tokens and rolling RecordExpiresAt in strictly ONE grant write")
	require.Equal(t, int32(1), idpSrv.exchanges.Load())
	var trDay2 struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	require.NoError(t, json.Unmarshal(respDay2.Body.Bytes(), &trDay2))
	require.NotEqual(t, rt1, trDay2.RefreshToken)

	// Day 366: strictly past original Day 365 (+1h) grant deadline while rt2 is valid until Day 367.
	day366 := t0.Add(366 * 24 * time.Hour)
	setClock(day366)
	sweptSess366, err := statecas.SweepExpired(ctx, countingStore, "sessions/", day366, 24*time.Hour)
	require.NoError(t, err)
	require.GreaterOrEqual(t, sweptSess366, 1)
	sweptGrants366, err := statecas.SweepExpired(ctx, countingStore, "grants/", day366, 24*time.Hour)
	require.NoError(t, err)
	require.Equal(t, 0, sweptGrants366, "rolled grant must NOT be swept at Day 366 while Day 367 successor is still valid")

	countingStore.grantWrites.Store(0)
	respDay366 := postRefreshOn(mcpDay2, trDay2.RefreshToken)
	require.Equal(t, http.StatusOK, respDay366.Code, "still-valid Day 367 successor must succeed on Day 366: %s", respDay366.Body.String())
	require.Equal(t, int32(1), countingStore.grantWrites.Load(), "Day 366 rotation must perform strictly ONE grant write")
	require.Equal(t, int32(2), idpSrv.exchanges.Load())
	require.Equal(t, int32(0), idpSrv.replays.Load())
	var trDay366 struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	require.NoError(t, json.Unmarshal(respDay366.Body.Bytes(), &trDay366))
	newSessID366, newSessVer366, err := mcpDay2.GetSessionAndVersionFromAccessToken(trDay366.AccessToken)
	require.NoError(t, err)
	require.NotEqual(t, hExp.Id, newSessID366)
	newView366, err := sessReplicaA.ByID(ctx, newSessID366, newSessVer366)
	require.NoError(t, err)
	require.Empty(t, newView366.Session.GetOauthToken().GetRefreshToken(), "recreated session must never copy rotating IdP refresh token")

	// Explicit revocation still wins terminally after rolling extension (zero IdP exchanges).
	_, err = sessReplicaA.Revoke(ctx, hExp)
	require.NoError(t, err)
	revokedResp := postRefreshOn(mcpDay2, trDay366.RefreshToken)
	require.Equal(t, http.StatusBadRequest, revokedResp.Code, revokedResp.Body.String())
	require.Contains(t, revokedResp.Body.String(), "invalid_grant")
	require.Equal(t, int32(2), idpSrv.exchanges.Load(), "revoked rolled grant must make zero IdP exchanges")

	// --- Subtest B: Live browser session with unexpired access token (!tokenDue) rotates
	//     MCP on Day 2, then browser session expires/sweeps before Day 366. ---
	// Note: Subtest A's revoked grant tombstone is now 366d old (>24h retention),
	// so use a clean store for Subtest B to assert sweptLiveGrants == 0 exactly.
	rawStoreB, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	defer rawStoreB.Close()
	countingStoreB := &grantWriteCountingStore{Store: rawStoreB}
	revB := statecas.NewRevocationList(countingStoreB, time.Second, time.Minute, true)
	require.NoError(t, revB.Bootstrap(ctx))
	sessLiveA, err := statecas.NewSessionCache(ctx, revB)
	require.NoError(t, err)
	sessLiveB, err := statecas.NewSessionCache(ctx, revB)
	require.NoError(t, err)
	mcpLive, err := New(ctx, DefaultPrefix, cfg, nil, http.DefaultClient,
		WithAuthenticatorGetter(authGetter),
		WithGrantStore(countingStoreB, revB, "replica-live-B", sessLiveB),
	)
	require.NoError(t, err)
	mcpLive.now = clock
	mcpLive.stateStorage.now = clock
	clientIDB, err := mcpLive.storage.RegisterClient(ctx, &rfc7591v1.ClientRegistration{
		ResponseMetadata: &rfc7591v1.Metadata{
			TokenEndpointAuthMethod: new("none"),
			RedirectUris:            []string{"https://client.example/cb"},
		},
	})
	require.NoError(t, err)

	setClock(t0)
	hLive := session.NewHandle("okta")
	hLive.UserId = "bob"
	sLive := session.Create("okta", hLive.Id, "bob", t0, 7*24*time.Hour)
	sLive.OauthToken = &session.OAuthToken{
		AccessToken:  "at-live-day0",
		RefreshToken: "rt-rolling-live-1",
		ExpiresAt:    timestamppb.New(t0.Add(10 * 24 * time.Hour)),
	}
	require.NoError(t, sessLiveA.Save(ctx, hLive, &statecas.SessionView{
		Session: sLive,
		User:    &user.User{Id: "bob", Email: "bob@example.com"},
	}))

	countingStoreB.grantWrites.Store(0)
	authReqIDB, err := mcpLive.storage.CreateAuthorizationRequest(ctx, &oauth21proto.AuthorizationRequest{
		ClientId:  clientIDB,
		SessionId: hLive.Id,
		UserId:    "bob",
		Scopes:    []string{"openid"},
	})
	require.NoError(t, err)
	codeStrB, err := opaquetoken.Seal(opaquetoken.TypeAuthorization, authReqIDB, clock().Add(time.Minute), clientIDB, mcpLive.cipher, 0)
	require.NoError(t, err)
	reqIssueB := httptest.NewRequest(http.MethodPost, DefaultPrefix+"/token", strings.NewReader(url.Values{
		"grant_type": {"authorization_code"},
		"client_id":  {clientIDB},
		"code":       {codeStrB},
	}.Encode()))
	reqIssueB.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recIssueB := httptest.NewRecorder()
	mcpLive.HandlerFunc().ServeHTTP(recIssueB, reqIssueB)
	require.Equal(t, http.StatusOK, recIssueB.Code, recIssueB.Body.String())
	var trIssueB struct {
		RefreshToken string `json:"refresh_token"`
	}
	require.NoError(t, json.Unmarshal(recIssueB.Body.Bytes(), &trIssueB))
	rtLive1 := trIssueB.RefreshToken
	require.Equal(t, int32(1), countingStoreB.grantWrites.Load())

	// Day 2: browser session is still alive and access token is still fresh (!tokenDue).
	setClock(day2)
	countingStoreB.grantWrites.Store(0)
	reqLiveDay2 := httptest.NewRequest(http.MethodPost, DefaultPrefix+"/token", strings.NewReader(url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientIDB},
		"refresh_token": {rtLive1},
	}.Encode()))
	reqLiveDay2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	respLiveDay2 := httptest.NewRecorder()
	mcpLive.HandlerFunc().ServeHTTP(respLiveDay2, reqLiveDay2)
	require.Equal(t, http.StatusOK, respLiveDay2.Code, respLiveDay2.Body.String())
	require.Equal(t, int32(2), idpSrv.exchanges.Load(), "fresh access token should not call IdP on Day 2")
	require.Equal(t, int32(1), countingStoreB.grantWrites.Load(), "Day 2 live-session MCP rotation extends grant RecordExpiresAt in strictly ONE write")
	var trLiveDay2 struct {
		RefreshToken string `json:"refresh_token"`
	}
	require.NoError(t, json.Unmarshal(respLiveDay2.Body.Bytes(), &trLiveDay2))

	// Day 366: browser session has expired and been swept; cold replica serves Day 367 successor.
	setClock(day366)
	sweptLiveSess, err := statecas.SweepExpired(ctx, countingStoreB, "sessions/", day366, 24*time.Hour)
	require.NoError(t, err)
	require.GreaterOrEqual(t, sweptLiveSess, 1)
	sweptLiveGrants, err := statecas.SweepExpired(ctx, countingStoreB, "grants/", day366, 24*time.Hour)
	require.NoError(t, err)
	require.Equal(t, 0, sweptLiveGrants, "rolled grant from live-session rotation must NOT be swept at Day 366")

	sessReplicaCold, err := statecas.NewSessionCache(ctx, revB)
	require.NoError(t, err)
	mcpCold, err := New(ctx, DefaultPrefix, cfg, nil, http.DefaultClient,
		WithAuthenticatorGetter(authGetter),
		WithGrantStore(countingStoreB, revB, "replica-C", sessReplicaCold),
	)
	require.NoError(t, err)
	mcpCold.now = clock
	mcpCold.stateStorage.now = clock

	countingStoreB.grantWrites.Store(0)
	formCold := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientIDB},
		"refresh_token": {trLiveDay2.RefreshToken},
	}
	reqCold := httptest.NewRequest(http.MethodPost, DefaultPrefix+"/token", strings.NewReader(formCold.Encode()))
	reqCold.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recCold := httptest.NewRecorder()
	mcpCold.HandlerFunc().ServeHTTP(recCold, reqCold)
	require.Equal(t, http.StatusOK, recCold.Code, "Day 367 successor after live-session Day 2 rotation must succeed on Day 366: %s", recCold.Body.String())
	require.Equal(t, int32(1), countingStoreB.grantWrites.Load(), "Day 366 refresh must perform strictly ONE grant write")
	require.Equal(t, int32(3), idpSrv.exchanges.Load())
	require.Equal(t, int32(0), idpSrv.replays.Load())

	// --- Subtest C: Browser-first race beyond the 1h padding (+2h) with a live
	//     browser session, due IdP token, and valid MCP client.
	//     Browser A holds the IdP exchange while MCP B joins and waits on the
	//     same attempt. Both must succeed with strictly ONE IdP exchange,
	//     strictly ONE attempted grant write (including rejected ones), and
	//     coverage through the +2h successor expiry (Day 365 + 2h). Also verify
	//     browser-only grants (never authorized for MCP) are NOT lengthened. ---
	rawStoreC, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	defer rawStoreC.Close()
	mcpJoined := make(chan struct{})
	var joinOnce sync.Once
	countingStoreC := &grantWriteCountingStore{
		Store: rawStoreC,
		onAttemptConflict: func() {
			joinOnce.Do(func() { close(mcpJoined) })
		},
	}
	revC := statecas.NewRevocationList(countingStoreC, time.Second, time.Minute, true)
	require.NoError(t, revC.Bootstrap(ctx))
	sessRaceA, err := statecas.NewSessionCache(ctx, revC)
	require.NoError(t, err)
	sessRaceB, err := statecas.NewSessionCache(ctx, revC)
	require.NoError(t, err)

	holdAuth := &blockingAuthenticator{
		httpRotatingAuthenticator: auth,
		inRefresh:                 make(chan struct{}),
		release:                   make(chan struct{}),
	}
	browserAuthGetter := func(_ context.Context, _ string) (identity.Authenticator, error) { return holdAuth, nil }
	browserRefresherA := manager.NewSessionRefresher(countingStoreC, "replica-A", revC,
		manager.WithGetAuthenticator(browserAuthGetter),
		manager.WithNow(clock),
	)
	mcpRaceB, err := New(ctx, DefaultPrefix, cfg, nil, http.DefaultClient,
		WithAuthenticatorGetter(authGetter),
		WithGrantStore(countingStoreC, revC, "replica-B", sessRaceB),
	)
	require.NoError(t, err)
	mcpRaceB.now = clock
	mcpRaceB.stateStorage.now = clock

	clientIDC, err := mcpRaceB.storage.RegisterClient(ctx, &rfc7591v1.ClientRegistration{
		ResponseMetadata: &rfc7591v1.Metadata{
			TokenEndpointAuthMethod: new("none"),
			RedirectUris:            []string{"https://client.example/cb"},
		},
	})
	require.NoError(t, err)

	setClock(t0)
	hRace := session.NewHandle("okta")
	hRace.UserId = "carol"
	sRace := session.Create("okta", hRace.Id, "carol", t0, 8*time.Hour)
	sRace.OauthToken = &session.OAuthToken{
		AccessToken:  "at-race-init",
		RefreshToken: "rt-race-2h-1",
		ExpiresAt:    timestamppb.New(t0.Add(time.Hour)),
	}
	require.NoError(t, sessRaceA.Save(ctx, hRace, &statecas.SessionView{
		Session: sRace,
		User:    &user.User{Id: "carol", Email: "carol@example.com"},
	}))

	// Issue MCP client at Day 0 (grants/ RecordExpiresAt = t0 + 365d + 1h).
	countingStoreC.grantWrites.Store(0)
	authReqIDC, err := mcpRaceB.storage.CreateAuthorizationRequest(ctx, &oauth21proto.AuthorizationRequest{
		ClientId:  clientIDC,
		SessionId: hRace.Id,
		UserId:    "carol",
		Scopes:    []string{"openid"},
	})
	require.NoError(t, err)
	codeStrC, err := opaquetoken.Seal(opaquetoken.TypeAuthorization, authReqIDC, clock().Add(time.Minute), clientIDC, mcpRaceB.cipher, 0)
	require.NoError(t, err)
	recIssueC := httptest.NewRecorder()
	reqIssueC := httptest.NewRequest(http.MethodPost, DefaultPrefix+"/token", strings.NewReader(url.Values{
		"grant_type": {"authorization_code"},
		"client_id":  {clientIDC},
		"code":       {codeStrC},
	}.Encode()))
	reqIssueC.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	mcpRaceB.HandlerFunc().ServeHTTP(recIssueC, reqIssueC)
	require.Equal(t, http.StatusOK, recIssueC.Code, recIssueC.Body.String())
	var trIssueC struct {
		RefreshToken string `json:"refresh_token"`
	}
	require.NoError(t, json.Unmarshal(recIssueC.Body.Bytes(), &trIssueC))
	require.Equal(t, int32(1), countingStoreC.grantWrites.Load())

	// Advance to +2h (beyond the 1h padding): browser session still live (8h), IdP token due (1h).
	plus2h := t0.Add(2 * time.Hour)
	setClock(plus2h)
	viewRaceA, err := sessRaceA.Get(ctx, hRace)
	require.NoError(t, err)

	exchangesBefore := idpSrv.exchanges.Load()
	countingStoreC.grantWrites.Store(0)

	var browserViewA *statecas.SessionView
	var browserErrA error
	var mcpRespB *httptest.ResponseRecorder
	var raceWG sync.WaitGroup
	// 1. Start Browser A first and wait until it holds the IdP exchange.
	raceWG.Go(func() {
		browserViewA, browserErrA = browserRefresherA.RefreshCached(ctx, sessRaceA, viewRaceA, true, false, 0)
	})
	select {
	case <-holdAuth.inRefresh:
	case <-time.After(3 * time.Second):
		t.Fatal("browser A did not enter IdP exchange")
	}

	// 2. Launch MCP B while Browser A holds the IdP exchange; wait until MCP B
	//    attempts the same split-attempt claim and joins the waiter loop.
	raceWG.Go(func() {
		req := httptest.NewRequest(http.MethodPost, DefaultPrefix+"/token", strings.NewReader(url.Values{
			"grant_type":    {"refresh_token"},
			"client_id":     {clientIDC},
			"refresh_token": {trIssueC.RefreshToken},
		}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		mcpRaceB.HandlerFunc().ServeHTTP(rec, req)
		mcpRespB = rec
	})
	select {
	case <-mcpJoined:
	case <-time.After(3 * time.Second):
		t.Fatal("MCP B did not join Browser A's in-flight grant attempt")
	}

	// 3. Release Browser A's IdP exchange and wait for both clients.
	close(holdAuth.release)
	raceWG.Wait()

	require.NoError(t, browserErrA)
	require.NotNil(t, browserViewA)
	require.Equal(t, http.StatusOK, mcpRespB.Code, mcpRespB.Body.String())
	require.Equal(t, int32(1), idpSrv.exchanges.Load()-exchangesBefore, "browser-first +2h race must execute strictly ONE IdP exchange")
	require.Equal(t, int32(0), idpSrv.replays.Load())
	require.Equal(t, int32(1), countingStoreC.grantWrites.Load(), "browser-first +2h race must perform strictly ONE attempted grant write")

	var trRaceB struct {
		RefreshToken string `json:"refresh_token"`
	}
	require.NoError(t, json.Unmarshal(mcpRespB.Body.Bytes(), &trRaceB))
	require.NotEmpty(t, trRaceB.RefreshToken)
	require.NotEqual(t, trIssueC.RefreshToken, trRaceB.RefreshToken)

	// 4. Cross original t0 + 365d + 1h deadline at t0 + 365d + 1h30m while
	//    MCP B's +2h successor (expires t0 + 365d + 2h) is still valid.
	pastOriginal := t0.Add(RefreshTokenTTL + 90*time.Minute)
	setClock(pastOriginal)
	sweptRaceSess, err := statecas.SweepExpired(ctx, countingStoreC, "sessions/", pastOriginal, 24*time.Hour)
	require.NoError(t, err)
	require.GreaterOrEqual(t, sweptRaceSess, 1)
	sweptRaceGrants, err := statecas.SweepExpired(ctx, countingStoreC, "grants/", pastOriginal, 24*time.Hour)
	require.NoError(t, err)
	require.Equal(t, 0, sweptRaceGrants, "grant rolled by browser-first +2h race must survive past original Day 365+1h deadline")

	sessRaceCold, err := statecas.NewSessionCache(ctx, revC)
	require.NoError(t, err)
	mcpRaceCold, err := New(ctx, DefaultPrefix, cfg, nil, http.DefaultClient,
		WithAuthenticatorGetter(authGetter),
		WithGrantStore(countingStoreC, revC, "replica-cold", sessRaceCold),
	)
	require.NoError(t, err)
	mcpRaceCold.now = clock
	mcpRaceCold.stateStorage.now = clock

	countingStoreC.grantWrites.Store(0)
	recAfterDeadline := httptest.NewRecorder()
	reqAfterDeadline := httptest.NewRequest(http.MethodPost, DefaultPrefix+"/token", strings.NewReader(url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientIDC},
		"refresh_token": {trRaceB.RefreshToken},
	}.Encode()))
	reqAfterDeadline.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	mcpRaceCold.HandlerFunc().ServeHTTP(recAfterDeadline, reqAfterDeadline)
	require.Equal(t, http.StatusOK, recAfterDeadline.Code, "successor from browser-first +2h race must work past original deadline: %s", recAfterDeadline.Body.String())
	require.Equal(t, int32(1), countingStoreC.grantWrites.Load())
	require.Equal(t, int32(0), idpSrv.replays.Load())

	// 5. Verify browser-only grants (no MCP client ever issued) are NOT lengthened.
	setClock(t0)
	hBrowserOnly := session.NewHandle("okta")
	hBrowserOnly.UserId = "dave"
	sBrowserOnly := session.Create("okta", hBrowserOnly.Id, "dave", t0, 8*time.Hour)
	sBrowserOnly.OauthToken = &session.OAuthToken{
		AccessToken:  "at-bo-init",
		RefreshToken: "rt-browser-only-1",
		ExpiresAt:    timestamppb.New(t0.Add(time.Hour)),
	}
	require.NoError(t, sessRaceA.Save(ctx, hBrowserOnly, &statecas.SessionView{
		Session: sBrowserOnly,
		User:    &user.User{Id: "dave", Email: "dave@example.com"},
	}))
	setClock(plus2h)
	browserOnlyRefresher := manager.NewSessionRefresher(countingStoreC, "replica-bo", revC,
		manager.WithGetAuthenticator(authGetter),
		manager.WithNow(clock),
	)
	vBO, err := sessRaceA.Get(ctx, hBrowserOnly)
	require.NoError(t, err)
	_, err = browserOnlyRefresher.RefreshCached(ctx, sessRaceA, vBO, true, false, 0)
	require.NoError(t, err)
	boRec, err := statecas.NewGrantOwner("check", countingStoreC, nil).Get(ctx, manager.SessionGrantKey(sBrowserOnly))
	require.NoError(t, err)
	require.Equal(t, t0.Add(8*time.Hour).Truncate(time.Second), boRec.RecordExpiresAt.Truncate(time.Second),
		"browser-only grant must NOT be lengthened beyond browser session expiry")
}

// TestTwoReplica_BrowserAndMCP_RotatingProvider_BothOrders proves that with two
// independent replicas sharing one statecas store and a strictly single-use
// rotating OIDC provider, browser and MCP clients share the owner session's
// single GrantOwner via MCPRefreshToken.SessionId in both renewal orders with
// zero reused provider refresh tokens and only one grant object in storage.
func TestTwoReplica_BrowserAndMCP_RotatingProvider_BothOrders(t *testing.T) {
	for _, browserFirst := range []bool{true, false} {
		name := "MCP_B_then_browser_A"
		if browserFirst {
			name = "browser_A_then_MCP_B"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			var clockMu sync.Mutex
			cur := time.Now().UTC().Truncate(time.Second)
			clock := func() time.Time {
				clockMu.Lock()
				defer clockMu.Unlock()
				return cur
			}
			advance := func(d time.Duration) {
				clockMu.Lock()
				cur = cur.Add(d)
				clockMu.Unlock()
			}

			idpSrv := newRotatingTokenServer(t, "rt-order-1")

			sharedStore, err := statecas.OpenSQLite("memory://")
			require.NoError(t, err)
			defer sharedStore.Close()

			revA := statecas.NewRevocationList(sharedStore, time.Hour, time.Hour, false)
			revA.Now = clock
			require.NoError(t, revA.Bootstrap(ctx))
			revB := statecas.NewRevocationList(sharedStore, time.Hour, time.Hour, false)
			revB.Now = clock
			_, err = revB.SyncOnce(ctx)
			require.NoError(t, err)

			advanceAndSync := func(d time.Duration) {
				advance(d)
				_, serrA := revA.SyncOnce(ctx)
				require.NoError(t, serrA)
				_, serrB := revB.SyncOnce(ctx)
				require.NoError(t, serrB)
			}

			sessA, err := statecas.NewSessionCache(ctx, revA)
			require.NoError(t, err)
			sessB, err := statecas.NewSessionCache(ctx, revB)
			require.NoError(t, err)

			sharedKey := []byte("0123456789abcdef0123456789abcdef")
			cfg := testMCPConfig(t, sharedKey)

			authGetter := func(context.Context, string) (identity.Authenticator, error) {
				return &httpRotatingAuthenticator{tokenURL: idpSrv.srv.URL, now: clock}, nil
			}
			mcpA, err := New(ctx, DefaultPrefix, cfg, nil, http.DefaultClient,
				WithAuthenticatorGetter(authGetter),
				WithGrantStore(sharedStore, revA, "replica-a", sessA),
			)
			require.NoError(t, err)
			mcpA.now = clock
			mcpA.stateStorage.now = clock

			mcpB, err := New(ctx, DefaultPrefix, cfg, nil, http.DefaultClient,
				WithAuthenticatorGetter(authGetter),
				WithGrantStore(sharedStore, revB, "replica-b", sessB),
			)
			require.NoError(t, err)
			mcpB.now = clock
			mcpB.stateStorage.now = clock

			refA := manager.NewSessionRefresher(sharedStore, "replica-a", revA,
				manager.WithGetAuthenticator(authGetter),
				manager.WithNow(clock),
			)

			// 1. Browser login on Replica A creates the owner session.
			ownerHandle := session.NewHandle("okta")
			ownerHandle.UserId = "alice"
			ownerSess := session.Create("okta", ownerHandle.Id, "alice", clock(), 14*time.Hour)
			ownerSess.OauthToken = &session.OAuthToken{
				AccessToken:  "at-init",
				RefreshToken: "rt-order-1",
				ExpiresAt:    timestamppb.New(clock().Add(30 * time.Minute)),
			}
			require.NoError(t, sessA.Save(ctx, ownerHandle, &statecas.SessionView{
				Session: ownerSess,
				User:    &user.User{Id: "alice", Email: "alice@example.com"},
			}))

			// 2. Register MCP client and issue an MCP refresh token on Replica A.
			clientID, err := mcpA.storage.RegisterClient(ctx, &rfc7591v1.ClientRegistration{
				ResponseMetadata: &rfc7591v1.Metadata{
					TokenEndpointAuthMethod: new("none"),
					RedirectUris:            []string{"https://client.example/cb"},
				},
			})
			require.NoError(t, err)
			authReqID, err := mcpA.storage.CreateAuthorizationRequest(ctx, &oauth21proto.AuthorizationRequest{
				ClientId:  clientID,
				SessionId: ownerHandle.Id,
				UserId:    "alice",
				Scopes:    []string{"openid"},
			})
			require.NoError(t, err)
			authCode, err := opaquetoken.Seal(opaquetoken.TypeAuthorization, authReqID, clock().Add(10*time.Minute), clientID, mcpA.cipher, 0)
			require.NoError(t, err)

			issueReq := httptest.NewRequest(http.MethodPost, DefaultPrefix+"/token", strings.NewReader(url.Values{
				"grant_type": {"authorization_code"},
				"client_id":  {clientID},
				"code":       {authCode},
			}.Encode()))
			issueReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			issueRec := httptest.NewRecorder()
			mcpA.HandlerFunc().ServeHTTP(issueRec, issueReq)
			require.Equal(t, http.StatusOK, issueRec.Code, issueRec.Body.String())

			var tokResp struct {
				AccessToken  string `json:"access_token"`
				RefreshToken string `json:"refresh_token"`
			}
			require.NoError(t, json.Unmarshal(issueRec.Body.Bytes(), &tokResp))
			curRT := tokResp.RefreshToken

			renewBrowserA := func() *statecas.SessionView {
				v, gerr := sessA.Refresh(ctx, ownerHandle.Id)
				require.NoError(t, gerr)
				fresh, rerr := refA.RefreshCached(ctx, sessA, v, true, false, 0)
				require.NoError(t, rerr)
				return fresh
			}
			renewMCPB := func() string {
				req := httptest.NewRequest(http.MethodPost, DefaultPrefix+"/token", strings.NewReader(url.Values{
					"grant_type":    {"refresh_token"},
					"client_id":     {clientID},
					"refresh_token": {curRT},
				}.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				rec := httptest.NewRecorder()
				mcpB.HandlerFunc().ServeHTTP(rec, req)
				require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
				var tr struct {
					AccessToken  string `json:"access_token"`
					RefreshToken string `json:"refresh_token"`
				}
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &tr))
				// Verify rotated MCP record remains linked to the owner SessionId.
				rtCode, derr := mcpB.DecryptRefreshToken(tr.RefreshToken, clientID)
				require.NoError(t, derr)
				rtRec, gerr := mcpB.storage.GetMCPRefreshToken(ctx, rtCode.Id)
				require.NoError(t, gerr)
				require.Equal(t, ownerHandle.Id, rtRec.GetSessionId())
				require.Empty(t, rtRec.GetUpstreamRefreshToken())
				curRT = tr.RefreshToken
				return tr.AccessToken
			}

			// Rotation 1 (past initial 30m access token expiry):
			advanceAndSync(31 * time.Minute)
			if browserFirst {
				v1 := renewBrowserA()
				require.Equal(t, "at-g2-1", v1.Session.GetOauthToken().GetAccessToken())
				require.Equal(t, int32(1), idpSrv.exchanges.Load())
				_ = renewMCPB()
				require.Equal(t, int32(1), idpSrv.exchanges.Load(), "MCP B must reuse owner session's fresh grant without a second IdP call")
			} else {
				_ = renewMCPB()
				require.Equal(t, int32(1), idpSrv.exchanges.Load())
				v1 := renewBrowserA()
				require.Equal(t, "at-g2-1", v1.Session.GetOauthToken().GetAccessToken())
				require.Equal(t, int32(1), idpSrv.exchanges.Load(), "Browser A must reuse owner session's fresh grant without a second IdP call")
			}
			require.Equal(t, int32(0), idpSrv.replays.Load(), "zero provider refresh tokens may be reused")

			// Rotation 2 (reverse order on second 1h access token expiry):
			advanceAndSync(61 * time.Minute)
			if browserFirst {
				_ = renewMCPB()
				require.Equal(t, int32(2), idpSrv.exchanges.Load())
				v2 := renewBrowserA()
				require.Equal(t, "at-g3-2", v2.Session.GetOauthToken().GetAccessToken())
				require.Equal(t, int32(2), idpSrv.exchanges.Load())
			} else {
				v2 := renewBrowserA()
				require.Equal(t, "at-g3-2", v2.Session.GetOauthToken().GetAccessToken())
				require.Equal(t, int32(2), idpSrv.exchanges.Load())
				_ = renewMCPB()
				require.Equal(t, int32(2), idpSrv.exchanges.Load())
			}
			require.Equal(t, int32(0), idpSrv.replays.Load(), "zero provider refresh tokens may be reused across second rotation")

			// Verify only ONE grant object exists under grants/ (the owner session's grant).
			grants, err := sharedStore.List(ctx, "grants/", "", 0)
			require.NoError(t, err)
			require.Len(t, grants, 1, "MCP refresh must use the owner session's single grant, not create a second grant")
		})
	}
}
