package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	oauth21proto "github.com/pomerium/pomerium/internal/oauth21/gen"
	"github.com/pomerium/pomerium/internal/opaquetoken"
	rfc7591v1 "github.com/pomerium/pomerium/internal/rfc7591"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/identity"
)

type group2FaultStore struct {
	statecas.Store
	mu          sync.Mutex
	failGetOnce map[string]error
	failPutOnce map[string]error
	failDelOnce map[string]error
}

func newGroup2FaultStore(base statecas.Store) *group2FaultStore {
	return &group2FaultStore{
		Store:       base,
		failGetOnce: map[string]error{},
		failPutOnce: map[string]error{},
		failDelOnce: map[string]error{},
	}
}

func (f *group2FaultStore) popErr(m map[string]error, key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for prefix, err := range m {
		if strings.HasPrefix(key, prefix) {
			delete(m, prefix)
			return err
		}
	}
	return nil
}

func (f *group2FaultStore) Get(ctx context.Context, key string) (*statecas.Object, error) {
	if err := f.popErr(f.failGetOnce, key); err != nil {
		return nil, err
	}
	return f.Store.Get(ctx, key)
}

func (f *group2FaultStore) PutIfNoneMatch(ctx context.Context, key string, data []byte) (string, error) {
	if err := f.popErr(f.failPutOnce, key); err != nil {
		return "", err
	}
	return f.Store.PutIfNoneMatch(ctx, key, data)
}

func (f *group2FaultStore) PutIfMatch(ctx context.Context, key, expectedVersion string, data []byte) (string, error) {
	if err := f.popErr(f.failPutOnce, key); err != nil {
		return "", err
	}
	return f.Store.PutIfMatch(ctx, key, expectedVersion, data)
}

func (f *group2FaultStore) DeleteIfMatch(ctx context.Context, key, expectedVersion string) error {
	if err := f.popErr(f.failDelOnce, key); err != nil {
		return err
	}
	return f.Store.DeleteIfMatch(ctx, key, expectedVersion)
}

func TestGroup2_T1_MCPAuthorizationCode_TransientFailurePreservesCode_ReplayRefused(t *testing.T) {
	ctx := t.Context()

	setup := func(t *testing.T) (*Handler, *group2FaultStore, *statecas.SessionCache, string, string, string) {
		t.Helper()
		mem, err := statecas.OpenSQLite("memory://")
		require.NoError(t, err)
		t.Cleanup(func() { _ = mem.Close() })
		fs := newGroup2FaultStore(mem)

		rev := statecas.NewRevocationList(fs, time.Hour, time.Hour, false)
		require.NoError(t, rev.Bootstrap(ctx))
		sessions, err := statecas.NewSessionCache(ctx, rev)
		require.NoError(t, err)

		st := NewStateCASStorage(fs, rev, "rep-t1", sessions, nil)
		testCipher, err := cryptutil.NewAEADCipher(cryptutil.NewKey())
		require.NoError(t, err)

		clientID, err := st.RegisterClient(ctx, &rfc7591v1.ClientRegistration{
			ResponseMetadata: &rfc7591v1.Metadata{TokenEndpointAuthMethod: new("none")},
		})
		require.NoError(t, err)

		now := time.Now().UTC()
		h := session.NewHandle("idp-1")
		h.Id = "sess-t1"
		h.UserId = "user-t1"
		s := session.Create("idp-1", h.Id, h.UserId, now, time.Hour)
		s.OauthToken = &session.OAuthToken{
			AccessToken:  "at-t1",
			RefreshToken: "rt-t1",
			ExpiresAt:    timestamppb.New(now.Add(time.Hour)),
		}
		require.NoError(t, sessions.Save(ctx, h, &statecas.SessionView{
			Session: s,
			User:    &user.User{Id: h.UserId, Email: "t1@example.com"},
		}))

		codeVerifier := "test-code-verifier-that-is-long-enough-for-pkce-t1"
		authReqID, err := st.CreateAuthorizationRequest(ctx, &oauth21proto.AuthorizationRequest{
			ClientId:            clientID,
			SessionId:           s.Id,
			UserId:              s.UserId,
			CodeChallenge:       new(computeS256Challenge(codeVerifier)),
			CodeChallengeMethod: new("S256"),
		})
		require.NoError(t, err)
		authCode, err := opaquetoken.Seal(opaquetoken.TypeAuthorization, authReqID, now.Add(time.Hour), clientID, testCipher, 0)
		require.NoError(t, err)

		srv := &Handler{
			cipher:       testCipher,
			storage:      st,
			stateStorage: st,
			stateStore:   fs,
			sessions:     sessions,
			revocations:  rev,
			replicaID:    "rep-t1",
			getAuthenticator: func(context.Context, string) (identity.Authenticator, error) {
				return nil, nil
			},
		}
		return srv, fs, sessions, clientID, authCode, codeVerifier
	}

	postCode := func(srv *Handler, clientID, authCode, codeVerifier string) *httptest.ResponseRecorder {
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {authCode},
			"client_id":     {clientID},
			"code_verifier": {codeVerifier},
		}
		req := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		srv.HandlerFunc().ServeHTTP(w, req)
		return w
	}

	t.Run("transient PutMCPRefreshToken error preserves code and retry succeeds", func(t *testing.T) {
		srv, fs, _, clientID, authCode, codeVerifier := setup(t)
		fs.mu.Lock()
		fs.failPutOnce["mcp/refresh/"] = errors.New("bucket 503 unavailable")
		fs.mu.Unlock()

		w1 := postCode(srv, clientID, authCode, codeVerifier)
		assert.GreaterOrEqual(t, w1.Code, 500, "transient storage error must not return 400 invalid_grant; body=%s", w1.Body.String())

		w2 := postCode(srv, clientID, authCode, codeVerifier)
		require.Equal(t, http.StatusOK, w2.Code, "retry after transient refresh-token write error must succeed; body=%s", w2.Body.String())
		var tok map[string]any
		require.NoError(t, json.Unmarshal(w2.Body.Bytes(), &tok))
		assert.NotEmpty(t, tok["access_token"])
		assert.NotEmpty(t, tok["refresh_token"])

		// Replay after success is refused.
		w3 := postCode(srv, clientID, authCode, codeVerifier)
		assert.Equal(t, http.StatusBadRequest, w3.Code)
		assert.Contains(t, w3.Body.String(), "invalid_grant")
	})

	t.Run("transient EnsureSessionGrant error preserves code and retry succeeds", func(t *testing.T) {
		srv, fs, _, clientID, authCode, codeVerifier := setup(t)
		fs.mu.Lock()
		fs.failPutOnce["grants/"] = errors.New("bucket 503 unavailable")
		fs.mu.Unlock()

		w1 := postCode(srv, clientID, authCode, codeVerifier)
		assert.GreaterOrEqual(t, w1.Code, 500, "body=%s", w1.Body.String())

		w2 := postCode(srv, clientID, authCode, codeVerifier)
		require.Equal(t, http.StatusOK, w2.Code, "retry after transient grant write error must succeed; body=%s", w2.Body.String())
	})

	t.Run("transient ConsumeAuthorizationRequest error preserves code and retry succeeds", func(t *testing.T) {
		srv, fs, _, clientID, authCode, codeVerifier := setup(t)
		fs.mu.Lock()
		fs.failDelOnce["mcp/authreq/"] = errors.New("bucket 503 unavailable")
		fs.mu.Unlock()

		w1 := postCode(srv, clientID, authCode, codeVerifier)
		assert.GreaterOrEqual(t, w1.Code, 500, "transient delete error must not be mapped to invalid_grant; body=%s", w1.Body.String())

		w2 := postCode(srv, clientID, authCode, codeVerifier)
		require.Equal(t, http.StatusOK, w2.Code, "retry after transient consume error must succeed; body=%s", w2.Body.String())
	})

	t.Run("concurrent double redemption allows exactly one winner", func(t *testing.T) {
		srv, _, _, clientID, authCode, codeVerifier := setup(t)
		var okCount, invalidCount atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range 8 {
			wg.Go(func() {
				<-start
				w := postCode(srv, clientID, authCode, codeVerifier)
				if w.Code == http.StatusOK {
					okCount.Add(1)
				} else if w.Code == http.StatusBadRequest && strings.Contains(w.Body.String(), "invalid_grant") {
					invalidCount.Add(1)
				}
			})
		}
		close(start)
		wg.Wait()
		assert.Equal(t, int32(1), okCount.Load(), "exactly one concurrent exchange may win")
		assert.Equal(t, int32(7), invalidCount.Load(), "all losers must get invalid_grant")
	})
}

func TestGroup2_T2_MCPOAuthCallback_PreSendKeepsPending_UnknownDeletesAndAsksNewConnection(t *testing.T) {
	ctx := t.Context()

	newStorage := func(t *testing.T) *StateCASStorage {
		t.Helper()
		mem, err := statecas.OpenSQLite("memory://")
		require.NoError(t, err)
		t.Cleanup(func() { _ = mem.Close() })
		rev := statecas.NewRevocationList(mem, time.Hour, time.Hour, false)
		require.NoError(t, rev.Bootstrap(ctx))
		sessions, err := statecas.NewSessionCache(ctx, rev)
		require.NoError(t, err)
		return NewStateCASStorage(mem, rev, "rep-t2", sessions, nil)
	}

	t.Run("pre-send dial failure keeps pending login and retry succeeds", func(t *testing.T) {
		st := newStorage(t)
		var tokenCalls atomic.Int32
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			tokenCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "up-at-1",
				"refresh_token": "up-rt-1",
				"token_type":    "Bearer",
				"expires_in":    3600,
			})
		}))
		defer tokenSrv.Close()

		var failFirstDial atomic.Bool
		failFirstDial.Store(true)
		tr := http.DefaultTransport.(*http.Transport).Clone()
		dialer := &net.Dialer{Timeout: 2 * time.Second}
		tr.DialContext = func(dctx context.Context, network, addr string) (net.Conn, error) {
			if failFirstDial.CompareAndSwap(true, false) {
				return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("connection refused")}
			}
			return dialer.DialContext(dctx, network, addr)
		}

		pending := newTestPendingAuth(tokenSrv.URL + "/token")
		require.NoError(t, st.PutPendingUpstreamAuth(ctx, pending))

		srv := &Handler{
			storage:      st,
			stateStorage: st,
			httpClient:   &http.Client{Transport: tr},
		}

		// First attempt fails BEFORE sending the authorization code on the wire.
		w1 := httptest.NewRecorder()
		r1 := newCallbackRequest(t, "/callback?code=auth-code-t2&state=test-state-id")
		srv.ClientOAuthCallback(w1, r1)
		assert.Equal(t, http.StatusServiceUnavailable, w1.Code, "pre-send dial error should return 503; body=%s", w1.Body.String())
		assert.Equal(t, int32(0), tokenCalls.Load())

		// Pending login must STILL be present so the retry succeeds.
		stillPending, err := st.GetPendingUpstreamAuth(ctx, pending.UserId, pending.DownstreamHost)
		require.NoError(t, err, "pre-send failure must keep pending login")
		require.NotNil(t, stillPending)

		// Second attempt connects and exchanges the code cleanly.
		w2 := httptest.NewRecorder()
		r2 := newCallbackRequest(t, "/callback?code=auth-code-t2&state=test-state-id")
		srv.ClientOAuthCallback(w2, r2)
		assert.Equal(t, http.StatusFound, w2.Code, "retry after pre-send failure must succeed; body=%s", w2.Body.String())
		assert.Equal(t, int32(1), tokenCalls.Load())
		tok, err := st.GetUpstreamMCPToken(ctx, pending.UserId, pending.RouteId, pending.UpstreamServer)
		require.NoError(t, err)
		assert.Equal(t, "up-at-1", tok.GetAccessToken())
	})

	t.Run("post-send unknown result deletes pending login, never resends code, and asks for a new connection", func(t *testing.T) {
		st := newStorage(t)
		var tokenCalls atomic.Int32
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			tokenCalls.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte("upstream temporarily unavailable"))
		}))
		defer tokenSrv.Close()

		pending := newTestPendingAuth(tokenSrv.URL + "/token")
		require.NoError(t, st.PutPendingUpstreamAuth(ctx, pending))

		srv := &Handler{
			storage:      st,
			stateStorage: st,
			httpClient:   tokenSrv.Client(),
		}

		w1 := httptest.NewRecorder()
		r1 := newCallbackRequest(t, "/callback?code=auth-code-t2-unknown&state=test-state-id")
		srv.ClientOAuthCallback(w1, r1)
		assert.Equal(t, http.StatusBadGateway, w1.Code)
		assert.Contains(t, strings.ToLower(w1.Body.String()), "new connection", "unknown outcome must ask user for a new connection")
		assert.Equal(t, int32(1), tokenCalls.Load())

		_, err := st.GetPendingUpstreamAuth(ctx, pending.UserId, pending.DownstreamHost)
		assert.Error(t, err, "unknown post-send result must delete pending login")

		// Retrying the callback must NOT resend the code.
		w2 := httptest.NewRecorder()
		r2 := newCallbackRequest(t, "/callback?code=auth-code-t2-unknown&state=test-state-id")
		srv.ClientOAuthCallback(w2, r2)
		assert.Equal(t, http.StatusBadRequest, w2.Code)
		assert.Equal(t, int32(1), tokenCalls.Load(), "code must never be resent after unknown outcome")
	})
}
