package proxy

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/endpoints"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
)

func TestProxy_ApprovalsAPI(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	store, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	revs := statecas.NewRevocationList(store, time.Second, 10*time.Second, true)
	require.NoError(t, revs.Bootstrap(ctx))
	sessions, err := statecas.NewSessionCache(ctx, revs)
	require.NoError(t, err)

	opts := testOptions(t)
	opts.DataBroker.StorageType = config.StorageNoneName
	opts.StateStorageDSN = "file://" + t.TempDir()
	opts.StateApprovalOperators = []string{"casey@example.test", "approver@example.test"}
	cfg := config.New(opts)

	p, err := New(ctx, cfg, WithStateStore(store, revs, "replica-b", sessions))
	require.NoError(t, err)
	p.OnConfigChange(ctx, cfg)

	idp, err := opts.GetIdentityProviderForRequestURL("https://app.example.com" + endpoints.PathPomeriumAPIApprovals)
	require.NoError(t, err)

	makeCookie := func(sessionID, userID, email string) string {
		s := session.New(idp.GetId(), sessionID)
		s.UserId = userID
		s.IssuedAt = timestamppb.Now()
		s.ExpiresAt = timestamppb.New(time.Now().Add(time.Hour))
		u := &user.User{Id: userID, Email: email}
		h := session.NewHandle(idp.GetId())
		h.Id = sessionID
		h.UserId = userID
		require.NoError(t, sessions.Save(ctx, h, &statecas.SessionView{Session: s, User: u}))
		rw := httptest.NewRecorder()
		require.NoError(t, p.state.Load().sessionStore.WriteSessionHandle(rw, h))
		cookies := rw.Result().Cookies()
		require.NotEmpty(t, cookies)
		return cookies[0].Name + "=" + cookies[0].Value
	}

	approverCookie := makeCookie("sess-approver", "uid-approver", "approver@example.test")
	caseyCookie := makeCookie("sess-casey", "uid-casey", "casey@example.test")
	unauthCookie := makeCookie("sess-unauth", "uid-unauth", "other@example.test")

	doReq := func(method, path, cookieHdr string, payload any) *httptest.ResponseRecorder {
		var body bytes.Buffer
		if payload != nil {
			require.NoError(t, json.NewEncoder(&body).Encode(payload))
		}
		req := httptest.NewRequest(method, "https://app.example.com"+path, &body)
		if cookieHdr != "" {
			req.Header.Set("Cookie", cookieHdr)
		}
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		p.ServeHTTP(rr, req)
		return rr
	}

	coord := &statecas.ApprovalCoordinator{Store: store, ReplicaID: "replica-a"}
	require.NoError(t, coord.Create(ctx, statecas.ApprovalRecord{
		ID:             "req-1",
		Requester:      "uid-casey",
		RequesterEmail: "casey@example.test",
		ClusterID:      "cluster-prod",
		Action:         "ssh:route-prod",
		ExpiresAt:      time.Now().Add(time.Minute),
	}))

	// Unauthenticated -> 401.
	assert.Equal(t, http.StatusUnauthorized, doReq(http.MethodGet, endpoints.PathPomeriumAPIApprovals+"/req-1", "", nil).Code)

	// Unauthorized distinct identity -> 403.
	assert.Equal(t, http.StatusForbidden, doReq(http.MethodGet, endpoints.PathPomeriumAPIApprovals+"/req-1", unauthCookie, nil).Code)

	// Authorized operator lists & gets pending approval.
	rr := doReq(http.MethodGet, endpoints.PathPomeriumAPIApprovals, approverCookie, nil)
	require.Equal(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Body.String(), "req-1")

	rr = doReq(http.MethodGet, endpoints.PathPomeriumAPIApprovals+"/req-1", approverCookie, nil)
	require.Equal(t, http.StatusOK, rr.Code)

	// Self-approval -> 403.
	rr = doReq(http.MethodPost, endpoints.PathPomeriumAPIApprovals+"/req-1/decide", caseyCookie, map[string]any{
		"decision":  "approve",
		"requester": "uid-casey",
		"action":    "ssh:route-prod",
	})
	assert.Equal(t, http.StatusForbidden, rr.Code)

	// Mismatched requester / action -> 400.
	rr = doReq(http.MethodPost, endpoints.PathPomeriumAPIApprovals+"/req-1/decide", approverCookie, map[string]any{
		"decision":  "approve",
		"requester": "uid-other",
		"action":    "ssh:route-prod",
	})
	assert.Equal(t, http.StatusBadRequest, rr.Code)

	rr = doReq(http.MethodPost, endpoints.PathPomeriumAPIApprovals+"/req-1/decide", approverCookie, map[string]any{
		"decision":  "approve",
		"requester": "uid-casey",
		"action":    "ssh:wrong-route",
	})
	assert.Equal(t, http.StatusBadRequest, rr.Code)

	// Distinct authorized operator approves -> 200; replay -> 409.
	rr = doReq(http.MethodPost, endpoints.PathPomeriumAPIApprovals+"/req-1/decide", approverCookie, map[string]any{
		"decision":  "approve",
		"requester": "uid-casey",
		"action":    "ssh:route-prod",
		"reason":    "approved in test",
	})
	require.Equal(t, http.StatusOK, rr.Code)

	rr = doReq(http.MethodPost, endpoints.PathPomeriumAPIApprovals+"/req-1/decide", approverCookie, map[string]any{
		"decision":  "approve",
		"requester": "uid-casey",
		"action":    "ssh:route-prod",
	})
	assert.Equal(t, http.StatusConflict, rr.Code)

	// Expired record -> 410 Gone.
	pastCoord := &statecas.ApprovalCoordinator{
		Store:     store,
		ReplicaID: "replica-a",
		Now:       func() time.Time { return time.Now().Add(-2 * time.Minute) },
	}
	require.NoError(t, pastCoord.Create(ctx, statecas.ApprovalRecord{
		ID:        "req-expired",
		Requester: "uid-casey",
		ClusterID: "cluster-prod",
		Action:    "ssh:route-prod",
		ExpiresAt: time.Now().Add(-time.Minute),
	}))
	rr = doReq(http.MethodPost, endpoints.PathPomeriumAPIApprovals+"/req-expired/decide", approverCookie, map[string]any{
		"decision":  "approve",
		"requester": "uid-casey",
		"action":    "ssh:route-prod",
	})
	assert.Equal(t, http.StatusGone, rr.Code)

	// Fail closed when StateApprovalOperators is empty.
	emptyCfg := cfg.Clone()
	emptyCfg.Options.StateApprovalOperators = nil
	p.OnConfigChange(ctx, emptyCfg)
	assert.Equal(t, http.StatusForbidden, doReq(http.MethodGet, endpoints.PathPomeriumAPIApprovals, approverCookie, nil).Code)
}
