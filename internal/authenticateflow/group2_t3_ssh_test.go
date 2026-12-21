package authenticateflow

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/ssh/code"
)

type sshCodeFaultStore struct {
	statecas.Store
	mu             sync.Mutex
	failCodePutErr error
	onCodePut      func()
}

func (s *sshCodeFaultStore) PutIfMatch(ctx context.Context, key, expectedVersion string, data []byte) (string, error) {
	if strings.HasPrefix(key, "ssh_binding_requests/") {
		s.mu.Lock()
		err := s.failCodePutErr
		hook := s.onCodePut
		s.mu.Unlock()
		if hook != nil {
			hook()
		}
		if err != nil {
			return "", err
		}
	}
	return s.Store.PutIfMatch(ctx, key, expectedVersion, data)
}

func TestGroup2_T3_SSHApproval_DecidesCodeFirst_NoOrphanBinding(t *testing.T) {
	ctx := t.Context()

	setup := func(t *testing.T) (*Stateful, *sshCodeFaultStore, *statecas.SSHBindingStore, *session.Handle, code.CodeID, string) {
		t.Helper()
		mem, err := statecas.OpenSQLite("memory://")
		require.NoError(t, err)
		t.Cleanup(func() { _ = mem.Close() })
		fs := &sshCodeFaultStore{Store: mem}

		rev := statecas.NewRevocationList(fs, time.Hour, time.Hour, false)
		require.NoError(t, rev.Bootstrap(ctx))
		sessions, err := statecas.NewSessionCache(ctx, rev)
		require.NoError(t, err)

		issuer := code.NewStateCASIssuer(ctx, fs)
		now := time.Now().UTC()
		h := session.NewHandle("idp-1")
		h.Id = "sess-ssh-t3"
		h.UserId = "alice"
		h.Iat = timestamppb.New(now)
		s := session.Create("idp-1", h.Id, h.UserId, now, time.Hour)
		require.NoError(t, sessions.Save(ctx, h, &statecas.SessionView{
			Session: s,
			User:    &user.User{Id: h.UserId, Email: "alice@example.com"},
		}))

		bindingKey := "ssh-key-t3"
		codeID, err := issuer.AssociateCode(ctx, issuer.IssueCode(), &session.SessionBindingRequest{
			Key:       bindingKey,
			Protocol:  session.ProtocolSSH,
			State:     session.SessionBindingRequestState_InFlight,
			CreatedAt: timestamppb.New(now),
			ExpiresAt: timestamppb.New(now.Add(5 * time.Minute)),
		})
		require.NoError(t, err)

		flow := &Stateful{
			stateStore:    fs,
			sessions:      sessions,
			codeReader:    issuer,
			codeRevoker:   issuer,
			signInHandler: &defaultSignInHandler{},
		}
		return flow, fs, &statecas.SSHBindingStore{Store: mem}, h, codeID, bindingKey
	}

	postConfirm := func(codeID code.CodeID) (*httptest.ResponseRecorder, *http.Request) {
		form := url.Values{
			"confirm":           {"true"},
			"create_id_binding": {"true"},
		}
		req := httptest.NewRequest(http.MethodPost, "/.pomerium/device-enrolled?user_code="+string(codeID), strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		return httptest.NewRecorder(), req
	}

	t.Run("transient code decision failure leaves zero session or identity bindings", func(t *testing.T) {
		flow, fs, bindings, h, codeID, bindingKey := setup(t)
		fs.mu.Lock()
		fs.failCodePutErr = errors.New("bucket 503 during DecideStateCASCode")
		fs.mu.Unlock()

		w, req := postConfirm(codeID)
		err := flow.AuthenticatePendingSession(w, req, h)
		require.Error(t, err)

		_, sbErr := bindings.GetSessionBinding(ctx, bindingKey)
		assert.ErrorIs(t, sbErr, statecas.ErrNotFound, "session binding must not exist when code decision failed")
		_, ibErr := bindings.GetIdentityBinding(ctx, bindingKey)
		assert.ErrorIs(t, ibErr, statecas.ErrNotFound, "identity binding must not exist when code decision failed")

		// After recovery, retrying the same code succeeds and writes both decision and bindings.
		fs.mu.Lock()
		fs.failCodePutErr = nil
		fs.mu.Unlock()
		w2, req2 := postConfirm(codeID)
		err = flow.AuthenticatePendingSession(w2, req2, h)
		require.NoError(t, err)

		sb, sbErr := bindings.GetSessionBinding(ctx, bindingKey)
		require.NoError(t, sbErr)
		assert.Equal(t, h.Id, sb.GetSessionId())
		ib, ibErr := bindings.GetIdentityBinding(ctx, bindingKey)
		require.NoError(t, ibErr)
		assert.Equal(t, h.UserId, ib.GetUserId())
	})

	t.Run("concurrently revoked code returns conflict and leaves zero bindings", func(t *testing.T) {
		flow, fs, bindings, h, codeID, bindingKey := setup(t)
		// Revoke the code right as DecideStateCASCode attempts its CAS write.
		var once sync.Once
		fs.mu.Lock()
		fs.onCodePut = func() {
			once.Do(func() {
				_ = code.DecideStateCASCode(ctx, fs.Store, codeID, session.SessionBindingRequestState_Revoked)
			})
		}
		fs.mu.Unlock()

		w, req := postConfirm(codeID)
		err := flow.AuthenticatePendingSession(w, req, h)
		require.Error(t, err)

		_, sbErr := bindings.GetSessionBinding(ctx, bindingKey)
		assert.ErrorIs(t, sbErr, statecas.ErrNotFound, "session binding must not exist for a revoked code")
		_, ibErr := bindings.GetIdentityBinding(ctx, bindingKey)
		assert.ErrorIs(t, ibErr, statecas.ErrNotFound, "identity binding must not exist for a revoked code")
	})
}
