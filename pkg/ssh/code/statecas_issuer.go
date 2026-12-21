package code

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
)

type bindingRequestDoc struct {
	Record          []byte    `json:"record"`
	RecordExpiresAt time.Time `json:"record_expires_at"`
}

func bindingRequestKey(id CodeID) string {
	return "ssh_binding_requests/" + string(id) + ".json"
}

// StateCASIssuer implements code.Issuer, code.Reader, and code.Revoker directly
// on statecas.Store and statecas.SSHBindingStore without the legacy DataBroker.
type StateCASIssuer struct {
	store    statecas.Store
	bindings *statecas.SSHBindingStore
	done     chan struct{}
}

var _ Issuer = (*StateCASIssuer)(nil)

// NewStateCASIssuer creates a leaderless SSH login-code issuer and reader backed
// by statecas.Store.
func NewStateCASIssuer(ctx context.Context, store statecas.Store) *StateCASIssuer {
	done := make(chan struct{})
	go func() {
		<-ctx.Done()
		close(done)
	}()
	return &StateCASIssuer{
		store:    store,
		bindings: &statecas.SSHBindingStore{Store: store},
		done:     done,
	}
}

func (s *StateCASIssuer) IssueCode() CodeID {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return CodeID(base64.RawURLEncoding.EncodeToString(b[:]))
}

func (s *StateCASIssuer) CodeTTL() time.Duration {
	return defaultIssuerCodeTTL
}

func (s *StateCASIssuer) Done() chan struct{} {
	return s.done
}

func (s *StateCASIssuer) AssociateCode(ctx context.Context, id CodeID, req *session.SessionBindingRequest) (CodeID, error) {
	if s.store == nil || req == nil || id == "" {
		return "", status.Error(codes.InvalidArgument, "invalid binding request")
	}
	rawPB, err := proto.Marshal(req)
	if err != nil {
		return "", err
	}
	exp := time.Now().UTC().Add(defaultIssuerCodeTTL)
	if req.GetExpiresAt() != nil {
		exp = req.GetExpiresAt().AsTime().UTC()
	}
	data, err := json.Marshal(bindingRequestDoc{
		Record:          rawPB,
		RecordExpiresAt: exp,
	})
	if err != nil {
		return "", err
	}
	if _, err := s.store.PutIfNoneMatch(ctx, bindingRequestKey(id), data); err != nil {
		return "", err
	}
	return id, nil
}

func (s *StateCASIssuer) GetBindingRequest(ctx context.Context, id CodeID) (*session.SessionBindingRequest, bool) {
	if s.store == nil || id == "" {
		return nil, false
	}
	rCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	obj, err := s.store.Get(rCtx, bindingRequestKey(id))
	if err != nil {
		return nil, false
	}
	var doc bindingRequestDoc
	if err := json.Unmarshal(obj.Data, &doc); err != nil {
		return nil, false
	}
	if !doc.RecordExpiresAt.IsZero() && !doc.RecordExpiresAt.After(time.Now()) {
		return nil, false
	}
	var req session.SessionBindingRequest
	if err := proto.Unmarshal(doc.Record, &req); err != nil {
		return nil, false
	}
	return &req, true
}

// DecideStateCASCode atomically transitions an InFlight SSH binding request to
// Accepted or Revoked using PutIfMatch. Returns statecas.ErrConflict if the code
// was already decided, or statecas.ErrNotFound if missing/expired.
func DecideStateCASCode(ctx context.Context, store statecas.Store, id CodeID, nextState session.SessionBindingRequestState) error {
	if store == nil || id == "" {
		return statecas.ErrNotFound
	}
	key := bindingRequestKey(id)
	for range 6 {
		obj, err := store.Get(ctx, key)
		if err != nil {
			return err
		}
		var doc bindingRequestDoc
		if err := json.Unmarshal(obj.Data, &doc); err != nil {
			return err
		}
		if !doc.RecordExpiresAt.IsZero() && !doc.RecordExpiresAt.After(time.Now()) {
			return statecas.ErrNotFound
		}
		var req session.SessionBindingRequest
		if err := proto.Unmarshal(doc.Record, &req); err != nil {
			return err
		}
		if req.State != session.SessionBindingRequestState_InFlight {
			return statecas.ErrConflict
		}
		req.State = nextState
		rawPB, err := proto.Marshal(&req)
		if err != nil {
			return err
		}
		doc.Record = rawPB
		data, err := json.Marshal(doc)
		if err != nil {
			return err
		}
		_, err = store.PutIfMatch(ctx, key, obj.Version, data)
		if errors.Is(err, statecas.ErrConflict) {
			continue
		}
		return err
	}
	return statecas.ErrConflict
}

func (s *StateCASIssuer) OnCodeDecision(ctx context.Context, id CodeID) <-chan Status {
	ret := make(chan Status, 1)
	go func() {
		defer close(ret)
		t := time.NewTicker(50 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-s.done:
				return
			case <-t.C:
				req, ok := s.GetBindingRequest(ctx, id)
				if !ok {
					return
				}
				if req.GetExpiresAt() != nil && req.GetExpiresAt().AsTime().Before(time.Now()) {
					return
				}
				if req.State != session.SessionBindingRequestState_InFlight {
					ret <- Status{
						Code:       string(id),
						BindingKey: req.Key,
						IssuedAt:   req.GetCreatedAt().AsTime(),
						ExpiresAt:  req.GetExpiresAt().AsTime(),
						State:      req.State,
					}
					return
				}
			}
		}
	}()
	return ret
}

func (s *StateCASIssuer) RevokeCode(ctx context.Context, id CodeID) error {
	err := DecideStateCASCode(ctx, s.store, id, session.SessionBindingRequestState_Revoked)
	if errors.Is(err, statecas.ErrNotFound) || errors.Is(err, statecas.ErrConflict) {
		return nil
	}
	return err
}

func (s *StateCASIssuer) GetSessionBindingsByUserID(ctx context.Context, userID string) (map[string]*IdentitySessionPair, error) {
	if s.store == nil {
		return nil, status.Error(codes.FailedPrecondition, "statecas store not configured")
	}
	entries, err := s.store.List(ctx, "ssh/session_bindings/", "", 0)
	if err != nil {
		return nil, err
	}
	out := make(map[string]*IdentitySessionPair)
	for _, e := range entries {
		if !strings.HasPrefix(e.Key, "ssh/session_bindings/") || !strings.HasSuffix(e.Key, ".json") {
			continue
		}
		bindingID := e.Key[len("ssh/session_bindings/") : len(e.Key)-len(".json")]
		sb, err := s.bindings.GetSessionBinding(ctx, bindingID)
		if err != nil || sb.GetUserId() != userID {
			continue
		}
		ib, _ := s.bindings.GetIdentityBinding(ctx, bindingID)
		out[bindingID] = &IdentitySessionPair{SB: sb, IB: ib}
	}
	return out, nil
}

func (s *StateCASIssuer) RevokeSessionBinding(ctx context.Context, h *session.Handle, bindingID BindingID) error {
	sb, err := s.bindings.GetSessionBinding(ctx, string(bindingID))
	if errors.Is(err, statecas.ErrNotFound) || errors.Is(err, statecas.ErrSessionRevoked) {
		return nil
	}
	if err != nil {
		return err
	}
	if h != nil && sb.GetUserId() != h.GetUserId() {
		return status.Error(codes.PermissionDenied, fmt.Sprintf("binding %s belongs to another user", bindingID))
	}
	return s.bindings.RevokeSessionBinding(ctx, string(bindingID))
}

func (s *StateCASIssuer) RevokeIdentityBinding(ctx context.Context, h *session.Handle, bindingID BindingID) error {
	ib, err := s.bindings.GetIdentityBinding(ctx, string(bindingID))
	if errors.Is(err, statecas.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if h != nil && ib.GetUserId() != h.GetUserId() {
		return status.Error(codes.PermissionDenied, fmt.Sprintf("identity binding %s belongs to another user", bindingID))
	}
	key := "ssh/identity_bindings/" + string(bindingID) + ".json"
	obj, gerr := s.store.Get(ctx, key)
	if errors.Is(gerr, statecas.ErrNotFound) {
		return nil
	}
	if gerr != nil {
		return gerr
	}
	err = s.store.DeleteIfMatch(ctx, key, obj.Version)
	if errors.Is(err, statecas.ErrNotFound) {
		return nil
	}
	return err
}

func (s *StateCASIssuer) RevokeSessionBindingBySession(ctx context.Context, sessionID string) ([]*databroker.Record, error) {
	if s.store == nil || sessionID == "" {
		return nil, nil
	}
	return nil, s.bindings.RevokeSessionBindingsBySession(ctx, sessionID)
}
