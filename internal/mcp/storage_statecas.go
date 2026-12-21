package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	oauth21proto "github.com/pomerium/pomerium/internal/oauth21/gen"
	rfc7591v1 "github.com/pomerium/pomerium/internal/rfc7591"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
)

// ErrRefreshTokenReplay indicates a previously spent downstream MCP refresh
// token was replayed (RFC 9700 §4.14), causing family-wide revocation.
var ErrRefreshTokenReplay = errors.New("mcp: refresh token replay detected; family revoked")

// StateCASStorage implements HandlerStorage directly on statecas.Store,
// statecas.SessionCache, and statecas.GrantOwner with zero DataBroker dependency.
type StateCASStorage struct {
	store       statecas.Store
	sessions    *statecas.SessionCache
	revocations *statecas.RevocationList
	grants      *mcpGrantCoordinator
	now         func() time.Time
}

// NewStateCASStorage constructs a fully statecas-backed MCP HandlerStorage.
func NewStateCASStorage(
	store statecas.Store,
	revocations *statecas.RevocationList,
	replicaID string,
	sessions *statecas.SessionCache,
	httpClient *http.Client,
) *StateCASStorage {
	return &StateCASStorage{
		store:       store,
		sessions:    sessions,
		revocations: revocations,
		grants:      newMCPGrantCoordinator(store, revocations, replicaID, httpClient),
		now:         time.Now,
	}
}

func (s *StateCASStorage) GrantCoordinator() *mcpGrantCoordinator { return s.grants }

func hashKey(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

type protoEnvelope struct {
	Payload         []byte     `json:"payload"`
	RecordExpiresAt time.Time  `json:"record_expires_at,omitempty"`
	DeletedAt       *time.Time `json:"deleted_at,omitempty"`
}

func (s *StateCASStorage) upsertRaw(ctx context.Context, key string, data []byte) error {
	for range 6 {
		obj, gerr := s.store.Get(ctx, key)
		if errors.Is(gerr, statecas.ErrNotFound) {
			if _, perr := s.store.PutIfNoneMatch(ctx, key, data); errors.Is(perr, statecas.ErrConflict) {
				continue
			} else {
				return perr
			}
		}
		if gerr != nil {
			return gerr
		}
		if _, perr := s.store.PutIfMatch(ctx, key, obj.Version, data); errors.Is(perr, statecas.ErrConflict) {
			continue
		} else {
			return perr
		}
	}
	return statecas.ErrConflict
}

func (s *StateCASStorage) putProto(ctx context.Context, key string, msg proto.Message, exp time.Time, createOnly bool) error {
	rawPB, err := proto.Marshal(msg)
	if err != nil {
		return err
	}
	data, err := json.Marshal(protoEnvelope{Payload: rawPB, RecordExpiresAt: exp})
	if err != nil {
		return err
	}
	if createOnly {
		_, err = s.store.PutIfNoneMatch(ctx, key, data)
		return err
	}
	return s.upsertRaw(ctx, key, data)
}

func (s *StateCASStorage) getProto(ctx context.Context, key string, dst proto.Message) (string, error) {
	obj, err := s.store.Get(ctx, key)
	if errors.Is(err, statecas.ErrNotFound) {
		return "", status.Error(codes.NotFound, "not found")
	}
	if err != nil {
		return "", err
	}
	var env protoEnvelope
	if err := json.Unmarshal(obj.Data, &env); err != nil {
		return "", err
	}
	if env.DeletedAt != nil || (!env.RecordExpiresAt.IsZero() && !env.RecordExpiresAt.After(s.now())) {
		return "", status.Error(codes.NotFound, "expired or deleted")
	}
	if err := proto.Unmarshal(env.Payload, dst); err != nil {
		return "", err
	}
	return obj.Version, nil
}

func (s *StateCASStorage) deleteKey(ctx context.Context, key string) error {
	for range 6 {
		ver, _, err := s.store.Head(ctx, key)
		if errors.Is(err, statecas.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if derr := s.store.DeleteIfMatch(ctx, key, ver); errors.Is(derr, statecas.ErrConflict) {
			continue
		} else {
			return derr
		}
	}
	return statecas.ErrConflict
}

// --- ClientRegistration ---

func (s *StateCASStorage) RegisterClient(ctx context.Context, req *rfc7591v1.ClientRegistration) (string, error) {
	id := uuid.NewString()
	if err := s.putProto(ctx, "mcp/clients/"+id+".json", req, time.Time{}, true); err != nil {
		return "", err
	}
	return id, nil
}

func (s *StateCASStorage) GetClient(ctx context.Context, id string) (*rfc7591v1.ClientRegistration, error) {
	v := new(rfc7591v1.ClientRegistration)
	if _, err := s.getProto(ctx, "mcp/clients/"+id+".json", v); err != nil {
		return nil, fmt.Errorf("failed to get client by ID: %w", err)
	}
	return v, nil
}

// --- AuthorizationRequest (atomic single-use code consumption) ---

func (s *StateCASStorage) CreateAuthorizationRequest(ctx context.Context, req *oauth21proto.AuthorizationRequest) (string, error) {
	id := uuid.NewString()
	exp := s.now().UTC().Add(time.Hour)
	if err := s.putProto(ctx, "mcp/authreq/"+id+".json", req, exp, true); err != nil {
		return "", err
	}
	return id, nil
}

func (s *StateCASStorage) GetAuthorizationRequest(ctx context.Context, id string) (*oauth21proto.AuthorizationRequest, error) {
	v, _, err := s.GetAuthorizationRequestWithVersion(ctx, id)
	return v, err
}

// GetAuthorizationRequestWithVersion reads an authorization request alongside
// its CAS object version so callers can verify, perform work, and then consume
// the exact version atomically.
func (s *StateCASStorage) GetAuthorizationRequestWithVersion(ctx context.Context, id string) (*oauth21proto.AuthorizationRequest, string, error) {
	v := new(oauth21proto.AuthorizationRequest)
	ver, err := s.getProto(ctx, "mcp/authreq/"+id+".json", v)
	if err != nil {
		return nil, "", err
	}
	return v, ver, nil
}

func (s *StateCASStorage) DeleteAuthorizationRequest(ctx context.Context, id string) error {
	return s.deleteKey(ctx, "mcp/authreq/"+id+".json")
}

// ConsumeAuthorizationRequestVersion atomically consumes an authorization
// request matching expectedVersion via DeleteIfMatch. Replay or concurrent
// consumption returns codes.NotFound; transient storage errors are returned
// unmodified so callers do not misclassify outages as invalid_grant.
func (s *StateCASStorage) ConsumeAuthorizationRequestVersion(ctx context.Context, id, expectedVersion string) error {
	k := "mcp/authreq/" + id + ".json"
	err := s.store.DeleteIfMatch(ctx, k, expectedVersion)
	if errors.Is(err, statecas.ErrNotFound) || errors.Is(err, statecas.ErrConflict) {
		return status.Errorf(codes.NotFound, "authorization code already redeemed: %v", err)
	}
	return err
}

// --- Sessions ---

func (s *StateCASStorage) GetSession(ctx context.Context, id string) (*session.Session, uint64, error) {
	if s.sessions == nil {
		return nil, 0, status.Error(codes.FailedPrecondition, "session cache not configured")
	}
	v, err := s.sessions.ByID(ctx, id, 1)
	if errors.Is(err, statecas.ErrNotFound) || errors.Is(err, statecas.ErrSessionRevoked) {
		return nil, 0, status.Error(codes.NotFound, err.Error())
	}
	if err != nil {
		return nil, 0, err
	}
	return v.Session, v.Revision, nil
}

func (s *StateCASStorage) PutSession(ctx context.Context, sess *session.Session) (uint64, error) {
	if s.sessions == nil {
		return 0, status.Error(codes.FailedPrecondition, "session cache not configured")
	}
	updated, err := s.sessions.Update(ctx, nil, sess.Id, func(cur *session.Session, _ *user.User) error {
		cur.OauthToken = sess.OauthToken
		cur.IdToken = sess.IdToken
		cur.ExpiresAt = sess.ExpiresAt
		cur.AccessedAt = sess.AccessedAt
		if len(sess.Claims) > 0 {
			cur.Claims = sess.Claims
		}
		return nil
	})
	if errors.Is(err, statecas.ErrNotFound) {
		h := &session.Handle{
			Id:                 sess.GetId(),
			UserId:             sess.GetUserId(),
			IdentityProviderId: sess.GetIdpId(),
		}
		if serr := s.sessions.Save(ctx, h, &statecas.SessionView{
			Session: sess,
			User:    &user.User{Id: sess.GetUserId()},
		}); serr != nil {
			return 0, serr
		}
		return h.GetDatabrokerRecordVersion(), nil
	}
	if err != nil {
		return 0, err
	}
	return updated.Revision, nil
}

// --- MCPRefreshToken + RFC 9700 §4.14 Token Family Replay Detection ---

type mcpRefreshTokenDoc struct {
	TokenPB         []byte     `json:"token_pb"`
	FamilyID        string     `json:"family_id"`
	Generation      uint64     `json:"generation"`
	Spent           bool       `json:"spent"`
	Revoked         bool       `json:"revoked"`
	RecordExpiresAt time.Time  `json:"record_expires_at"`
	DeletedAt       *time.Time `json:"deleted_at,omitempty"`
}

type mcpTokenFamilyDoc struct {
	FamilyID        string     `json:"family_id"`
	UserID          string     `json:"user_id"`
	ClientID        string     `json:"client_id"`
	ActiveTokenID   string     `json:"active_token_id"`
	Generation      uint64     `json:"generation"`
	Revoked         bool       `json:"revoked"`
	RevokedReason   string     `json:"revoked_reason,omitempty"`
	RecordExpiresAt time.Time  `json:"record_expires_at"`
	DeletedAt       *time.Time `json:"deleted_at,omitempty"`
}

func mcpRefreshKey(id string) string      { return "mcp/refresh/" + id + ".json" }
func mcpFamilyKey(familyID string) string { return "mcp/families/" + familyID + ".json" }

func (s *StateCASStorage) PutMCPRefreshToken(ctx context.Context, token *oauth21proto.MCPRefreshToken) error {
	return s.PutMCPRefreshTokenInFamily(ctx, token, token.Id, 1)
}

// PutMCPRefreshTokenInFamily persists a downstream MCP refresh token bound to a
// family ID and generation, creating or advancing the family record.
func (s *StateCASStorage) PutMCPRefreshTokenInFamily(ctx context.Context, token *oauth21proto.MCPRefreshToken, familyID string, generation uint64) error {
	if familyID == "" {
		familyID = token.Id
	}
	if generation == 0 {
		generation = 1
	}
	rawPB, err := proto.Marshal(token)
	if err != nil {
		return err
	}
	exp := s.now().UTC().Add(RefreshTokenTTL)
	if token.GetExpiresAt() != nil {
		exp = token.GetExpiresAt().AsTime().UTC()
	}
	doc := mcpRefreshTokenDoc{
		TokenPB:         rawPB,
		FamilyID:        familyID,
		Generation:      generation,
		Revoked:         token.GetRevoked(),
		RecordExpiresAt: exp,
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	if err := s.upsertRaw(ctx, mcpRefreshKey(token.Id), data); err != nil {
		return err
	}

	fk := mcpFamilyKey(familyID)
	for range 6 {
		fobj, gerr := s.store.Get(ctx, fk)
		if errors.Is(gerr, statecas.ErrNotFound) {
			fam := mcpTokenFamilyDoc{
				FamilyID:        familyID,
				UserID:          token.UserId,
				ClientID:        token.ClientId,
				ActiveTokenID:   token.Id,
				Generation:      generation,
				Revoked:         token.Revoked,
				RecordExpiresAt: exp,
			}
			fraw, merr := json.Marshal(fam)
			if merr != nil {
				return merr
			}
			if _, perr := s.store.PutIfNoneMatch(ctx, fk, fraw); errors.Is(perr, statecas.ErrConflict) {
				continue
			} else {
				return perr
			}
		}
		if gerr != nil {
			return gerr
		}
		var fam mcpTokenFamilyDoc
		if err := json.Unmarshal(fobj.Data, &fam); err != nil {
			return err
		}
		if fam.Revoked {
			// Family was already revoked (for example by a concurrent replay loser).
			// The rotated token record is stored above; future uses will see fam.Revoked.
			return nil
		}
		if generation > fam.Generation {
			fam.ActiveTokenID = token.Id
			fam.Generation = generation
			if exp.After(fam.RecordExpiresAt) {
				fam.RecordExpiresAt = exp
			}
		}
		fraw, merr := json.Marshal(fam)
		if merr != nil {
			return merr
		}
		if _, perr := s.store.PutIfMatch(ctx, fk, fobj.Version, fraw); errors.Is(perr, statecas.ErrConflict) {
			continue
		} else {
			return perr
		}
	}
	return statecas.ErrConflict
}

func (s *StateCASStorage) revokeFamily(ctx context.Context, familyID, reason string) {
	fk := mcpFamilyKey(familyID)
	for range 6 {
		fobj, err := s.store.Get(ctx, fk)
		if err != nil {
			return
		}
		var fam mcpTokenFamilyDoc
		if json.Unmarshal(fobj.Data, &fam) != nil || fam.Revoked {
			return
		}
		now := s.now().UTC()
		fam.Revoked = true
		fam.RevokedReason = reason
		fam.DeletedAt = &now
		raw, err := json.Marshal(fam)
		if err != nil {
			return
		}
		if _, perr := s.store.PutIfMatch(ctx, fk, fobj.Version, raw); !errors.Is(perr, statecas.ErrConflict) {
			return
		}
	}
}

func (s *StateCASStorage) loadAndValidateMCPRefreshToken(ctx context.Context, id, clientID string) (*statecas.Object, mcpRefreshTokenDoc, *oauth21proto.MCPRefreshToken, error) {
	obj, err := s.store.Get(ctx, mcpRefreshKey(id))
	if errors.Is(err, statecas.ErrNotFound) {
		return nil, mcpRefreshTokenDoc{}, nil, status.Error(codes.NotFound, "refresh token not found")
	}
	if err != nil {
		return nil, mcpRefreshTokenDoc{}, nil, err
	}
	var doc mcpRefreshTokenDoc
	if err := json.Unmarshal(obj.Data, &doc); err != nil {
		return nil, mcpRefreshTokenDoc{}, nil, err
	}
	tok := new(oauth21proto.MCPRefreshToken)
	if err := proto.Unmarshal(doc.TokenPB, tok); err != nil {
		return nil, mcpRefreshTokenDoc{}, nil, err
	}
	if clientID != "" && tok.ClientId != clientID {
		return nil, mcpRefreshTokenDoc{}, nil, status.Error(codes.PermissionDenied, "client_id mismatch")
	}
	if doc.Spent {
		// RFC 9700 §4.14: verified replay of a rotated token revokes the entire family!
		s.revokeFamily(ctx, doc.FamilyID, "refresh token replay detected")
		return nil, mcpRefreshTokenDoc{}, nil, ErrRefreshTokenReplay
	}
	if doc.Revoked || tok.Revoked || !doc.RecordExpiresAt.After(s.now()) {
		return nil, mcpRefreshTokenDoc{}, nil, status.Error(codes.PermissionDenied, "refresh token revoked or expired")
	}
	if s.revocations != nil {
		var issuedAt time.Time
		if tok.GetIssuedAt() != nil {
			issuedAt = tok.GetIssuedAt().AsTime()
		}
		if rerr := s.revocations.Check("", tok.GetUserId(), "", "", issuedAt); rerr != nil {
			if errors.Is(rerr, statecas.ErrRevocationNotReady) || errors.Is(rerr, statecas.ErrContainmentActive) {
				return nil, mcpRefreshTokenDoc{}, nil, rerr
			}
			return nil, mcpRefreshTokenDoc{}, nil, status.Error(codes.PermissionDenied, "refresh token revoked: "+rerr.Error())
		}
	}
	fobj, ferr := s.store.Get(ctx, mcpFamilyKey(doc.FamilyID))
	if ferr != nil && !errors.Is(ferr, statecas.ErrNotFound) {
		return nil, mcpRefreshTokenDoc{}, nil, ferr
	}
	if ferr == nil {
		var fam mcpTokenFamilyDoc
		if uerr := json.Unmarshal(fobj.Data, &fam); uerr != nil {
			return nil, mcpRefreshTokenDoc{}, nil, uerr
		}
		if fam.Revoked {
			return nil, mcpRefreshTokenDoc{}, nil, ErrRefreshTokenReplay
		}
	}
	return obj, doc, tok, nil
}

// CheckMCPRefreshToken validates a refresh token (client, expiry, revocation,
// family) without spending it. If it was already spent, the entire family is
// immediately revoked per RFC 9700 §4.14.
func (s *StateCASStorage) CheckMCPRefreshToken(ctx context.Context, id, clientID string) (*oauth21proto.MCPRefreshToken, string, uint64, error) {
	_, doc, tok, err := s.loadAndValidateMCPRefreshToken(ctx, id, clientID)
	if err != nil {
		return nil, "", 0, err
	}
	return tok, doc.FamilyID, doc.Generation, nil
}

// SpendMCPRefreshToken atomically claims tokenID for single-use rotation.
// If tokenID was already spent, it immediately revokes the entire token family
// (RFC 9700 §4.14) so the active descendant is invalidated on its next use.
func (s *StateCASStorage) SpendMCPRefreshToken(ctx context.Context, id, clientID string) (*oauth21proto.MCPRefreshToken, string, uint64, error) {
	k := mcpRefreshKey(id)
	for range 6 {
		obj, doc, tok, err := s.loadAndValidateMCPRefreshToken(ctx, id, clientID)
		if err != nil {
			return nil, "", 0, err
		}
		doc.Spent = true
		tok.Revoked = true
		doc.TokenPB, _ = proto.Marshal(tok)
		raw, merr := json.Marshal(doc)
		if merr != nil {
			return nil, "", 0, merr
		}
		if _, perr := s.store.PutIfMatch(ctx, k, obj.Version, raw); errors.Is(perr, statecas.ErrConflict) {
			continue
		} else if perr != nil {
			return nil, "", 0, perr
		}
		return tok, doc.FamilyID, doc.Generation, nil
	}
	return nil, "", 0, statecas.ErrConflict
}

func (s *StateCASStorage) GetMCPRefreshToken(ctx context.Context, id string) (*oauth21proto.MCPRefreshToken, error) {
	obj, err := s.store.Get(ctx, mcpRefreshKey(id))
	if errors.Is(err, statecas.ErrNotFound) {
		return nil, status.Error(codes.NotFound, "refresh token not found")
	}
	if err != nil {
		return nil, err
	}
	var doc mcpRefreshTokenDoc
	if err := json.Unmarshal(obj.Data, &doc); err != nil {
		return nil, err
	}
	tok := new(oauth21proto.MCPRefreshToken)
	if err := proto.Unmarshal(doc.TokenPB, tok); err != nil {
		return nil, err
	}
	if doc.Spent || doc.Revoked {
		tok.Revoked = true
	}
	if fobj, ferr := s.store.Get(ctx, mcpFamilyKey(doc.FamilyID)); ferr == nil {
		var fam mcpTokenFamilyDoc
		if json.Unmarshal(fobj.Data, &fam) == nil && fam.Revoked {
			tok.Revoked = true
		}
	}
	return tok, nil
}

func (s *StateCASStorage) DeleteMCPRefreshToken(ctx context.Context, id string) error {
	obj, err := s.store.Get(ctx, mcpRefreshKey(id))
	if errors.Is(err, statecas.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	var doc mcpRefreshTokenDoc
	if json.Unmarshal(obj.Data, &doc) == nil && doc.FamilyID != "" {
		s.revokeFamily(ctx, doc.FamilyID, "refresh token deleted")
	}
	return s.deleteKey(ctx, mcpRefreshKey(id))
}

// --- UpstreamMCPToken (delegated to GrantOwner) ---

func (s *StateCASStorage) PutUpstreamMCPToken(ctx context.Context, token *oauth21proto.UpstreamMCPToken) error {
	return s.grants.Supersede(ctx, token)
}

func (s *StateCASStorage) GetUpstreamMCPToken(ctx context.Context, userID, routeID, upstreamServer string) (*oauth21proto.UpstreamMCPToken, error) {
	tok, err := s.grants.InspectActiveToken(ctx, userID, routeID, upstreamServer)
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, status.Error(codes.NotFound, "upstream token not found")
	}
	return tok, nil
}

func (s *StateCASStorage) DeleteUpstreamMCPToken(ctx context.Context, userID, routeID, upstreamServer string) error {
	return s.grants.Disconnect(ctx, userID, routeID, upstreamServer)
}

// --- PendingUpstreamAuth (callback lookup by state + user/host) ---

func pendingUserHostKey(userID, host string) string {
	return "mcp/pending_uh/" + hashKey(userID, host) + ".json"
}

func pendingStateKey(stateID string) string {
	return "mcp/pending_state/" + stateID + ".json"
}

func (s *StateCASStorage) PutPendingUpstreamAuth(ctx context.Context, pending *oauth21proto.PendingUpstreamAuth) error {
	exp := s.now().UTC().Add(pendingAuthExpiry)
	if pending.GetExpiresAt() != nil {
		exp = pending.GetExpiresAt().AsTime().UTC()
	}
	if err := s.putProto(ctx, pendingStateKey(pending.StateId), pending, exp, false); err != nil {
		return err
	}
	return s.putProto(ctx, pendingUserHostKey(pending.UserId, pending.DownstreamHost), pending, exp, false)
}

func (s *StateCASStorage) GetPendingUpstreamAuth(ctx context.Context, userID, host string) (*oauth21proto.PendingUpstreamAuth, error) {
	v := new(oauth21proto.PendingUpstreamAuth)
	if _, err := s.getProto(ctx, pendingUserHostKey(userID, host), v); err != nil {
		return nil, err
	}
	return v, nil
}

func (s *StateCASStorage) DeletePendingUpstreamAuth(ctx context.Context, userID, host string) error {
	if existing, err := s.GetPendingUpstreamAuth(ctx, userID, host); err == nil && existing.StateId != "" {
		_ = s.deleteKey(ctx, pendingStateKey(existing.StateId))
	}
	return s.deleteKey(ctx, pendingUserHostKey(userID, host))
}

func (s *StateCASStorage) GetPendingUpstreamAuthByState(ctx context.Context, stateID string) (*oauth21proto.PendingUpstreamAuth, error) {
	v := new(oauth21proto.PendingUpstreamAuth)
	if _, err := s.getProto(ctx, pendingStateKey(stateID), v); err != nil {
		return nil, err
	}
	return v, nil
}

// --- UpstreamOAuthClient ---

func upstreamClientKey(issuer, downstreamHost string) string {
	return "mcp/upstream_clients/" + hashKey(issuer, downstreamHost) + ".json"
}

func (s *StateCASStorage) GetUpstreamOAuthClient(ctx context.Context, issuer, downstreamHost string) (*oauth21proto.UpstreamOAuthClient, error) {
	v := new(oauth21proto.UpstreamOAuthClient)
	if _, err := s.getProto(ctx, upstreamClientKey(issuer, downstreamHost), v); err != nil {
		return nil, err
	}
	return v, nil
}

func (s *StateCASStorage) PutUpstreamOAuthClient(ctx context.Context, client *oauth21proto.UpstreamOAuthClient) error {
	return s.putProto(ctx, upstreamClientKey(client.Issuer, client.DownstreamHost), client, time.Time{}, false)
}

// --- MCPClientConsent (retains withdrawals) ---

type consentDoc struct {
	UserID    string     `json:"user_id"`
	RouteID   string     `json:"route_id"`
	ClientID  string     `json:"client_id"`
	GrantedAt time.Time  `json:"granted_at"`
	Withdrawn *time.Time `json:"withdrawn_at,omitempty"`
}

func consentKey(userID, routeID, clientID string) string {
	return "mcp/consent/" + hashKey(userID, routeID, clientID) + ".json"
}

func (s *StateCASStorage) HasMCPClientConsent(ctx context.Context, userID, routeID, clientID string) (bool, error) {
	obj, err := s.store.Get(ctx, consentKey(userID, routeID, clientID))
	if errors.Is(err, statecas.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var doc consentDoc
	if err := json.Unmarshal(obj.Data, &doc); err != nil {
		return false, err
	}
	return doc.Withdrawn == nil, nil
}

func (s *StateCASStorage) PutMCPClientConsent(ctx context.Context, userID, routeID, clientID string) error {
	doc := consentDoc{UserID: userID, RouteID: routeID, ClientID: clientID, GrantedAt: s.now().UTC()}
	data, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return s.upsertRaw(ctx, consentKey(userID, routeID, clientID), data)
}

// WithdrawMCPClientConsent records a durable consent withdrawal.
func (s *StateCASStorage) WithdrawMCPClientConsent(ctx context.Context, userID, routeID, clientID string) error {
	k := consentKey(userID, routeID, clientID)
	for range 6 {
		obj, gerr := s.store.Get(ctx, k)
		if errors.Is(gerr, statecas.ErrNotFound) {
			return nil
		}
		if gerr != nil {
			return gerr
		}
		var doc consentDoc
		if err := json.Unmarshal(obj.Data, &doc); err != nil {
			return err
		}
		now := s.now().UTC()
		doc.Withdrawn = &now
		data, err := json.Marshal(doc)
		if err != nil {
			return err
		}
		if _, perr := s.store.PutIfMatch(ctx, k, obj.Version, data); errors.Is(perr, statecas.ErrConflict) {
			continue
		} else {
			return perr
		}
	}
	return statecas.ErrConflict
}

// PutClientWithID imports an existing RFC 7591 client registration preserving
// its exact client ID for migration.
func (s *StateCASStorage) PutClientWithID(ctx context.Context, id string, req *rfc7591v1.ClientRegistration) error {
	return s.putProto(ctx, "mcp/clients/"+id+".json", req, time.Time{}, false)
}

// PutSpentOrRevokedMCPRefreshToken records a terminal spent/revoked refresh
// token and revoked family so migration never revives previously spent tokens.
func (s *StateCASStorage) PutSpentOrRevokedMCPRefreshToken(ctx context.Context, token *oauth21proto.MCPRefreshToken) error {
	clone := proto.CloneOf(token)
	clone.Revoked = true
	rawPB, err := proto.Marshal(clone)
	if err != nil {
		return err
	}
	now := s.now().UTC()
	exp := now.Add(RefreshTokenTTL)
	if clone.GetExpiresAt() != nil {
		exp = clone.GetExpiresAt().AsTime().UTC()
	}
	data, err := json.Marshal(mcpRefreshTokenDoc{
		TokenPB:         rawPB,
		FamilyID:        clone.Id,
		Generation:      1,
		Spent:           true,
		Revoked:         true,
		RecordExpiresAt: exp,
		DeletedAt:       &now,
	})
	if err != nil {
		return err
	}
	if err := s.upsertRaw(ctx, mcpRefreshKey(clone.Id), data); err != nil {
		return err
	}
	fraw, err := json.Marshal(mcpTokenFamilyDoc{
		FamilyID:        clone.Id,
		UserID:          clone.UserId,
		ClientID:        clone.ClientId,
		ActiveTokenID:   clone.Id,
		Generation:      1,
		Revoked:         true,
		RevokedReason:   "imported revoked",
		RecordExpiresAt: exp,
		DeletedAt:       &now,
	})
	if err != nil {
		return err
	}
	return s.upsertRaw(ctx, mcpFamilyKey(clone.Id), fraw)
}
