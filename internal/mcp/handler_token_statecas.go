package mcp

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/google/uuid"
	"golang.org/x/oauth2"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/oauth21"
	oauth21proto "github.com/pomerium/pomerium/internal/oauth21/gen"
	"github.com/pomerium/pomerium/internal/opaquetoken"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/identity/manager"
	"github.com/pomerium/pomerium/pkg/identity/oidc"
)

// tokenStateCAS handles POST /token when StateCAS storage is configured,
// keeping handler_token.go unchanged from upstream main + patch 09.
func (srv *Handler) tokenStateCAS(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}

	req, err := srv.getTokenRequest(r)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("mcp/token: get token request failed")
		var authErr *clientAuthError
		switch {
		case errors.As(err, &authErr):
			code, challenge := authErr.status()
			if challenge != "" {
				w.Header().Set("WWW-Authenticate", challenge)
			}
			oauth21.ErrorResponseWithDescription(w, code, oauth21.InvalidClient, authErr.description)
		case errors.Is(err, errServerFault):
			oauth21.ErrorResponse(w, http.StatusInternalServerError, oauth21.ServerError)
		default:
			oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidRequest)
		}
		return
	}

	switch req.GrantType {
	case "authorization_code":
		srv.handleAuthorizationCodeTokenStateCAS(w, r, req)
	case "refresh_token":
		srv.handleRefreshTokenGrantStateCAS(w, r, req)
	default:
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.UnsupportedGrantType)
	}
}

func (srv *Handler) handleAuthorizationCodeTokenStateCAS(w http.ResponseWriter, r *http.Request, tokenReq *oauth21proto.TokenRequest) {
	ctx := r.Context()

	if tokenReq.ClientId == nil {
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidClient)
		return
	}
	if tokenReq.Code == nil {
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}

	code, err := opaquetoken.Open(opaquetoken.TypeAuthorization, *tokenReq.Code, srv.cipher, *tokenReq.ClientId, srv.nowTime())
	if err != nil {
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}

	authReq, authReqVersion, err := srv.stateStorage.GetAuthorizationRequestWithVersion(ctx, code.Id)
	if status.Code(err) == codes.NotFound {
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}
	if err != nil {
		oauth21.ErrorResponse(w, http.StatusInternalServerError, oauth21.ServerError)
		return
	}

	if *tokenReq.ClientId != authReq.ClientId {
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}
	if err := CheckPKCE(authReq.GetCodeChallengeMethod(), authReq.GetCodeChallenge(), tokenReq.GetCodeVerifier()); err != nil {
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}

	sess, sessionRecordVersion, err := srv.storage.GetSession(ctx, authReq.SessionId)
	if status.Code(err) == codes.NotFound {
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}
	if err != nil {
		oauth21.ErrorResponse(w, http.StatusInternalServerError, oauth21.ServerError)
		return
	}

	now := srv.nowTime()
	sessionExpiresAt := sess.ExpiresAt.AsTime()
	if sessionExpiresAt.Before(now) {
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}

	// Bind the MCP refresh token to the owner session so browser and MCP share
	// one rotating IdP credential owner instead of copying the refresh token.
	refreshTokenRecord := &oauth21proto.MCPRefreshToken{
		Id:        uuid.NewString(),
		UserId:    sess.UserId,
		ClientId:  *tokenReq.ClientId,
		IdpId:     sess.IdpId,
		SessionId: sess.Id,
		IssuedAt:  timestamppb.New(now),
		ExpiresAt: timestamppb.New(now.Add(RefreshTokenTTL)),
		Scopes:    authReq.GetScopes(),
	}
	if srv.sessions != nil {
		if sess.GetOauthToken().GetRefreshToken() != "" {
			if refresher := srv.newSessionRefresher(); refresher != nil {
				if err := refresher.EnsureSessionGrant(ctx, sess, refreshTokenRecord.ExpiresAt.AsTime(), RefreshTokenTTL); err != nil {
					log.Ctx(ctx).Error().Err(err).Str("session-id", sess.Id).Msg("mcp/token/auth-code: failed to ensure durable session grant")
					if errors.Is(err, statecas.ErrReauthRequired) {
						oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
						return
					}
					oauth21.ErrorResponse(w, http.StatusInternalServerError, oauth21.ServerError)
					return
				}
			}
		}
	} else {
		refreshTokenRecord.UpstreamRefreshToken = sess.GetOauthToken().GetRefreshToken()
	}

	if err := srv.storage.PutMCPRefreshToken(ctx, refreshTokenRecord); err != nil {
		oauth21.ErrorResponse(w, http.StatusInternalServerError, oauth21.ServerError)
		return
	}

	resp, err := srv.createTokenResponse(sess.Id, sessionRecordVersion, sessionExpiresAt, refreshTokenRecord, authReq.GetScopes())
	if err != nil {
		_ = srv.storage.DeleteMCPRefreshToken(ctx, refreshTokenRecord.Id)
		oauth21.ErrorResponse(w, http.StatusInternalServerError, oauth21.ServerError)
		return
	}

	// Consume the authorization code by CAS last (one-time use per OAuth 2.1
	// section 4.1.3) so transient failures before this point preserve the code
	// for retry while concurrent redemptions and replays still get invalid_grant.
	if err := srv.stateStorage.ConsumeAuthorizationRequestVersion(ctx, code.Id, authReqVersion); err != nil {
		_ = srv.storage.DeleteMCPRefreshToken(context.WithoutCancel(ctx), refreshTokenRecord.Id)
		if status.Code(err) == codes.NotFound {
			oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
			return
		}
		oauth21.ErrorResponse(w, http.StatusInternalServerError, oauth21.ServerError)
		return
	}

	writeTokenResponse(w, resp)
}

func (srv *Handler) handleRefreshTokenGrantStateCAS(w http.ResponseWriter, r *http.Request, tokenReq *oauth21proto.TokenRequest) {
	ctx := r.Context()

	if tokenReq.ClientId == nil {
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidClient)
		return
	}
	if tokenReq.RefreshToken == nil {
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}

	refreshCode, err := srv.DecryptRefreshToken(*tokenReq.RefreshToken, *tokenReq.ClientId)
	if err != nil {
		oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
		return
	}

	// 1. Read and check the token without spending it (replay revokes family).
	// 2. Refresh or recreate the session via GrantOwner (single IdP call).
	// 3. Spend the token by CAS and persist the successor detached from client
	//    cancellation so a temporary failure never burns the client's token.
	refreshTokenRecord, familyID, gen, err := srv.stateStorage.CheckMCPRefreshToken(ctx, refreshCode.Id, *tokenReq.ClientId)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Str("refresh-token-id", refreshCode.Id).Msg("mcp/token/refresh: refresh token check failed")
		if errors.Is(err, ErrRefreshTokenReplay) || status.Code(err) == codes.NotFound || status.Code(err) == codes.PermissionDenied {
			oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
			return
		}
		oauth21.ErrorResponse(w, http.StatusServiceUnavailable, oauth21.TemporarilyUnavailable)
		return
	}
	now := srv.nowTime()
	nextRefreshExpiresAt := now.Add(RefreshTokenTTL)
	newSession, newSessionRecordVersion, err := srv.refreshSessionStateCAS(ctx, refreshTokenRecord, familyID, nextRefreshExpiresAt)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Str("refresh-token-id", refreshTokenRecord.Id).Msg("mcp/token/refresh: failed to refresh session")
		if errors.Is(err, statecas.ErrReauthRequired) ||
			errors.Is(err, statecas.ErrSessionRevoked) ||
			errors.Is(err, statecas.ErrSessionExpired) ||
			errors.Is(err, statecas.ErrNotFound) {
			oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
			return
		}
		if ee, ok := errors.AsType[*statecas.ExchangeError](err); ok && ee.RetryAfter > 0 {
			secs := max(int(math.Ceil(ee.RetryAfter.Seconds())), 1)
			w.Header().Set("Retry-After", strconv.Itoa(secs))
		}
		oauth21.ErrorResponse(w, http.StatusServiceUnavailable, oauth21.TemporarilyUnavailable)
		return
	}
	commitCtx, commitCancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer commitCancel()
	if _, _, _, err := srv.stateStorage.SpendMCPRefreshToken(commitCtx, refreshCode.Id, *tokenReq.ClientId); err != nil {
		log.Ctx(ctx).Error().Err(err).Str("refresh-token-id", refreshCode.Id).Msg("mcp/token/refresh: failed to spend refresh token")
		if errors.Is(err, ErrRefreshTokenReplay) || status.Code(err) == codes.NotFound || status.Code(err) == codes.PermissionDenied {
			oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
			return
		}
		oauth21.ErrorResponse(w, http.StatusServiceUnavailable, oauth21.TemporarilyUnavailable)
		return
	}
	newRefreshTokenRecord := &oauth21proto.MCPRefreshToken{
		Id:        uuid.NewString(),
		UserId:    refreshTokenRecord.UserId,
		ClientId:  refreshTokenRecord.ClientId,
		IdpId:     refreshTokenRecord.IdpId,
		SessionId: refreshTokenRecord.GetSessionId(),
		IssuedAt:  timestamppb.New(now),
		ExpiresAt: timestamppb.New(nextRefreshExpiresAt),
		Scopes:    refreshTokenRecord.Scopes,
	}
	if srv.sessions == nil {
		newRefreshTokenRecord.SessionId = newSession.Id
		newRefreshTokenRecord.UpstreamRefreshToken = newSession.GetOauthToken().GetRefreshToken()
	}
	if err := srv.stateStorage.PutMCPRefreshTokenInFamily(commitCtx, newRefreshTokenRecord, familyID, gen+1); err != nil {
		log.Ctx(ctx).Error().Err(err).Str("refresh-token-id", newRefreshTokenRecord.Id).Msg("mcp/token/refresh: failed to store rotated refresh token")
		if errors.Is(err, ErrRefreshTokenReplay) {
			oauth21.ErrorResponse(w, http.StatusBadRequest, oauth21.InvalidGrant)
			return
		}
		oauth21.ErrorResponse(w, http.StatusServiceUnavailable, oauth21.TemporarilyUnavailable)
		return
	}
	resp, err := srv.createTokenResponse(newSession.Id, newSessionRecordVersion, newSession.ExpiresAt.AsTime(), newRefreshTokenRecord, refreshTokenRecord.Scopes)
	if err != nil {
		oauth21.ErrorResponse(w, http.StatusInternalServerError, oauth21.ServerError)
		return
	}
	writeTokenResponse(w, resp)
}

// refreshSessionStateCAS shares the owner session's single GrantOwner via
// SessionId, or migrates a legacy UpstreamRefreshToken family onto a
// single-owner GrantOwner keyed by family.
func (srv *Handler) refreshSessionStateCAS(
	ctx context.Context,
	rec *oauth21proto.MCPRefreshToken,
	familyID string,
	minGrantExpiry time.Time,
) (*session.Session, uint64, error) {
	if rec.GetSessionId() != "" && srv.sessions != nil {
		refresher := srv.newSessionRefresher()
		if refresher == nil {
			return nil, 0, fmt.Errorf("no authenticator configured for session refresh")
		}
		if srv.revocations != nil {
			if rerr := srv.revocations.Check(rec.GetSessionId(), rec.UserId, "", "", rec.GetIssuedAt().AsTime()); rerr != nil {
				return nil, 0, rerr
			}
		}
		ownerSess, _, err := srv.storage.GetSession(ctx, rec.GetSessionId())
		if err != nil && status.Code(err) != codes.NotFound && !errors.Is(err, statecas.ErrSessionExpired) {
			return nil, 0, err
		}
		if ownerSess != nil &&
			ownerSess.UserId == rec.UserId &&
			ownerSess.IdpId == rec.IdpId &&
			ownerSess.ExpiresAt.AsTime().After(srv.nowTime()) {
			view, rerr := refresher.RefreshCachedSession(ctx, srv.sessions, ownerSess.Id, minGrantExpiry, RefreshTokenTTL)
			if rerr == nil {
				return view.Session, view.Revision, nil
			}
			if !errors.Is(rerr, statecas.ErrSessionExpired) && !errors.Is(rerr, statecas.ErrNotFound) {
				return nil, 0, rerr
			}
		}
		// Owner session expired naturally or was swept; renew using the SAME
		// owner session's grant (tombstoned on explicit sign-out).
		view, rerr := refresher.RecreateSessionFromGrant(ctx, srv.sessions, rec.GetSessionId(), rec.UserId, rec.IdpId, srv.sessionExpiry, minGrantExpiry)
		if rerr != nil {
			return nil, 0, rerr
		}
		return view.Session, view.Revision, nil
	}
	// Legacy migrated token family (no owner SessionId): coordinate the
	// upstream IdP refresh token through statecas.GrantOwner keyed by familyID.
	if srv.getAuthenticator == nil {
		return nil, 0, fmt.Errorf("no authenticator configured for upstream token refresh")
	}
	newSess := session.Create(rec.IdpId, uuid.NewString(), rec.UserId, srv.nowTime(), srv.sessionExpiry)
	gk := statecas.GrantKey{
		ViewerID:     rec.UserId,
		Upstream:     "pomerium-mcp-idp:" + rec.IdpId,
		AuthzContext: "mcp-family:" + familyID,
	}
	ex := &mcpIDPExchanger{getAuth: srv.getAuthenticator, idpID: rec.IdpId, now: srv.nowTime}
	owner := statecas.NewGrantOwner(srv.replicaID, srv.stateStore, ex)
	owner.Revocations = srv.revocations
	owner.Now = srv.nowTime
	recordExp := rec.GetExpiresAt().AsTime()
	if minGrantExpiry.After(recordExp) {
		recordExp = minGrantExpiry
	}
	grantRec, err := owner.RefreshSession(statecas.WithGrantRecordExpiry(ctx, minGrantExpiry), statecas.GrantRecord{
		Key:             gk,
		IssuedAt:        rec.GetIssuedAt().AsTime(),
		RecordExpiresAt: recordExp,
		RefreshToken:    rec.GetUpstreamRefreshToken(),
	})
	if err != nil {
		return nil, 0, err
	}
	if len(grantRec.Extra) > 0 {
		var carrier session.Session
		if proto.Unmarshal(grantRec.Extra, &carrier) == nil {
			if carrier.GetOauthToken() != nil {
				newSess.OauthToken = carrier.GetOauthToken()
			}
			if carrier.GetIdToken() != nil {
				newSess.IdToken = carrier.GetIdToken()
			}
			if len(carrier.GetClaims()) > 0 {
				newSess.Claims = carrier.GetClaims()
			}
		}
	}
	if newSess.OauthToken == nil {
		newSess.OauthToken = &session.OAuthToken{
			AccessToken:  grantRec.AccessToken,
			RefreshToken: grantRec.RefreshToken,
			ExpiresAt:    timestamppb.New(grantRec.ExpiresAt),
		}
	}
	profile := &user.User{Id: newSess.UserId}
	if newSess.GetOauthToken() != nil && srv.getAuthenticator != nil {
		if auth, aerr := srv.getAuthenticator(ctx, rec.IdpId); aerr == nil && auth != nil {
			uiStart := srv.nowTime().UTC()
			if info, uerr := manager.GetUserInfo(ctx, auth, newSess.GetOauthToken()); uerr == nil {
				if err := info.Apply(newSess, profile); err != nil {
					return nil, 0, err
				}
				newSess.UserInfoCheckedAt = timestamppb.New(uiStart)
			} else if !oidc.IsTemporaryError(uerr) {
				return nil, 0, fmt.Errorf("failed to update user info: %w", uerr)
			} else {
				log.Ctx(ctx).Error().Err(uerr).Str("session-id", newSess.Id).Msg("mcp/token/refresh: temporary userinfo error while recreating legacy session")
			}
		}
	}
	saveCtx, saveCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer saveCancel()
	if srv.sessions != nil {
		var uiRefreshedAt time.Time
		if checked := newSess.GetUserInfoCheckedAt(); checked != nil {
			uiRefreshedAt = checked.AsTime().UTC()
		}
		view := &statecas.SessionView{
			Session:             newSess,
			User:                profile,
			UserInfoRefreshedAt: uiRefreshedAt,
		}
		if err := srv.sessions.Save(saveCtx, nil, view); err != nil {
			return nil, 0, err
		}
		return newSess, view.Revision, nil
	}
	ver, err := srv.storage.PutSession(saveCtx, newSess)
	if err != nil {
		return nil, 0, err
	}
	return newSess, ver, nil
}

type mcpIDPExchanger struct {
	getAuth AuthenticatorGetter
	idpID   string
	now     func() time.Time
}

func (e *mcpIDPExchanger) Exchange(ctx context.Context, _ statecas.GrantKey, refreshToken string) (*statecas.TokenExchangeResult, error) {
	auth, err := e.getAuth(ctx, e.idpID)
	if err != nil {
		return nil, &statecas.ExchangeError{Outcome: statecas.OutcomeNotSent, Err: err}
	}
	if auth == nil {
		return nil, &statecas.ExchangeError{Outcome: statecas.OutcomeNotSent, Err: errors.New("authenticator is nil")}
	}
	nowFn := e.now
	if nowFn == nil {
		nowFn = time.Now
	}
	sentAt := nowFn().UTC()
	carrier := &session.Session{}
	traceCtx, traceState := statecas.TrackHTTPRequestSent(ctx)
	tok, err := auth.Refresh(traceCtx, &oauth2.Token{RefreshToken: refreshToken}, manager.NewSessionUnmarshaler(carrier))
	if err != nil {
		var statusCode int
		var retryAfter time.Duration
		if re, ok := errors.AsType[*oauth2.RetrieveError](err); ok && re.Response != nil {
			statusCode = re.Response.StatusCode
			retryAfter = statecas.ParseRetryAfter(re.Response.Header, nowFn().UTC())
		}
		return nil, statecas.ClassifyTokenExchangeError(statusCode, traceState, retryAfter, err)
	}
	nextRT := tok.RefreshToken
	if nextRT == "" {
		nextRT = refreshToken
	}
	expiresAt := tok.Expiry.UTC()
	if expiresAt.IsZero() {
		expiresAt = sentAt.Add(time.Hour)
	}
	if jwtExp := statecas.JWTExpiry(tok.AccessToken); !jwtExp.IsZero() && jwtExp.Before(expiresAt) {
		expiresAt = jwtExp
	}
	carrier.OauthToken = manager.ToOAuthToken(tok)
	extra, merr := proto.Marshal(carrier)
	if merr != nil {
		return nil, &statecas.ExchangeError{Outcome: statecas.OutcomeUnknown, Err: merr}
	}
	return &statecas.TokenExchangeResult{
		AccessToken:  tok.AccessToken,
		RefreshToken: nextRT,
		ExpiresIn:    max(expiresAt.Sub(sentAt), time.Second),
		ExpiresAt:    expiresAt,
		Extra:        extra,
	}, nil
}
