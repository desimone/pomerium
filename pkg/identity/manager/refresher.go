package manager

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
	"golang.org/x/oauth2"
	"golang.org/x/sync/singleflight"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/internal/telemetry/metrics"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/identity/oidc"
)

const defaultSessionGrantRecordTTL = 30 * 24 * time.Hour

type sessionExchangeCtxKey struct{}

type sessionExchangeCtx struct {
	sess *session.Session
}

type sessionTokenExchanger struct {
	refresher *SessionRefresher
}

func (e *sessionTokenExchanger) Exchange(ctx context.Context, _ statecas.GrantKey, refreshToken string) (*statecas.TokenExchangeResult, error) {
	sc, ok := ctx.Value(sessionExchangeCtxKey{}).(sessionExchangeCtx)
	if !ok || sc.sess == nil {
		return nil, &statecas.ExchangeError{
			Outcome: statecas.OutcomeNotSent,
			Err:     errors.New("missing session context for browser IdP refresh"),
		}
	}

	s := proto.CloneOf(sc.sess)
	if s.OauthToken == nil {
		s.OauthToken = &session.OAuthToken{}
	}
	s.OauthToken.RefreshToken = refreshToken

	authenticator, err := e.refresher.cfg.getAuthenticator(ctx, s.GetIdpId())
	if err != nil {
		return nil, &statecas.ExchangeError{Outcome: statecas.OutcomeNotSent, Err: fmt.Errorf("failed to get authenticator: %w", err)}
	}
	if authenticator == nil {
		return nil, &statecas.ExchangeError{Outcome: statecas.OutcomeNotSent, Err: errors.New("authenticator is nil")}
	}

	traceCtx, traceState := statecas.TrackHTTPRequestSent(ctx)
	newToken, err := authenticator.Refresh(traceCtx, FromOAuthToken(s.OauthToken), NewSessionUnmarshaler(s))
	metrics.RecordIdentityManagerSessionRefresh(ctx, err)
	if err != nil {
		var statusCode int
		var retryAfter time.Duration
		if re, ok := errors.AsType[*oauth2.RetrieveError](err); ok && re.Response != nil {
			statusCode = re.Response.StatusCode
			retryAfter = statecas.ParseRetryAfter(re.Response.Header, e.refresher.cfg.now())
		}
		return nil, statecas.ClassifyTokenExchangeError(statusCode, traceState, retryAfter, err)
	}

	s.OauthToken = ToOAuthToken(newToken)
	patchCarrier := &session.Session{
		Id:         s.GetId(),
		OauthToken: s.GetOauthToken(),
		IdToken:    s.GetIdToken(),
		Claims:     s.GetClaims(),
	}
	protoBytes, merr := proto.Marshal(patchCarrier)
	if merr != nil {
		return nil, &statecas.ExchangeError{Outcome: statecas.OutcomeUnknown, Err: merr}
	}

	now := e.refresher.cfg.now()
	due := nextSessionRefresh(
		s,
		time.Time{},
		e.refresher.cfg.sessionRefreshGracePeriod,
		0,
		e.refresher.cfg.refreshSessionAtIDTokenExpiration,
	)
	var effectiveIn time.Duration
	if due.IsZero() {
		effectiveIn = time.Hour
	} else {
		effectiveIn = due.Sub(now)
	}
	if effectiveIn < time.Second {
		effectiveIn = time.Second
	}

	nextRT := newToken.RefreshToken
	if nextRT == "" {
		nextRT = refreshToken
	}
	return &statecas.TokenExchangeResult{
		AccessToken:  newToken.AccessToken,
		RefreshToken: nextRT,
		ExpiresIn:    effectiveIn,
		Extra:        protoBytes,
	}, nil
}

// SessionRefresher refreshes stateful CAS sessions on demand using Pomerium's
// single statecas.GrantOwner refresh protocol across browser, portal, and MCP.
type SessionRefresher struct {
	cfg   *config
	owner *statecas.GrantOwner
	sf    singleflight.Group
}

// NewSessionRefresher creates a leaderless demand-driven SessionRefresher
// backed by statecas.GrantOwner.
func NewSessionRefresher(casStore statecas.Store, replicaID string, revocations *statecas.RevocationList, options ...Option) *SessionRefresher {
	cfg := newConfig(options...)
	if replicaID == "" {
		replicaID = "authorize"
	}
	r := &SessionRefresher{cfg: cfg}
	owner := statecas.NewGrantOwner(replicaID, casStore, &sessionTokenExchanger{refresher: r})
	owner.Revocations = revocations
	owner.Now = cfg.now
	r.owner = owner
	return r
}

// SessionGrantKey returns the shared GrantKey for a browser/IdP session so
// browser, portal, and MCP share one credential owner.
func SessionGrantKey(s *session.Session) statecas.GrantKey {
	return statecas.BrowserGrantKey(s.GetUserId(), s.GetIdpId(), s.GetId())
}

func sessionRefreshDue(
	s *session.Session,
	now time.Time,
	gracePeriod time.Duration,
	refreshAtIDTokenExpiration RefreshSessionAtIDTokenExpiration,
) bool {
	if s.GetRefreshDisabled() || s.GetOauthToken() == nil {
		return false
	}
	due := nextSessionRefresh(s, time.Time{}, gracePeriod, 0, refreshAtIDTokenExpiration)
	return !due.IsZero() && !now.Before(due)
}

func (r *SessionRefresher) exchangeGrant(ctx context.Context, s *session.Session) (statecas.GrantRecord, error) {
	now := r.cfg.now()
	if s.GetExpiresAt() != nil && !s.GetExpiresAt().AsTime().After(now) {
		return statecas.GrantRecord{}, statecas.ErrSessionExpired
	}
	if s.GetRefreshDisabled() || s.GetOauthToken().GetRefreshToken() == "" {
		return statecas.GrantRecord{}, statecas.ErrReauthRequired
	}
	gk := SessionGrantKey(s)
	exCtx := context.WithValue(ctx, sessionExchangeCtxKey{}, sessionExchangeCtx{sess: s})

	recordExp := now.Add(defaultSessionGrantRecordTTL)
	if exp := s.GetExpiresAt(); exp.IsValid() && exp.AsTime().After(now) {
		recordExp = exp.AsTime()
	}
	return r.owner.RefreshSession(exCtx, statecas.GrantRecord{
		Key:             gk,
		SessionID:       s.GetId(),
		Issuer:          s.GetIdToken().GetIssuer(),
		IDPSessionID:    s.GetIDPSessionID(),
		IssuedAt:        s.GetIssuedAt().AsTime(),
		AccessToken:     s.GetOauthToken().GetAccessToken(),
		RecordExpiresAt: recordExp,
		RefreshToken:    s.GetOauthToken().GetRefreshToken(),
	})
}

func userInfoRefreshDue(v *statecas.SessionView, now time.Time, needUserInfo bool, userInfoInterval time.Duration, tokenDue bool) bool {
	if !needUserInfo || v == nil || v.Session.GetOauthToken().GetAccessToken() == "" {
		return false
	}
	if tokenDue {
		return true
	}
	if userInfoInterval <= 0 {
		return false
	}
	refreshedAt := v.UserInfoRefreshedAt
	if refreshedAt.IsZero() && v.Session.GetUserInfoCheckedAt() != nil {
		refreshedAt = v.Session.GetUserInfoCheckedAt().AsTime()
	}
	if refreshedAt.IsZero() && v.Session.GetIssuedAt() != nil {
		refreshedAt = v.Session.GetIssuedAt().AsTime()
	}
	return refreshedAt.IsZero() || now.Sub(refreshedAt) >= userInfoInterval
}

// accessTokenExpiry returns the effective expiration of the session's access
// token, clamping client-computed ExpiresAt to the JWT's signed exp claim when
// the access token is a JWT so Pomerium never forwards an expired token.
func accessTokenExpiry(s *session.Session) time.Time {
	atExp := s.GetOauthToken().GetExpiresAt().AsTime().UTC()
	if jwtExp := statecas.JWTExpiry(s.GetOauthToken().GetAccessToken()); !jwtExp.IsZero() && (atExp.IsZero() || jwtExp.Before(atExp)) {
		atExp = jwtExp
	}
	return atExp
}

// RefreshCached projects a completed IdP refresh (and optional UserInfo update)
// into the authoritative session object only if credentials and session
// revision have not moved. When needOAuthToken is false and userInfoInterval <= 0,
// no IdP call is made so identity-only routes never rotate unrelated tokens.
func (r *SessionRefresher) RefreshCached(
	ctx context.Context,
	c *statecas.SessionCache,
	v *statecas.SessionView,
	needOAuthToken bool,
	needUserInfo bool,
	userInfoInterval time.Duration,
) (*statecas.SessionView, error) {
	if r == nil || v == nil {
		return v, nil
	}
	now := r.cfg.now()
	oauthDue := sessionRefreshDue(v.Session, now, r.cfg.sessionRefreshGracePeriod, r.cfg.refreshSessionAtIDTokenExpiration)
	tokenDue := needOAuthToken && oauthDue
	userInfoDue := userInfoRefreshDue(v, now, needUserInfo, userInfoInterval, tokenDue)
	if userInfoDue && oauthDue {
		tokenDue = true
	}
	if !tokenDue && !userInfoDue {
		return v, nil
	}

	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", statecas.ErrTransientRefresh, err)
	}
	id := v.Session.Id
	startWork := func() <-chan singleflight.Result {
		return r.sf.DoChan("session-object:"+id, func() (any, error) {
			workCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 6*time.Minute)
			defer cancel()
			return nil, r.refreshCachedWork(workCtx, c, id, needOAuthToken, needUserInfo, userInfoInterval)
		})
	}
	atExp := accessTokenExpiry(v.Session)
	atValid := !atExp.IsZero() && now.UTC().Before(atExp)
	// While the access token is still valid and only early token refresh is due
	// (not UserInfo expiry), trigger the exchange in background without blocking
	// the request.
	if tokenDue && !userInfoDue && atValid {
		_ = startWork()
		return v, nil
	}
	ch := startWork()
	var signIn chan struct{}
	if dl, ok := ctx.Deadline(); ok && tokenDue && !atExp.IsZero() && !atValid && time.Until(dl) > 0 {
		// Allow for two slow bucket reads. Keep waiting for a successful
		// rotation during the probe, and leave a store outage transient.
		remaining := time.Until(dl)
		key := SessionGrantKey(v.Session)
		signIn = make(chan struct{})
		probe, cancel := context.WithCancel(ctx)
		defer cancel()
		timer := time.AfterFunc(remaining-min(4*time.Second, remaining/2), func() {
			if remote, e := r.owner.HasRemotePendingAttempt(probe, key); e == nil && remote {
				close(signIn)
			}
		})
		defer timer.Stop()
	}
	var err error
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %w", statecas.ErrTransientRefresh, ctx.Err())
	case res := <-ch:
		err = res.Err
	case <-signIn:
		// Prefer the result if the refresh completed along with the probe.
		select {
		case res := <-ch:
			err = res.Err
		default:
			return nil, statecas.ErrSessionExpired
		}
	}
	if err != nil {
		if errors.Is(err, statecas.ErrTransientRefresh) {
			atExp := accessTokenExpiry(v.Session)
			if !atExp.IsZero() && r.cfg.now().UTC().Before(atExp) {
				// Pre-send failure before the access token expired: keep the
				// session alive so the user continues and retries on next hit.
				return v, nil
			}
		}
		return nil, err
	}
	fresh, err := c.ByID(ctx, id, v.Revision)
	if err != nil {
		return nil, err
	}
	checkNow := r.cfg.now()
	if tokenDue && !fresh.Session.GetRefreshDisabled() && sessionRefreshDue(fresh.Session, checkNow, r.cfg.sessionRefreshGracePeriod, r.cfg.refreshSessionAtIDTokenExpiration) {
		return nil, statecas.ErrTransientRefresh
	}
	if userInfoInterval > 0 && !fresh.Session.GetRefreshDisabled() && userInfoRefreshDue(fresh, checkNow, needUserInfo, userInfoInterval, false) {
		return nil, statecas.ErrTransientRefresh
	}
	return fresh, nil
}

func (r *SessionRefresher) refreshCachedWork(
	ctx context.Context,
	c *statecas.SessionCache,
	id string,
	needOAuthToken bool,
	needUserInfo bool,
	userInfoInterval time.Duration,
) error {
	current, err := c.Refresh(ctx, id)
	if err != nil {
		return err
	}
	curNow := r.cfg.now()
	curOAuthDue := sessionRefreshDue(current.Session, curNow, r.cfg.sessionRefreshGracePeriod, r.cfg.refreshSessionAtIDTokenExpiration)
	curTokenDue := needOAuthToken && curOAuthDue
	curUserInfoDue := userInfoRefreshDue(current, curNow, needUserInfo, userInfoInterval, curTokenDue)
	if curUserInfoDue && curOAuthDue {
		curTokenDue = true
	}
	if !curTokenDue && !curUserInfoDue {
		return nil
	}
	var (
		rotatedGrant statecas.GrantRecord
		uiInfo       *UserInfo
		uiTempErr    error
	)
	if curTokenDue {
		rec, err := r.exchangeGrant(ctx, current.Session)
		if err != nil {
			if errors.Is(err, statecas.ErrGrantUncertain) {
				// Never resend the refresh token, but let the user continue
				// until the current access token expires, then require sign-in.
				atExp := accessTokenExpiry(current.Session)
				alreadyDisabled := false
				if latest, rerr := c.Refresh(ctx, id); rerr == nil && latest.Session.GetRefreshDisabled() {
					alreadyDisabled = true
				}
				if !alreadyDisabled {
					errAlreadyDisabled := errors.New("refresh already disabled")
					_, _ = c.Update(ctx, nil, id, func(s *session.Session, _ *user.User) error {
						if s.GetRefreshDisabled() {
							return errAlreadyDisabled
						}
						s.RefreshDisabled = true
						if s.OauthToken != nil {
							s.OauthToken.RefreshToken = ""
						}
						if !atExp.IsZero() && (s.GetExpiresAt() == nil || atExp.Before(s.GetExpiresAt().AsTime())) {
							s.ExpiresAt = timestamppb.New(atExp)
						}
						return nil
					})
				}
				if !atExp.IsZero() && r.cfg.now().UTC().Before(atExp) {
					return nil
				}
				return statecas.ErrSessionExpired
			}
			if errors.Is(err, statecas.ErrReauthRequired) {
				_ = c.RevokeByID(ctx, id)
			}
			return err
		}
		rotatedGrant = rec
		// Re-check authoritative session before calling UserInfo or saving
		// so a sign-out that landed while the token exchange was in flight
		// aborts immediately without a wasted UserInfo call or second rapid
		// write to the grant object.
		if afterExchange, rerr := c.Refresh(ctx, id); rerr != nil {
			return rerr
		} else {
			current = afterExchange
		}
	}
	if curUserInfoDue && current.Session.GetOauthToken() != nil {
		tok := current.Session.GetOauthToken()
		if curTokenDue {
			tmp := proto.CloneOf(current.Session)
			applyGrantToSession(tmp, rotatedGrant)
			tok = tmp.GetOauthToken()
		}
		authenticator, aerr := r.cfg.getAuthenticator(ctx, current.Session.GetIdpId())
		if aerr != nil || authenticator == nil {
			if !curTokenDue {
				return fmt.Errorf("userinfo authenticator unavailable: %w", aerr)
			}
			uiTempErr = fmt.Errorf("userinfo authenticator unavailable: %w", aerr)
		} else {
			info, uerr := GetUserInfo(ctx, authenticator, tok)
			metrics.RecordIdentityManagerUserRefresh(ctx, uerr)
			if uerr != nil {
				if !oidc.IsTemporaryError(uerr) {
					log.Ctx(ctx).Error().Err(uerr).Str("session-id", id).Msg("identity/refresher: fatal userinfo error")
					_ = r.owner.Logout(ctx, SessionGrantKey(current.Session), "userinfo permanently rejected")
					_ = c.RevokeByID(ctx, id)
					return statecas.ErrReauthRequired
				}
				if !curTokenDue {
					return uerr
				}
				// UserInfo failed temporarily after a successful token refresh:
				// save the new token first, then return the temporary error.
				uiTempErr = uerr
			} else {
				uiInfo = info
			}
		}
	}

	applyUpdates := func(dst *statecas.SessionView) error {
		if dst.User == nil {
			dst.User = &user.User{Id: dst.Session.GetUserId()}
		}
		if curTokenDue {
			applyGrantToSession(dst.Session, rotatedGrant)
			dst.User.Claims = maps.Clone(dst.Session.GetClaims())
		}
		if uiInfo != nil {
			if err := uiInfo.Apply(dst.Session, dst.User); err != nil {
				return err
			}
			dst.Session.UserInfoCheckedAt = timestamppb.New(curNow.UTC())
			dst.UserInfoRefreshedAt = curNow.UTC()
		}
		// Advance LastAccessedAt in the same single session commit so strict
		// idle does not issue a second rapid write to sessions/<sid>.json,
		// without rolling back a newer LastAccessedAt from a competing writer.
		if curNow.UTC().After(dst.LastAccessedAt) {
			dst.LastAccessedAt = curNow.UTC()
			dst.Session.AccessedAt = timestamppb.New(curNow.UTC())
		}
		return nil
	}

	// Re-check authoritative session before committing updates so a sign-out,
	// revocation, or peer refresh that landed while the IdP call was in flight
	// returns cleanly without issuing a redundant or rate-limited write.
	latestBeforeSave, lerr := c.Refresh(ctx, id)
	if lerr != nil {
		return lerr
	}
	stillTokenDue := curTokenDue && sessionRefreshDue(latestBeforeSave.Session, r.cfg.now(), r.cfg.sessionRefreshGracePeriod, r.cfg.refreshSessionAtIDTokenExpiration)
	stillUserInfoDue := uiInfo != nil && userInfoRefreshDue(latestBeforeSave, r.cfg.now(), needUserInfo, userInfoInterval, stillTokenDue)
	if !stillTokenDue && !stillUserInfoDue {
		return uiTempErr
	}
	current = latestBeforeSave
	if !c.IsLocal() && !current.LastAccessedAt.IsZero() {
		if wait := 1100*time.Millisecond - r.cfg.now().Sub(current.LastAccessedAt); wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}

	backoff := 50 * time.Millisecond
	for {
		nextView := *current
		nextView.Session = proto.CloneOf(current.Session)
		if current.User != nil {
			nextView.User = proto.CloneOf(current.User)
		}
		if aerr := applyUpdates(&nextView); aerr != nil {
			return aerr
		}
		err = c.Save(ctx, nil, &nextView)
		if err == nil {
			return uiTempErr
		}
		if errors.Is(err, statecas.ErrNotFound) ||
			errors.Is(err, statecas.ErrSessionRevoked) ||
			errors.Is(err, statecas.ErrSessionExpired) {
			return err
		}
		if errors.Is(err, statecas.ErrConflict) {
			// A competing write won (for example, a strict-idle activity commit
			// from an identity-only route carrying old claims). Reload the
			// winner; stop on revocation/expiry or if the winner is already
			// fresh, otherwise reapply our already-fetched updates without a
			// second IdP/UserInfo call.
			latest, lerr := c.ByID(ctx, id, current.Revision)
			if lerr != nil {
				return lerr
			}
			stillTokenDue := curTokenDue && sessionRefreshDue(latest.Session, r.cfg.now(), r.cfg.sessionRefreshGracePeriod, r.cfg.refreshSessionAtIDTokenExpiration)
			stillUserInfoDue := uiInfo != nil && userInfoRefreshDue(latest, r.cfg.now(), needUserInfo, userInfoInterval, stillTokenDue)
			if !stillTokenDue && !stillUserInfoDue {
				return uiTempErr
			}
			// On remote object storage (1-write/sec per key quota), pace past
			// the competing writer's recent mutation so the reapply succeeds
			// without triggering HTTP 429 throttling.
			if !c.IsLocal() && !latest.LastAccessedAt.IsZero() {
				if wait := 1050*time.Millisecond - r.cfg.now().Sub(latest.LastAccessedAt); wait > 0 {
					timer := time.NewTimer(wait)
					select {
					case <-ctx.Done():
						timer.Stop()
						return ctx.Err()
					case <-timer.C:
					}
				}
			}
			current = latest
			continue
		}
		// Transient storage failure: retry saving the already-fetched token
		// without repeating the IdP exchange or UserInfo call.
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return err
		case <-timer.C:
		}
		if backoff < time.Second {
			backoff = min(backoff*2, time.Second)
		}
		if latest, lerr := c.Refresh(ctx, id); lerr == nil {
			current = latest
		} else if errors.Is(lerr, statecas.ErrNotFound) ||
			errors.Is(lerr, statecas.ErrSessionRevoked) ||
			errors.Is(lerr, statecas.ErrSessionExpired) {
			return lerr
		}
	}
}

// EnsureSessionGrant seeds or extends the single durable GrantOwner record for
// s so authorized long-lived consumers (such as MCP refresh tokens) share one
// rotating IdP credential valid for recordExpiresAt, independent of browser
// session record expiry or cleanup.
func (r *SessionRefresher) EnsureSessionGrant(ctx context.Context, s *session.Session, recordExpiresAt time.Time, rollingTTL time.Duration) error {
	if r == nil || s == nil {
		return nil
	}
	if s.GetRefreshDisabled() || s.GetOauthToken().GetRefreshToken() == "" {
		return statecas.ErrReauthRequired
	}
	now := r.cfg.now()
	accessExp := nextSessionRefresh(
		s,
		time.Time{},
		r.cfg.sessionRefreshGracePeriod,
		0,
		r.cfg.refreshSessionAtIDTokenExpiration,
	)
	if accessExp.IsZero() {
		if exp := s.GetOauthToken().GetExpiresAt(); exp.IsValid() {
			accessExp = exp.AsTime()
		} else {
			accessExp = now.Add(time.Hour)
		}
	}
	carrier := &session.Session{
		Id:         s.GetId(),
		OauthToken: s.GetOauthToken(),
		IdToken:    s.GetIdToken(),
		Claims:     s.GetClaims(),
	}
	extra, err := proto.Marshal(carrier)
	if err != nil {
		return err
	}
	_, err = r.owner.SeedOrExtend(
		ctx,
		SessionGrantKey(s),
		s.GetOauthToken().GetAccessToken(),
		s.GetOauthToken().GetRefreshToken(),
		accessExp,
		recordExpiresAt,
		s.GetIssuedAt().AsTime(),
		statecas.GrantMetadata{
			SessionID:    s.GetId(),
			Issuer:       s.GetIdToken().GetIssuer(),
			IDPSessionID: s.GetIDPSessionID(),
			RollingTTL:   rollingTTL,
		},
		extra,
	)
	return err
}

// RecreateSessionFromGrant refreshes the single durable credential owner
// anchored to sourceSessionID after the source browser session naturally
// expired or was swept, mints a brand-new session record (never reviving
// sourceSessionID and never copying the rotating refresh token onto the new
// session), and saves it to c. Explicit revocations and expired grants fail
// closed with ErrReauthRequired and zero IdP calls.
func (r *SessionRefresher) RecreateSessionFromGrant(
	ctx context.Context,
	c *statecas.SessionCache,
	sourceSessionID, userID, idpID string,
	sessionExpiry time.Duration,
	minGrantExpiry time.Time,
) (*statecas.SessionView, error) {
	if r == nil || c == nil || sourceSessionID == "" || userID == "" {
		return nil, statecas.ErrReauthRequired
	}
	gk := statecas.BrowserGrantKey(userID, idpID, sourceSessionID)
	rec, err := r.owner.Get(ctx, gk)
	if errors.Is(err, statecas.ErrNotFound) {
		return nil, statecas.ErrReauthRequired
	}
	if err != nil {
		return nil, err
	}
	if err := r.owner.CheckActive(gk, rec); err != nil {
		return nil, err
	}

	now := r.cfg.now()
	if sessionExpiry <= 0 {
		sessionExpiry = time.Hour
	}
	newSess := session.Create(idpID, uuid.NewString(), userID, now, sessionExpiry)
	if len(rec.Extra) > 0 {
		var prior session.Session
		if proto.Unmarshal(rec.Extra, &prior) == nil {
			newSess.IdToken = prior.GetIdToken()
			newSess.Claims = prior.GetClaims()
		}
	}

	exCtx := context.WithValue(ctx, sessionExchangeCtxKey{}, sessionExchangeCtx{sess: newSess})
	if !minGrantExpiry.IsZero() {
		exCtx = statecas.WithGrantRecordExpiry(exCtx, minGrantExpiry)
	}
	rotated, err := r.owner.GetFreshToken(exCtx, gk)
	if err != nil {
		return nil, err
	}
	if !minGrantExpiry.IsZero() && rotated.RecordExpiresAt.Before(minGrantExpiry) {
		if extended, eerr := r.owner.SeedOrExtend(
			ctx, gk,
			rotated.AccessToken, rotated.RefreshToken,
			rotated.ExpiresAt, minGrantExpiry, rotated.IssuedAt,
			statecas.GrantMetadata{
				SessionID:    rotated.SessionID,
				Issuer:       rotated.Issuer,
				IDPSessionID: rotated.IDPSessionID,
				RollingTTL:   rotated.RollingTTL,
			},
			rotated.Extra,
		); eerr == nil {
			rotated = extended
		}
	}

	applyGrantToSession(newSess, rotated)
	// Keep the rotating IdP refresh token strictly inside the single durable
	// GrantOwner record; never copy it onto recreated session objects.
	if newSess.OauthToken != nil {
		newSess.OauthToken.RefreshToken = ""
	}
	newSess.AccessedAt = timestamppb.New(now.UTC())

	profile := &user.User{Id: userID}
	if vs := newSess.GetClaims()["email"].GetValues(); len(vs) > 0 {
		profile.Email = vs[0].GetStringValue()
	}
	if vs := newSess.GetClaims()["name"].GetValues(); len(vs) > 0 {
		profile.Name = vs[0].GetStringValue()
	}

	// Fetch UserInfo once before the initial session save so authorize's
	// userInfoRefresher does not immediately write the same session object a
	// second time within the GCS 1-write/sec per-object quota.
	if newSess.GetOauthToken() != nil && r.cfg.getAuthenticator != nil {
		if auth, aerr := r.cfg.getAuthenticator(ctx, idpID); aerr == nil && auth != nil {
			uiStart := r.cfg.now().UTC()
			if info, uerr := GetUserInfo(ctx, auth, newSess.GetOauthToken()); uerr == nil {
				if err := info.Apply(newSess, profile); err != nil {
					return nil, err
				}
				newSess.UserInfoCheckedAt = timestamppb.New(uiStart)
			} else if !oidc.IsTemporaryError(uerr) {
				return nil, fmt.Errorf("failed to update user info: %w", uerr)
			} else {
				log.Ctx(ctx).Error().Err(uerr).Str("session-id", newSess.Id).Msg("identity/refresher: temporary userinfo error while recreating session")
			}
		}
	}

	var uiRefreshedAt time.Time
	if checked := newSess.GetUserInfoCheckedAt(); checked != nil {
		uiRefreshedAt = checked.AsTime().UTC()
	}
	view := &statecas.SessionView{
		Session:             newSess,
		User:                profile,
		GrantRef:            gk.ID(),
		UserInfoRefreshedAt: uiRefreshedAt,
	}
	saveCtx, saveCancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer saveCancel()
	if err := c.Save(saveCtx, nil, view); err != nil {
		return nil, err
	}
	return view, nil
}

// RefreshCachedSession refreshes a session by ID on behalf of an MCP client
// sharing the same source browser session grant owner. When minGrantExpiry is
// non-zero, any IdP rotation extends the grant's RecordExpiresAt in the same
// single conditional write; if the access token was not due (no grant write
// occurred), the grant's RecordExpiresAt is extended only if needed.
func (r *SessionRefresher) RefreshCachedSession(ctx context.Context, c *statecas.SessionCache, sessionID string, minGrantExpiry time.Time, rollingTTL time.Duration) (*statecas.SessionView, error) {
	v, err := c.ByID(ctx, sessionID, 1)
	if err != nil {
		return nil, err
	}
	if !minGrantExpiry.IsZero() {
		ctx = statecas.WithGrantRecordExpiry(ctx, minGrantExpiry)
	}
	fresh, err := r.RefreshCached(ctx, c, v, true, false, 0)
	if err != nil {
		return nil, err
	}
	if !minGrantExpiry.IsZero() && fresh.Session.GetOauthToken().GetRefreshToken() != "" {
		if err := r.EnsureSessionGrant(ctx, fresh.Session, minGrantExpiry, rollingTTL); err != nil {
			return nil, err
		}
	}
	return fresh, nil
}

type savedUserInfoClaims struct {
	keys   []string
	claims map[string]*structpb.ListValue
}

func snapshotUserInfoClaims(s *session.Session) savedUserInfoClaims {
	if s == nil || len(s.GetUserInfoClaimKeys()) == 0 {
		return savedUserInfoClaims{}
	}
	out := savedUserInfoClaims{
		keys:   slices.Clone(s.GetUserInfoClaimKeys()),
		claims: make(map[string]*structpb.ListValue, len(s.GetUserInfoClaimKeys())),
	}
	for _, k := range out.keys {
		if v, ok := s.GetClaims()[k]; ok {
			out.claims[k] = v
		}
	}
	return out
}

func (saved savedUserInfoClaims) restoreMissing(s *session.Session) {
	if s == nil || len(saved.keys) == 0 {
		return
	}
	if s.Claims == nil && len(saved.claims) > 0 {
		s.Claims = make(map[string]*structpb.ListValue, len(saved.claims))
	}
	for _, k := range saved.keys {
		if _, inIDToken := s.Claims[k]; !inIDToken {
			if v, ok := saved.claims[k]; ok {
				s.Claims[k] = v
			}
		}
	}
	s.UserInfoClaimKeys = slices.Clone(saved.keys)
}

func applyGrantToSession(dst *session.Session, rec statecas.GrantRecord) {
	if len(rec.Extra) > 0 {
		var carrier session.Session
		if proto.Unmarshal(rec.Extra, &carrier) == nil {
			if carrier.GetOauthToken() != nil {
				dst.OauthToken = carrier.GetOauthToken()
			}
			if carrier.GetIdToken() != nil {
				dst.IdToken = carrier.GetIdToken()
			}
			if len(carrier.GetClaims()) > 0 {
				preserved := snapshotUserInfoClaims(dst)
				dst.Claims = maps.Clone(carrier.GetClaims())
				preserved.restoreMissing(dst)
			}
			return
		}
	}
	if dst.OauthToken == nil {
		dst.OauthToken = &session.OAuthToken{}
	}
	dst.OauthToken.AccessToken = rec.AccessToken
	dst.OauthToken.RefreshToken = rec.RefreshToken
	dst.OauthToken.ExpiresAt = timestamppb.New(rec.ExpiresAt)
}
