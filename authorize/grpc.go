package authorize

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	envoy_service_auth_v3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel/attribute"
	oteltrace "go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/pomerium/pomerium/authorize/checkrequest"
	"github.com/pomerium/pomerium/authorize/evaluator"
	authzstore "github.com/pomerium/pomerium/authorize/internal/store"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/config/envoyconfig"
	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/mcp"
	"github.com/pomerium/pomerium/internal/sessions"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/contextutil"
	"github.com/pomerium/pomerium/pkg/endpoints"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/grpcutil"
	"github.com/pomerium/pomerium/pkg/storage"
	"github.com/pomerium/pomerium/pkg/telemetry/requestid"
)

// Check implements the envoy auth server gRPC endpoint.
func (a *Authorize) Check(ctx context.Context, in *envoy_service_auth_v3.CheckRequest) (*envoy_service_auth_v3.CheckResponse, error) {
	ctx, span := a.tracer.Start(ctx, "authorize.grpc.Check")
	defer span.End()

	for range 2 {
		state := a.state.Load()
		resp, err := a.checkOnce(context.WithValue(ctx, checkViewKey{}, state), state, in)
		if !errors.Is(err, errViewChanged) {
			return resp, err
		}
	}
	return mkDeniedCheckResponse(http.StatusServiceUnavailable, nil, "authorization view changed"), nil
}

var errViewChanged = errors.New("authorization view changed")

func (a *Authorize) checkOnce(ctx context.Context, state *authorizeState, in *envoy_service_auth_v3.CheckRequest) (*envoy_service_auth_v3.CheckResponse, error) {
	ctx = a.withQuerierForCheckRequest(ctx)
	mcpEnabled := a.requestState(ctx).cfg.Options.IsRuntimeFlagSet(config.RuntimeFlagMCP)

	// convert the incoming envoy-style http request into a go-style http request
	hreq := getHTTPRequestFromCheckRequest(in)
	requestID := requestid.FromHTTPHeader(hreq.Header)
	ctx = requestid.WithValue(ctx, requestID)

	req, err := a.getEvaluatorRequestFromCheckRequest(ctx, in)
	if errors.Is(err, errMCPRequestBodyTooLarge) || errors.Is(err, errMCPInvalidRequest) {
		return a.rejectMCPRequest(ctx, in, req, err)
	} else if err != nil {
		log.Ctx(ctx).Error().Err(err).Str("request-id", requestID).Msg("error building evaluator request")
		return nil, err
	}

	a.recordObservedRouteGen(req.EnvoyRouteID, req.EnvoyRouteChecksum)

	// Protected routes require a route ID and nonzero matching generation from Envoy.
	if !req.IsInternal && (req.EnvoyRouteID == "" || req.Policy == nil || req.EnvoyRouteChecksum == 0 || req.Policy.Checksum() != req.EnvoyRouteChecksum) {
		return mkDeniedCheckResponse(http.StatusServiceUnavailable, nil, "route generation unavailable"), nil
	}

	// Add MCP information to trace if available
	updateSpanWithMCPInfo(oteltrace.SpanFromContext(ctx), req.MCP)

	// Handle CORS preflight for MCP server routes.
	// OPTIONS requests must be answered with CORS headers before any auth
	// checks because browsers send preflight requests without credentials.
	if mcpEnabled && req.Policy.IsMCPServer() &&
		in.GetAttributes().GetRequest().GetHttp().GetMethod() == http.MethodOptions {
		headers := make(http.Header)
		mcp.SetCORSHeaders(headers)
		return mkDeniedCheckResponse(http.StatusNoContent, headers, ""), nil
	}

	cfg := a.requestState(ctx).cfg
	req.BearerTokenFormat = cfg.GetBearerTokenFormatForPolicy(req.Policy)
	if req.BearerTokenFormat == configpb.BearerTokenFormat_BEARER_TOKEN_FORMAT_JWT &&
		hasCookieAndBearer(hreq, cfg.Options.CookieName) {
		log.Ctx(ctx).Info().
			Str("request-id", requestID).
			Msg("request carried both a session cookie and an Authorization: Bearer header on a bearer_token_format:jwt route; rejecting as 400")
		return a.deniedResponse(ctx, in, int32(http.StatusBadRequest), http.StatusText(http.StatusBadRequest), nil)
	}

	// load the session
	var s sessionOrServiceAccount
	arrival := time.Now()
	var view *statecas.SessionView
	var serviceAccount *user.ServiceAccount
	var userInfoDeadline time.Time
	skipUnauthInternal := req.IsInternal && !evaluator.InternalPathNeedsLogin(req.HTTP.Path)
	if a.sessions != nil && !skipUnauthInternal {
		var browserHandle bool
		var saHandle *session.Handle
		if access, ok := httputil.BearerToken(hreq.Header.Get(httputil.HeaderAuthorization)); ok && mcpEnabled && (req.Policy.IsMCPServer() || strings.HasPrefix(hreq.URL.Path, mcp.DefaultPrefix)) {
			id, rev, e := state.mcp.GetSessionAndVersionFromAccessToken(access)
			if e != nil {
				// Allow Pomerium service account tokens presented as
				// "Authorization: Bearer Pomerium-<JWT>" on MCP server routes
				// without falling through to browser cookies on invalid MCP tokens.
				if h, herr := state.sessionStore.ReadSessionHandleAndCheckIDP(hreq); herr == nil && h != nil && h.DatabrokerServerVersion == nil {
					saHandle = h
				} else {
					err = statecas.ErrNotFound
				}
			} else {
				view, err = a.sessions.ByID(ctx, id, rev)
			}
		} else {
			if !(req.IsInternal && slices.Contains(oidcBridgeEndpoints, hreq.URL.Path)) {
				idpSess, idpErr := state.idpTokenSessionCreator.CreateSession(ctx, cfg, req.Policy, hreq)
				switch {
				case idpErr == nil && idpSess != nil:
					view, err = a.sessions.ByID(ctx, idpSess.GetId(), 0)
				case errors.Is(idpErr, sessions.ErrInvalidSession):
					// ENG-2172: if this is an invalid session, don't evaluate policy, return forbidden
					return a.deniedResponse(ctx, in, int32(http.StatusForbidden), http.StatusText(http.StatusForbidden), nil)
				case !errors.Is(idpErr, sessions.ErrNoSessionFound):
					return nil, fmt.Errorf("error creating session from incoming request: %w", idpErr)
				}
			}
			if view == nil && err == nil {
				if handle, _ := state.sessionStore.ReadSessionHandleAndCheckIDP(hreq); handle != nil {
					if handle.DatabrokerServerVersion != nil {
						browserHandle = true
						view, err = a.sessions.Get(ctx, handle)
					} else if cfg.Options.LegacyDataBrokerDisabled() || a.stateStore != nil {
						saHandle = handle
					}
				}
			}
		}
		if saHandle != nil && err == nil {
			serviceAccount, err = a.loadStateCASServiceAccount(ctx, saHandle)
		}
		idleTimeout := cfg.Options.StateStrictIdleTimeout
		if err == nil && view != nil && idleTimeout > 0 {
			last := view.LastAccessedAt
			if last.IsZero() && view.Session.GetAccessedAt() != nil {
				last = view.Session.GetAccessedAt().AsTime().UTC()
			}
			if !last.IsZero() && arrival.UTC().Sub(last) >= idleTimeout {
				// Already past idle timeout locally: check authoritative idle
				// before triggering any remote IdP or UserInfo call.
				view, err = a.sessions.EnforceStrictIdle(ctx, view, idleTimeout, arrival)
			}
		}
		// Refresh due OAuth grants on every authenticated route by default so a
		// user refused by the IdP loses access everywhere within the access
		// token lifetime, matching upstream background refresh.
		needOAuthToken := true
		if err == nil && view != nil && state.sessionRefresher != nil {
			view, err = state.sessionRefresher.RefreshCached(
				ctx,
				a.sessions,
				view,
				needOAuthToken,
				false,
				0,
			)
		}
		if err == nil && view != nil && state.userInfo != nil {
			uiErr := state.userInfo.ensureFresh(ctx, view.Session, req.Policy)
			switch {
			case errors.Is(uiErr, errSessionEnded):
				err = statecas.ErrSessionRevoked
			case uiErr != nil:
				err = uiErr
			default:
				latest, lerr := a.sessions.ByID(ctx, view.Session.GetId(), view.Revision)
				if lerr == nil {
					view = latest
				} else if errors.Is(lerr, statecas.ErrSessionRevoked) ||
					errors.Is(lerr, statecas.ErrSessionExpired) ||
					errors.Is(lerr, statecas.ErrNotFound) {
					err = lerr
				}
			}
		}
		if err == nil && view != nil && idleTimeout > 0 {
			view, err = a.sessions.EnforceStrictIdle(ctx, view, idleTimeout, arrival)
		}
		switch {
		case errors.Is(err, statecas.ErrSessionExpired),
			errors.Is(err, statecas.ErrNotFound),
			errors.Is(err, statecas.ErrSessionRevoked),
			errors.Is(err, statecas.ErrReauthRequired):
			resp, rerr := a.requireLoginResponse(ctx, in, req)
			if rerr != nil {
				return nil, rerr
			}
			if browserHandle {
				if dr := resp.GetDeniedResponse(); dr != nil {
					dr.Headers = append(dr.Headers, toEnvoyHeaders(clearHandleHeaders(state.sessionStore))...)
				}
			}
			return resp, nil
		case err != nil:
			// Preserve cookie on temporary outage or containment.
			return mkDeniedCheckResponse(http.StatusServiceUnavailable, nil, "session state unavailable"), nil
		}
		if view != nil {
			s = view.Session
			sessionDeadline := view.Deadline
			if state.userInfo != nil && state.userInfo.options.SupportsUserRefresh() && state.userInfo.usesUserInfo(req.Policy) && view.Session.GetOauthToken() != nil {
				if checked := view.Session.GetUserInfoCheckedAt(); checked != nil {
					userInfoDeadline = checked.AsTime().UTC().Add(userInfoMaxAge)
					if sessionDeadline.IsZero() || userInfoDeadline.Before(sessionDeadline) {
						sessionDeadline = userInfoDeadline
					}
				}
			}
			ctx = storage.WithQuerier(ctx, &evaluator.SnapshotQuerier{
				Session:         view.Session,
				User:            view.User,
				SessionDeadline: sessionDeadline,
				Devices:         a.devices,
				Records:         a.records,
			})
		} else if serviceAccount != nil {
			s = serviceAccount
			var saDeadline time.Time
			if serviceAccount.GetExpiresAt() != nil {
				saDeadline = serviceAccount.GetExpiresAt().AsTime().UTC()
			}
			ctx = storage.WithQuerier(ctx, &evaluator.SnapshotQuerier{
				ServiceAccount:  serviceAccount,
				SessionDeadline: saDeadline,
				Devices:         a.devices,
				Records:         a.records,
			})
		}
	}
	if !cfg.Options.LegacyDataBrokerDisabled() && s == nil {
		s, err = a.loadSession(ctx, hreq, req)
		if errors.Is(err, sessions.ErrInvalidSession) {
			// ENG-2172: if this is an invalid session, don't evaluate policy, return forbidden
			return a.deniedResponse(ctx, in, int32(http.StatusForbidden), http.StatusText(http.StatusForbidden), nil)
		} else if err != nil {
			return nil, fmt.Errorf("error loading session: %w", err)
		}
		if sess, ok := s.(*session.Session); ok {
			err := state.userInfo.ensureFresh(ctx, sess, req.Policy)
			if errors.Is(err, errSessionEnded) {
				s = nil
			} else if err != nil {
				return nil, fmt.Errorf("error confirming user info: %w", err)
			}
		}
		if sess, ok := s.(*session.Session); ok && sess != nil && a.revocations != nil {
			if rerr := a.revocations.Check(sess.GetId(), sess.GetUserId(), sess.GetIdToken().GetIssuer(), sess.GetIDPSessionID(), sess.GetIssuedAt().AsTime()); rerr != nil {
				if errors.Is(rerr, statecas.ErrSessionRevoked) {
					return a.deniedResponse(ctx, in, http.StatusForbidden, http.StatusText(http.StatusForbidden), clearHandleHeaders(state.sessionStore))
				}
				return mkDeniedCheckResponse(http.StatusServiceUnavailable, nil, "revocation status unavailable"), nil
			}
		}
	}

	if s != nil {
		req.Session.ID = s.GetId()
		req.Session.UserID = s.GetUserId()
	}

	res, err := state.evaluator.Evaluate(ctx, req)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Str("request-id", requestID).Msg("error during OPA evaluation")
		if errors.Is(err, authzstore.ErrFailClosedLookup) {
			return mkDeniedCheckResponse(http.StatusServiceUnavailable, nil, "required policy data unavailable"), nil
		}
		return nil, err
	}

	// if show error details is enabled, attach the policy evaluation traces
	if req.Policy != nil && req.Policy.ShowErrorDetails {
		ctx = contextutil.WithPolicyEvaluationTraces(ctx, res.Traces)
	}

	resp, err := a.handleResult(ctx, in, req, res)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Str("request-id", requestID).Msg("grpc check ext_authz_error")
	}
	if err == nil && resp.GetOkResponse() != nil {
		cur := a.state.Load()
		if (cur != state && (cur == nil || cur.cfgChecksum != state.cfgChecksum)) ||
			(view != nil && !a.sessions.Current(ctx, view)) ||
			(!userInfoDeadline.IsZero() && !time.Now().Before(userInfoDeadline)) {
			return nil, errViewChanged
		}
		if sess, ok := s.(*session.Session); ok && sess != nil && a.revocations != nil {
			if rerr := a.revocations.Check(sess.Id, sess.UserId, sess.GetIdToken().GetIssuer(), sess.GetIDPSessionID(), sess.GetIssuedAt().AsTime()); rerr != nil {
				if errors.Is(rerr, statecas.ErrSessionRevoked) {
					return mkDeniedCheckResponse(http.StatusForbidden, clearHandleHeaders(state.sessionStore), "session revoked"), nil
				}
				return mkDeniedCheckResponse(http.StatusServiceUnavailable, nil, "revocation status unavailable"), nil
			}
		}
	}
	a.logAuthorizeCheck(ctx, zerolog.InfoLevel, req, res, s)
	return resp, err
}

func (a *Authorize) loadStateCASServiceAccount(ctx context.Context, handle *session.Handle) (*user.ServiceAccount, error) {
	if a.stateStore == nil {
		return nil, statecas.ErrNotFound
	}
	saCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	sa, _, err := (&statecas.ServiceAccountStore{Store: a.stateStore}).Get(saCtx, handle.Id)
	cancel()
	if err != nil {
		return nil, err
	}
	if (handle.UserId != "" && sa.GetUserId() != handle.UserId) || sa.Validate() != nil {
		return nil, statecas.ErrSessionRevoked
	}
	if a.revocations != nil {
		if rerr := a.revocations.CheckServiceAccount(sa.GetId(), sa.GetUserId(), sa.GetIssuedAt().AsTime()); rerr != nil {
			return nil, rerr
		}
	}
	return sa, nil
}

func (a *Authorize) loadSession(
	ctx context.Context,
	hreq *http.Request,
	req *evaluator.Request,
) (s sessionOrServiceAccount, err error) {
	requestID := requestid.FromHTTPHeader(hreq.Header)

	s, err = a.maybeGetSessionFromRequest(ctx, hreq, req)
	if err == nil {
		return s, nil
	} else if !errors.Is(err, sessions.ErrNoSessionFound) {
		log.Ctx(ctx).Info().
			Str("request-id", requestID).
			Err(err).
			Msg("error creating session from incoming request")
		return nil, err
	}

	h, hErr := a.requestState(ctx).sessionStore.ReadSessionHandleAndCheckIDP(hreq)
	if h == nil {
		log.Ctx(ctx).Debug().
			Str("request-id", requestID).
			AnErr("handle-error", hErr).
			Msg("no session handle from request")
		return nil, nil
	}

	log.Ctx(ctx).Debug().
		Str("request-id", requestID).
		Str("handle-id", h.Id).
		Str("handle-idp-id", h.IdentityProviderId).
		Uint64("handle-record-version", h.GetDatabrokerRecordVersion()).
		Msg("decoded session handle from request")

	s, err = a.getDataBrokerSessionOrServiceAccount(ctx, h.Id, h.GetDatabrokerRecordVersion())
	if status.Code(err) == codes.Unavailable {
		log.Ctx(ctx).Debug().Str("request-id", requestID).Err(err).Msg("temporary error checking authorization: data broker unavailable")
		return nil, err
	} else if err != nil {
		log.Ctx(ctx).Info().Err(err).Str("request-id", requestID).Msg("clearing session due to missing or invalid session or service account")
		return nil, nil
	}

	return s, nil
}

var oidcBridgeEndpoints = []string{
	endpoints.PathOIDCAuth,
	endpoints.PathOIDCToken,
	endpoints.PathOIDCJWKS,
	endpoints.PathOIDCUserInfo,
}

func (a *Authorize) maybeGetSessionFromRequest(
	ctx context.Context,
	hreq *http.Request,
	req *evaluator.Request,
) (*session.Session, error) {
	policy := req.Policy
	if a.requestState(ctx).cfg.Options.IsRuntimeFlagSet(config.RuntimeFlagMCP) {
		if policy.IsMCPServer() || strings.HasPrefix(hreq.URL.Path, mcp.DefaultPrefix) {
			s, err := a.getMCPSession(ctx, hreq)
			if err != nil {
				log.Ctx(ctx).Error().Err(err).Msg("error getting mcp session")
				return nil, err
			}
			return s, nil
		}
	}

	// this is a request sent to Pomerium's OIDC bridge endpoints
	if req.IsInternal && slices.Contains(oidcBridgeEndpoints, hreq.URL.Path) {
		return nil, sessions.ErrNoSessionFound
	}

	// attempt to create a session from an incoming idP token
	return a.requestState(ctx).idpTokenSessionCreator.
		CreateSession(ctx, a.requestState(ctx).cfg, policy, hreq)
}

func (a *Authorize) getMCPSession(
	ctx context.Context,
	hreq *http.Request,
) (*session.Session, error) {
	auth := hreq.Header.Get(httputil.HeaderAuthorization)
	if auth == "" {
		return nil, fmt.Errorf("no authorization header was provided: %w", sessions.ErrNoSessionFound)
	}

	accessToken, ok := httputil.BearerToken(auth)
	if !ok {
		return nil, fmt.Errorf("authorization header does not use the Bearer scheme: %w", sessions.ErrNoSessionFound)
	}
	sessionID, sessionRecordVersion, err := a.requestState(ctx).mcp.GetSessionAndVersionFromAccessToken(accessToken)
	if err != nil {
		return nil, fmt.Errorf("no session found for access token: %w: %w", err, sessions.ErrNoSessionFound)
	}

	// Read the session with the record version captured when the token was
	// issued. This gives read-your-writes: if the synced-data cache is behind
	// that version (e.g. a session just written on another databroker node), the
	// querier falls through to an authoritative databroker read instead of
	// reporting the session as missing and denying with a 401.
	record, err := storage.GetDataBrokerRecord(ctx, grpcutil.GetTypeURL(new(session.Session)), sessionID, sessionRecordVersion)
	if storage.IsNotFound(err) {
		return nil, fmt.Errorf("session databroker record not found: %w", sessions.ErrNoSessionFound)
	}

	msg, err := record.GetData().UnmarshalNew()
	if err != nil {
		return nil, fmt.Errorf("error unmarshalling session: %w: %w", err, sessions.ErrNoSessionFound)
	}

	s, ok := msg.(*session.Session)
	if !ok {
		return nil, fmt.Errorf("unexpected session type: %T: %w", msg, sessions.ErrNoSessionFound)
	}

	return s, nil
}

var (
	// errMCPRequestBodyTooLarge indicates that an MCP request body exceeds the
	// route's max_request_bytes.
	errMCPRequestBodyTooLarge = errors.New("MCP request body too large")
	// errMCPInvalidRequest indicates an MCP request that authorization cannot
	// be evaluated against.
	errMCPInvalidRequest = errors.New("invalid MCP request")
)

// rejectMCPRequest denies an MCP request that cannot be authorized. The client
// has not been authenticated, so it is told the cause only if the route shows
// error details; the cause is always logged.
func (a *Authorize) rejectMCPRequest(
	ctx context.Context,
	in *envoy_service_auth_v3.CheckRequest,
	req *evaluator.Request,
	err error,
) (*envoy_service_auth_v3.CheckResponse, error) {
	headers := make(http.Header)
	mcp.SetCORSHeaders(headers)

	code := http.StatusBadRequest
	switch {
	case errors.Is(err, errMCPRequestBodyTooLarge):
		code = http.StatusRequestEntityTooLarge
	case errors.Is(err, evaluator.ErrUnsupportedContentEncoding):
		code = http.StatusUnsupportedMediaType
		headers.Set("Accept-Encoding", "identity")
	case errors.Is(err, evaluator.ErrMCPMethodNotAllowed):
		code = http.StatusMethodNotAllowed
		headers.Set("Allow", mcp.AllowedMethods)
	}
	reason := http.StatusText(code)
	if req.Policy.ShowErrorDetails {
		reason = err.Error()
	}

	ctx = log.WithContext(ctx, func(c zerolog.Context) zerolog.Context { return c.Err(err) })
	a.logAuthorizeCheck(ctx, zerolog.InfoLevel, req, nil, nil)

	return a.deniedResponse(ctx, in, int32(code), reason, headers)
}

// getEvaluatorRequestFromCheckRequest returns the evaluator request for a check
// request. For an MCP request that authorization cannot be evaluated against,
// it returns the request along with an errMCPRequestBodyTooLarge or
// errMCPInvalidRequest error.
//
// The body of a request to an MCP server route is inspected whether or not the
// mcp runtime flag is set: Envoy buffers and forwards it for such routes
// regardless of the flag, so skipping inspection would let mcp_tool rules in
// the route's policy fail open.
func (a *Authorize) getEvaluatorRequestFromCheckRequest(
	ctx context.Context,
	in *envoy_service_auth_v3.CheckRequest,
) (*evaluator.Request, error) {
	attrs := in.GetAttributes()
	req := &evaluator.Request{
		IsInternal:         envoyconfig.ExtAuthzContextExtensionsIsInternal(attrs.GetContextExtensions()),
		IsConsole:          envoyconfig.ExtAuthzContextExtensionsIsConsoleRoute(attrs.GetContextExtensions()),
		HTTP:               evaluator.RequestHTTPFromCheckRequest(ctx, in),
		EnvoyRouteChecksum: envoyconfig.ExtAuthzContextExtensionsRouteChecksum(attrs.GetContextExtensions()),
		EnvoyRouteID:       envoyconfig.ExtAuthzContextExtensionsRouteID(attrs.GetContextExtensions()),
	}
	req.Policy = a.getMatchingPolicy(ctx, req.EnvoyRouteID)

	if req.Policy.IsMCPServer() {
		// Envoy buffers one byte past max_request_bytes, so a longer body is
		// an oversized one it truncated.
		body := in.GetAttributes().GetRequest().GetHttp().GetBody()
		if uint64(len(body)) > uint64(req.Policy.MCP.Server.GetMaxRequestBytes()) {
			return req, errMCPRequestBodyTooLarge
		}

		var err error
		req.MCP, err = evaluator.RequestMCPFromCheckRequest(in)
		if err != nil {
			return req, fmt.Errorf("%w: %w", errMCPInvalidRequest, err)
		}
	}

	return req, nil
}

func (a *Authorize) getMatchingPolicy(ctx context.Context, routeID string) *config.Policy {
	options := a.requestState(ctx).cfg.Options

	for p := range options.GetAllPolicies() {
		id, _ := p.RouteID()
		if id == routeID {
			return p
		}
	}

	return nil
}

func (a *Authorize) withQuerierForCheckRequest(ctx context.Context) context.Context {
	state := a.requestState(ctx)
	if state.cfg != nil && state.cfg.Options.LegacyDataBrokerDisabled() {
		return storage.WithQuerier(ctx, &evaluator.SnapshotQuerier{
			Devices: a.devices,
			Records: a.records,
		})
	}
	q := storage.NewQuerier(state.dataBrokerClient)
	q = storage.NewCachingQuerier(q, storage.GlobalCache)
	// if sync queriers are enabled, use those
	if len(state.syncQueriers) > 0 {
		m := map[string]storage.Querier{}
		for recordType, sq := range state.syncQueriers {
			m[recordType] = storage.NewFallbackQuerier(sq, q)
		}
		q = storage.NewTypedQuerier(q, m)
	}
	return storage.WithQuerier(ctx, q)
}

func getHTTPRequestFromCheckRequest(req *envoy_service_auth_v3.CheckRequest) *http.Request {
	hattrs := req.GetAttributes().GetRequest().GetHttp()
	u := checkrequest.GetURL(req)
	hreq := &http.Request{
		Method:     hattrs.GetMethod(),
		URL:        &u,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(hattrs.GetBody())),
		Host:       hattrs.GetHost(),
		RequestURI: hattrs.GetPath(),
	}
	for k, v := range getCheckRequestHeaders(req) {
		hreq.Header.Set(k, v)
	}
	return hreq
}

func getCheckRequestHeaders(req *envoy_service_auth_v3.CheckRequest) map[string]string {
	hdrs := make(map[string]string)
	ch := req.GetAttributes().GetRequest().GetHttp().GetHeaders()
	for k, v := range ch {
		hdrs[httputil.CanonicalHeaderKey(k)] = v
	}
	return hdrs
}

func updateSpanWithMCPInfo(span oteltrace.Span, mcp evaluator.RequestMCP) {
	if mcp.Method == "" {
		return
	}
	span.SetAttributes(attribute.String("mcp.method", mcp.Method))
	if tc := mcp.ToolCall; tc != nil {
		span.SetAttributes(attribute.String("mcp.tool", tc.Name))
	}
}

// hasCookieAndBearer reports whether the request carries BOTH a Pomerium
// session cookie AND an Authorization: Bearer header. The two are mutually
// exclusive trust contexts (browser vs M2M).
func hasCookieAndBearer(r *http.Request, cookieName string) bool {
	if cookieName == "" {
		return false
	}
	// Check the (cheap) Authorization header before parsing cookies: the
	// common authenticated browser case carries a cookie but no bearer, so
	// short-circuiting here skips cookie parsing on the hot path.
	if _, ok := httputil.BearerToken(r.Header.Get(httputil.HeaderAuthorization)); !ok {
		return false
	}
	_, err := r.Cookie(cookieName)
	return err == nil
}
