package authenticate

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/urlutil"
)

const oidcBackchannelLogoutEvent = "http://schemas.openid.net/event/backchannel-logout"

// BackchannelLogout implements OpenID Connect Back-Channel Logout 1.0
// (POST /.pomerium/backchannel_logout) backed by statecas.RevocationList.
//
// It verifies the logout_token cryptographically through the configured
// identity.Authenticator, validates the required OIDC BCL claims (iss, events,
// absence of nonce, and at least one of sid or sub), and publishes an
// issuer-scoped IdP-session revocation (when sid is present) or user-wide
// cutoff revocation (when only sub is present).
func (a *Authenticate) BackchannelLogout(w http.ResponseWriter, r *http.Request) error {
	ctx, span := a.tracer.Start(r.Context(), "authenticate.BackchannelLogout")
	defer span.End()

	if a.cfg.revocations == nil {
		return httputil.NewError(http.StatusNotImplemented, errors.New("state revocation store not configured"))
	}

	if err := r.ParseForm(); err != nil {
		return httputil.NewError(http.StatusBadRequest, fmt.Errorf("invalid form body: %w", err))
	}
	logoutToken := r.PostFormValue("logout_token")
	if logoutToken == "" {
		return httputil.NewError(http.StatusBadRequest, errors.New("missing logout_token"))
	}

	options := a.options.Load()
	idpID := r.FormValue(urlutil.QueryIdentityProviderID)
	authenticator, err := a.cfg.getIdentityProvider(a.backgroundCtx, a.tracerProvider, options, idpID)
	if err != nil {
		return httputil.NewError(http.StatusBadRequest, fmt.Errorf("identity provider unavailable: %w", err))
	}

	claims, err := authenticator.VerifyIdentityToken(ctx, logoutToken)
	if err != nil {
		return httputil.NewError(http.StatusBadRequest, fmt.Errorf("invalid logout_token: %w", err))
	}

	if _, hasNonce := claims["nonce"]; hasNonce {
		return httputil.NewError(http.StatusBadRequest, errors.New("logout_token must not contain nonce"))
	}

	events, ok := claims["events"].(map[string]any)
	if !ok {
		return httputil.NewError(http.StatusBadRequest, errors.New("logout_token missing events claim"))
	}
	if _, hasEvent := events[oidcBackchannelLogoutEvent]; !hasEvent {
		return httputil.NewError(http.StatusBadRequest, errors.New("logout_token missing backchannel-logout event"))
	}

	iss, _ := claims["iss"].(string)
	if iss == "" {
		return httputil.NewError(http.StatusBadRequest, errors.New("logout_token missing iss claim"))
	}
	sid, _ := claims["sid"].(string)
	sub, _ := claims["sub"].(string)
	if sid == "" && sub == "" {
		return httputil.NewError(http.StatusBadRequest, errors.New("logout_token must contain sid or sub"))
	}

	ttl := options.CookieExpire
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	cutoff := time.Now().UTC()

	if sid != "" {
		if err := a.cfg.revocations.RevokeIDPSessionBefore(ctx, iss, sid, cutoff, "oidc backchannel_logout", ttl); err != nil {
			return httputil.NewError(http.StatusInternalServerError, fmt.Errorf("failed to record idp session revocation: %w", err))
		}
	} else {
		if err := a.cfg.revocations.RevokeUserBefore(ctx, sub, cutoff, "oidc backchannel_logout", ttl); err != nil {
			return httputil.NewError(http.StatusInternalServerError, fmt.Errorf("failed to record user revocation: %w", err))
		}
	}

	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	return nil
}
