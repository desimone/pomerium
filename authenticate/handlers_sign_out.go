package authenticate

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/pomerium/pomerium/internal/handlers"
	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/urlutil"
	"github.com/pomerium/pomerium/pkg/endpoints"
	"github.com/pomerium/pomerium/pkg/identity"
	"github.com/pomerium/pomerium/pkg/identity/manager"
	"github.com/pomerium/pomerium/pkg/identity/oidc"
	"github.com/pomerium/pomerium/pkg/identity/oidc/hosted"
)

// SignOut signs the user out and attempts to revoke the user's identity session
// Handles both GET and POST.
func (a *Authenticate) SignOut(w http.ResponseWriter, r *http.Request) error {
	// check for an HMAC'd URL. If none is found, show a confirmation page,
	// except if we are using the hosted-authenticate OIDC flow (in which
	// case the hosted-authenticate service will show its own prompt).
	isHostedAuthenticateOIDC := a.options.Load().Provider == hosted.Name
	err := a.state.Load().flow.VerifyAuthenticateSignature(r)
	if err != nil && !isHostedAuthenticateOIDC {
		authenticateURL, err := a.options.Load().GetAuthenticateURL()
		if err != nil {
			return err
		}

		handlers.SignOutConfirm(handlers.SignOutConfirmData{
			URL:             urlutil.SignOutURL(r, authenticateURL, a.state.Load().sharedKey),
			BrandingOptions: a.options.Load().BrandingOptions,
		}).ServeHTTP(w, r)
		return nil
	}

	// otherwise actually do the sign out
	return a.signOutAndRedirect(w, r)
}

func (a *Authenticate) signOutAndRedirect(w http.ResponseWriter, r *http.Request) error {
	ctx, span := a.tracer.Start(r.Context(), "authenticate.SignOut")
	defer span.End()

	options := a.options.Load()
	idpID := a.getIdentityProviderIDForRequest(r)

	authenticator, err := a.cfg.getIdentityProvider(a.backgroundCtx, a.tracerProvider, options, idpID)
	if err != nil {
		return err
	}

	rawIDToken, err := a.revokeSession(ctx, w, r, authenticator)
	if err != nil {
		return httputil.NewError(http.StatusServiceUnavailable, err)
	}

	authenticateURL, err := options.GetAuthenticateURL()
	if err != nil {
		return fmt.Errorf("error getting authenticate url: %w", err)
	}

	signOutRedirectURL, err := options.GetSignOutRedirectURL()
	if err != nil {
		return err
	}

	var signOutURL string
	if uri := r.FormValue(urlutil.QueryRedirectURI); uri != "" {
		signOutURL = uri
	} else if signOutRedirectURL != nil {
		signOutURL = signOutRedirectURL.String()
	}

	authenticateSignedOutURL := authenticateURL.ResolveReference(&url.URL{
		Path: endpoints.PathPomeriumSignedOut,
	}).String()

	if err := authenticator.SignOut(w, r, rawIDToken, authenticateSignedOutURL, signOutURL); err == nil {
		return nil
	} else if !errors.Is(err, oidc.ErrSignoutNotImplemented) {
		log.Ctx(r.Context()).Error().Err(err).Msg("authenticate: failed to get sign out url for authenticator")
	}

	// if the authenticator failed to sign out, and no sign out url is defined, just go to the signed out page
	if signOutURL == "" {
		signOutURL = authenticateSignedOutURL
	}

	httputil.Redirect(w, r, signOutURL, http.StatusFound)
	return nil
}

// Revoke the authoritative session before completing upstream sign-out.
func (a *Authenticate) revokeSession(ctx context.Context, w http.ResponseWriter, r *http.Request, authenticator identity.Authenticator) (string, error) {
	state := a.state.Load()
	options := a.options.Load()

	// clear the user's local session no matter what
	defer state.sessionHandleWriter.ClearSessionHandle(w)

	var raw string
	h, _ := a.getSessionHandleFromRequest(r)

	if a.cfg.revocations != nil && h != nil {
		ttl := options.CookieExpire
		if ttl <= 0 {
			ttl = 24 * time.Hour
		}
		if a.cfg.sessions != nil {
			revoked, err := a.cfg.sessions.Revoke(ctx, h)
			if err != nil {
				return "", err
			}
			if revoked != nil {
				raw = revoked.GetIdToken().GetRaw()
				if revoked.OauthToken != nil {
					if err := authenticator.Revoke(ctx, manager.FromOAuthToken(revoked.OauthToken)); err != nil {
						log.Ctx(ctx).Error().Err(err).Msg("authenticate: upstream token revocation failed")
					}
				}
			}
		} else if h.Id != "" {
			if rerr := a.cfg.revocations.RevokeSession(ctx, h.Id, "authenticate sign_out", ttl); rerr != nil {
				log.Ctx(ctx).Error().Err(rerr).Str("session-id", h.Id).Msg("authenticate: failed to record session revocation")
			}
		}
		if r.FormValue("revoke_all_user_sessions") == "true" && h.UserId != "" {
			if rerr := a.cfg.revocations.RevokeUserBefore(ctx, h.UserId, time.Now().UTC(), "authenticate user sign_out", ttl); rerr != nil {
				return "", rerr
			}
		}
	}

	if a.cfg.sessions != nil {
		return raw, nil
	}
	return state.flow.RevokeSession(ctx, r, authenticator, h), nil
}
