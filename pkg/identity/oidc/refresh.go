package oidc

import (
	"context"
	"fmt"
	"net/http"

	"golang.org/x/oauth2"
)

// Refresh requests a new oauth2.Token based on an existing Token and the
// provided Config. The existing Token must contain a refresh token.
func Refresh(ctx context.Context, cfg *oauth2.Config, t *oauth2.Token) (*oauth2.Token, error) {
	if t == nil || t.RefreshToken == "" {
		return nil, ErrMissingRefreshToken
	}

	// AutoDetect retries failed exchanges with the same refresh token using a
	// second client authentication method. The first request may have already
	// consumed a rotating refresh token.
	oa := oauth2.Config{ClientID: cfg.ClientID, ClientSecret: cfg.ClientSecret, Endpoint: cfg.Endpoint}
	if oa.Endpoint.AuthStyle == oauth2.AuthStyleAutoDetect {
		oa.Endpoint.AuthStyle = oauth2.AuthStyleInHeader
		if oa.ClientSecret == "" {
			oa.Endpoint.AuthStyle = oauth2.AuthStyleInParams
		}
	}
	client, _ := ctx.Value(oauth2.HTTPClient).(*http.Client)
	if client == nil {
		client = http.DefaultClient
	}
	noRedirect := *client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	ctx = context.WithValue(ctx, oauth2.HTTPClient, &noRedirect)
	// Omit the access token to force an exchange even during the grace period.
	newToken, err := oa.TokenSource(ctx, &oauth2.Token{RefreshToken: t.RefreshToken}).Token()
	if err != nil {
		return nil, fmt.Errorf("identity/oidc: refresh failed: %w", err)
	}
	return newToken, nil
}
