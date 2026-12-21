package oidc_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/pomerium/pomerium/internal/urlutil"
	"github.com/pomerium/pomerium/pkg/identity/oauth"
	"github.com/pomerium/pomerium/pkg/identity/oidc"
)

// Only an answer about the user can end a session. An outage cannot.
func TestIsTemporaryError_Responses(t *testing.T) {
	const noConnection = 0
	for status, temporary := range map[int]bool{
		noConnection:                   true,
		http.StatusRequestTimeout:      true,
		http.StatusTooManyRequests:     true,
		http.StatusInternalServerError: true,
		http.StatusServiceUnavailable:  true,
		http.StatusBadRequest:          false,
		http.StatusUnauthorized:        false,
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			mux := http.NewServeMux()
			srv := httptest.NewServer(mux)
			defer srv.Close()
			mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{
					"issuer": srv.URL, "authorization_endpoint": srv.URL + "/auth", "jwks_uri": srv.URL + "/jwks",
					"token_endpoint": srv.URL + "/token", "userinfo_endpoint": srv.URL + "/userinfo",
				})
			})
			fail := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }
			mux.HandleFunc("/token", fail)
			mux.HandleFunc("/userinfo", fail)

			p, err := oidc.New(t.Context(), &oauth.Options{
				ProviderURL: srv.URL, ClientID: "id", ClientSecret: "secret",
				RedirectURL: urlutil.MustParseAndValidateURL("https://example.com/callback"),
			})
			require.NoError(t, err)
			_, err = p.GetProvider()
			require.NoError(t, err)
			if status == noConnection {
				srv.Close()
			}

			token := &oauth2.Token{AccessToken: "a", RefreshToken: "r", Expiry: time.Now().Add(-time.Hour)}
			_, err = p.Refresh(t.Context(), token, new(Claims))
			require.Error(t, err)
			assert.Equal(t, temporary, oidc.IsTemporaryError(err), "refresh: %v", err)

			token.Expiry = time.Now().Add(time.Hour)
			err = p.UpdateUserInfo(t.Context(), token, new(map[string]any))
			require.Error(t, err)
			assert.Equal(t, temporary, oidc.IsTemporaryError(err), "user info: %v", err)
		})
	}
}
