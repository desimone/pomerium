package mcp

import (
	"context"
	"crypto/cipher"
	"fmt"
	"net/http"
	"path"
	"time"

	"github.com/gorilla/mux"
	"github.com/rs/cors"
	"golang.org/x/sync/singleflight"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/endpoints"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/identity"
	"github.com/pomerium/pomerium/pkg/identity/manager"
)

const (
	WellKnownAuthorizationServerEndpoint = "/.well-known/oauth-authorization-server"
	WellKnownProtectedResourceEndpoint   = "/.well-known/oauth-protected-resource"

	DefaultPrefix = endpoints.PathPomeriumMCP

	authorizationEndpoint = "/authorize"
	registerEndpoint      = "/register"
	revocationEndpoint    = "/revoke"
	tokenEndpoint         = "/token"
	listRoutesEndpoint    = "/routes"
	connectEndpoint       = "/connect"
	disconnectEndpoint    = "/routes/disconnect"
	refreshRoutesEndpoint = "/routes/refresh"

	// clientOAuthCallbackEndpoint is used when Pomerium acts as an OAuth 2.1 client
	// to remote MCP servers' authorization servers (upstream OAuth proxy mode).
	clientOAuthCallbackEndpoint = "/client/oauth/callback"
)

// AuthenticatorGetter is a function that returns an authenticator for the given IdP ID.
type AuthenticatorGetter func(ctx context.Context, idpID string) (identity.Authenticator, error)

type Handler struct {
	prefix  string
	storage HandlerStorage
	cipher  cipher.AEAD
	hosts   *HostInfo
	// singleFlight deduplicates concurrent auxiliary operations keyed by a namespace
	// prefix: "dcr:" for dynamic client registrations, "mcp:" for upstream token refreshes.
	singleFlight          singleflight.Group
	clientMetadataFetcher *ClientMetadataFetcher
	getAuthenticator      AuthenticatorGetter
	sessionExpiry         time.Duration
	// httpClient is used for upstream discovery, client registration and token requests.
	httpClient              *http.Client
	asMetadataDomainMatcher *DomainMatcher
	dcrEnabled              bool

	stateStore   statecas.Store
	revocations  *statecas.RevocationList
	replicaID    string
	sessions     *statecas.SessionCache
	stateStorage *StateCASStorage
	grantCoord   *mcpGrantCoordinator
	now          func() time.Time
}

func (h *Handler) nowTime() time.Time {
	if h != nil && h.now != nil {
		return h.now()
	}
	return time.Now()
}

// HandlerOption is a functional option for configuring a Handler.
type HandlerOption func(*Handler)

// WithClientMetadataFetcher sets the client metadata fetcher.
// This is primarily useful for testing.
func WithClientMetadataFetcher(fetcher *ClientMetadataFetcher) HandlerOption {
	return func(h *Handler) {
		h.clientMetadataFetcher = fetcher
	}
}

// WithAuthenticatorGetter sets the authenticator getter function.
// This is used to refresh upstream OAuth tokens when recreating sessions.
func WithAuthenticatorGetter(getter AuthenticatorGetter) HandlerOption {
	return func(h *Handler) {
		h.getAuthenticator = getter
	}
}

// WithSessionExpiry sets the session expiry duration.
// This overrides the default from config.Options.CookieExpire.
func WithSessionExpiry(d time.Duration) HandlerOption {
	return func(h *Handler) {
		h.sessionExpiry = d
	}
}

// WithGrantStore wires statecas.Store, RevocationList, and SessionCache into
// the MCP handler so downstream auth requests, consent, refresh token families,
// and upstream delegated grants all run through statecas with zero DataBroker calls.
func WithGrantStore(store statecas.Store, revocations *statecas.RevocationList, replicaID string, sessions *statecas.SessionCache) HandlerOption {
	return func(h *Handler) {
		if store != nil {
			h.stateStore = store
			h.revocations = revocations
			h.replicaID = replicaID
			h.sessions = sessions
			h.stateStorage = NewStateCASStorage(store, revocations, replicaID, sessions, h.httpClient)
			h.storage = h.stateStorage
			h.grantCoord = h.stateStorage.GrantCoordinator()
		}
	}
}

func (h *Handler) newSessionRefresher() *manager.SessionRefresher {
	if h.stateStore == nil || h.getAuthenticator == nil {
		return nil
	}
	return manager.NewSessionRefresher(
		h.stateStore,
		h.replicaID,
		h.revocations,
		manager.WithGetAuthenticator(h.getAuthenticator),
		manager.WithNow(h.nowTime),
	)
}

// SetClientMetadataFetcher replaces the client metadata fetcher.
// This is exposed for testing purposes only.
func (h *Handler) SetClientMetadataFetcher(fetcher *ClientMetadataFetcher) {
	h.clientMetadataFetcher = fetcher
}

// New creates a Handler. httpClient is used for requests to upstream servers,
// and for client metadata fetches when InsecureSkipMCPMetadataSSRFCheck is set.
func New(
	_ context.Context,
	prefix string,
	cfg *config.Config,
	client databroker.ClientGetter,
	httpClient *http.Client,
	opts ...HandlerOption,
) (*Handler, error) {
	cipher, err := getCipher(cfg)
	if err != nil {
		return nil, fmt.Errorf("get cipher: %w", err)
	}

	// Create domain matcher from config for client ID metadata URL validation
	domainMatcher := NewDomainMatcher(cfg.Options.MCPAllowedClientIDDomains)

	// Use the SSRF-safe client by default; skip for testing environments
	// where test servers run on localhost.
	var cimdHTTPClient *http.Client
	if cfg.Options.InsecureSkipMCPMetadataSSRFCheck {
		cimdHTTPClient = httpClient
	} else {
		cimdHTTPClient = ssrfSafeClient()
	}

	asDomainMatcher := NewDomainMatcher(cfg.Options.GetMCPAllowedAsMetadataDomains())

	h := &Handler{
		prefix:                  prefix,
		storage:                 NewStorage(client),
		cipher:                  cipher,
		hosts:                   NewHostInfo(cfg),
		clientMetadataFetcher:   NewClientMetadataFetcher(cimdHTTPClient, domainMatcher),
		sessionExpiry:           cfg.Options.CookieExpire,
		httpClient:              httpClient,
		asMetadataDomainMatcher: asDomainMatcher,
		dcrEnabled: cfg.Options.IsRuntimeFlagSet(
			config.RuntimeFlagMCPDynamicClientRegistration,
		),
	}

	for _, opt := range opts {
		opt(h)
	}

	return h, nil
}

// HandlerFunc returns a http.HandlerFunc that handles the mcp endpoints.
func (h *Handler) HandlerFunc() http.HandlerFunc {
	r := mux.NewRouter()
	// CORS for OAuth endpoints (token, registration, etc.).
	// "authorization" is needed because the token endpoint supports
	// client_secret_basic authentication (RFC 6749 §2.3.1, OAuth 2.1 §3.2).
	r.Use(cors.New(cors.Options{
		AllowedMethods: []string{http.MethodGet, http.MethodPost, http.MethodOptions},
		AllowedOrigins: []string{"*"},
		AllowedHeaders: []string{"authorization", "content-type", "mcp-protocol-version"},
	}).Handler)
	r.Methods(http.MethodOptions).HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	r.Path(path.Join(h.prefix, registerEndpoint)).Methods(http.MethodPost).HandlerFunc(h.RegisterClient)
	r.Path(path.Join(h.prefix, authorizationEndpoint)).Methods(http.MethodGet).HandlerFunc(h.Authorize)
	r.Path(path.Join(h.prefix, authorizationEndpoint)).Methods(http.MethodPost).HandlerFunc(h.AuthorizeConsent)
	r.Path(path.Join(h.prefix, clientOAuthCallbackEndpoint)).Methods(http.MethodGet).HandlerFunc(h.ClientOAuthCallback)
	r.Path(path.Join(h.prefix, clientMetadataEndpoint)).Methods(http.MethodGet).HandlerFunc(h.ClientIDMetadata)
	tokenHandler := h.Token
	if h.stateStorage != nil {
		tokenHandler = h.tokenStateCAS
	}
	r.Path(path.Join(h.prefix, tokenEndpoint)).Methods(http.MethodPost).HandlerFunc(tokenHandler)
	r.Path(path.Join(h.prefix, listRoutesEndpoint)).Methods(http.MethodGet).HandlerFunc(h.ListRoutes)
	r.Path(path.Join(h.prefix, connectEndpoint)).Methods(http.MethodGet).HandlerFunc(h.ConnectGet)
	r.Path(path.Join(h.prefix, disconnectEndpoint)).Methods(http.MethodPost).HandlerFunc(h.DisconnectRoutes)
	r.Path(path.Join(h.prefix, refreshRoutesEndpoint)).Methods(http.MethodPost).HandlerFunc(h.RefreshRoutes)

	return r.ServeHTTP
}
