package e2e

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/volatiletech/null/v9"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/mcp"
	oauth21proto "github.com/pomerium/pomerium/internal/oauth21/gen"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/internal/testenv"
	"github.com/pomerium/pomerium/internal/testenv/scenarios"
	"github.com/pomerium/pomerium/internal/testenv/snippets"
	"github.com/pomerium/pomerium/internal/testenv/upstreams"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/user"
)

const (
	seededUpstreamToken = "seeded-upstream-access-token"
	seededRouteID       = "late-mcp-route"
	seededSAID          = "ext-proc-late-route-sa"
	seededSAUserID      = "late-route-user@example.com"
)

// TestExtProcUsesUpdatedConfigForLateMCPRoute verifies that the MCP ext_proc
// UpstreamAuthHandler picks up an MCP server route added after startup through
// a config file reload and injects the seeded upstream Bearer token.
func TestExtProcUsesUpdatedConfigForLateMCPRoute(t *testing.T) {
	env := testenv.New(t)

	env.Add(testenv.ModifierFunc(func(_ context.Context, cfg *config.Config) {
		if cfg.Options.RuntimeFlags == nil {
			cfg.Options.RuntimeFlags = make(config.RuntimeFlags)
		}
		cfg.Options.RuntimeFlags[config.RuntimeFlagMCP] = true
		cfg.Options.MCPAllowedClientIDDomains = []string{"*.localhost.pomerium.io"}
	}))

	env.Add(scenarios.NewIDP([]*scenarios.User{{Email: seededSAUserID}}))

	// Record the Authorization header the upstream actually receives. The
	// upstream returns 200 only when it sees the seeded Bearer token.
	var receivedAuth atomic.Pointer[string]
	listener := startBareUpstream(t, env.Host(), &receivedAuth)
	upstreamURL := "http://" + listener.Addr().String()

	env.Start()
	snippets.WaitStartupComplete(env)

	fromURL := env.SubdomainURL("mcp-late-route-test").Value()

	// Write a YAML config file with the late-added MCP route, parse it via
	// config.LoadOptionsFromConfig, and reload the running configuration.
	effectiveRouteID := reloadMCPRouteFromConfigFile(t, env, seededRouteID, fromURL, upstreamURL)

	ctx := env.Context()
	sa := &user.ServiceAccount{Id: seededSAID, UserId: seededSAUserID}
	require.NoError(t, env.PutServiceAccount(ctx, sa))

	saJWT, err := cryptutil.SignServiceAccount(
		env.SharedSecret(), sa.Id, sa.UserId, time.Now(), null.Time{},
	)
	require.NoError(t, err)

	upTok := &oauth21proto.UpstreamMCPToken{
		UserId:         sa.UserId,
		RouteId:        effectiveRouteID,
		UpstreamServer: upstreamURL,
		AccessToken:    seededUpstreamToken,
		TokenType:      "Bearer",
	}
	if dsn := env.StateStorageDSN(); dsn != "" {
		st, oerr := statecas.Open(ctx, dsn, statecas.OpenOptions{EncryptionKey: env.SharedSecret()})
		require.NoError(t, oerr)
		defer st.Close()
		rev := statecas.NewRevocationList(st, time.Second, time.Minute, true)
		_, serr := rev.SyncOnce(ctx)
		require.NoError(t, serr)
		sessCache, cerr := statecas.NewSessionCache(ctx, rev)
		require.NoError(t, cerr)
		mcpStore := mcp.NewStateCASStorage(st, rev, "testenv", sessCache, nil)
		require.NoError(t, mcpStore.PutUpstreamMCPToken(ctx, upTok))
	} else {
		dbClient := env.NewDataBrokerServiceClient()
		storage := mcp.NewStorage(databrokerpb.NewStaticClientGetter(dbClient))
		require.NoError(t, storage.PutUpstreamMCPToken(ctx, upTok))
	}

	httpClient := upstreams.NewHTTPClient(env.ServerCAs(), &upstreams.RequestOptions{})

	makeRequest := func() int {
		reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		req, err := newMCPRequest(reqCtx, fromURL)
		if err != nil {
			return 0
		}
		req.Header.Set("Authorization", "Bearer Pomerium-"+saJWT)
		resp, err := httpClient.Do(req)
		if err != nil {
			return 0
		}
		defer resp.Body.Close()
		return resp.StatusCode
	}

	var lastStatus int
	require.Eventuallyf(t, func() bool {
		lastStatus = makeRequest()
		return receivedAuth.Load() != nil
	}, 30*time.Second, 250*time.Millisecond,
		"late-delivered MCP route never reached the upstream (last status=%d); "+
			"likely xDS did not propagate the route or ext_authz blocked it", lastStatus)

	wantAuth := "Bearer " + seededUpstreamToken
	require.Eventuallyf(t, func() bool {
		lastStatus = makeRequest()
		p := receivedAuth.Load()
		return p != nil && *p == wantAuth
	}, 5*time.Second, 250*time.Millisecond,
		"upstream saw Authorization=%q (want %q), status=%d — "+
			"ext_proc did not inject the seeded upstream token",
		func() string {
			if p := receivedAuth.Load(); p != nil {
				return *p
			}
			return ""
		}(), wantAuth, lastStatus)

	assert.Equal(t, http.StatusOK, lastStatus,
		"request through Pomerium should succeed when upstream token is injected")
}

// startBareUpstream starts a minimal HTTP server on host:0 that writes the
// observed Authorization header through receivedAuth.
func startBareUpstream(t *testing.T, host string, receivedAuth *atomic.Pointer[string]) net.Listener {
	t.Helper()

	listener, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	require.NoError(t, err)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		receivedAuth.Store(&auth)
		if auth != "Bearer "+seededUpstreamToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	})
	return listener
}

func reloadMCPRouteFromConfigFile(t *testing.T, env testenv.Environment, routeID, fromURL, toURL string) string {
	t.Helper()

	cfgPath := filepath.Join(t.TempDir(), "late-mcp-route.yaml")
	yamlBody := fmt.Sprintf(`routes:
  - id: %q
    name: %q
    from: %q
    to: %q
    allow_any_authenticated_user: true
    mcp:
      server: {}
`, routeID, routeID, fromURL, toURL)
	require.NoError(t, os.WriteFile(cfgPath, []byte(yamlBody), 0o600))

	opts, err := config.LoadOptionsFromConfig(cfgPath)
	require.NoError(t, err)
	policies := slices.Collect(opts.GetAllPolicies())
	require.Len(t, policies, 1)

	latePolicy := *policies[0]
	env.ReloadConfig(testenv.ModifierFunc(func(_ context.Context, cfg *config.Config) {
		cfg.Options.Policies = append(cfg.Options.Policies, latePolicy)
	}))
	id, err := latePolicy.RouteID()
	require.NoError(t, err)
	return id
}
