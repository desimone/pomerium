package mcp

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	oauth21proto "github.com/pomerium/pomerium/internal/oauth21/gen"
	"github.com/pomerium/pomerium/internal/statecas"
)

const defaultGrantRecordTTL = 30 * 24 * time.Hour

type mcpExchangeMetaKey struct{}

type mcpExchangeMeta struct {
	tokenEndpoint      string
	clientID           string
	configClientSecret string
	resourceParam      string
	upstreamServer     string
}

type mcpTokenExchanger struct {
	httpClient *http.Client
}

func postUpstreamRefreshToken(
	ctx context.Context,
	httpClient *http.Client,
	tokenEndpoint, clientID, configClientSecret, resourceParam, upstreamServer, refreshToken string,
) (*tokenExchangeResponse, error) {
	if resourceParam == "" {
		resourceParam = upstreamServer
	}
	data := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {clientID},
	}
	if configClientSecret != "" {
		data.Set("client_secret", configClientSecret)
	}
	if resourceParam != "" {
		data.Set("resource", resourceParam)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenEndpoint, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, fmt.Errorf("creating refresh request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return exchangeToken(httpClient, req)
}

func (e *mcpTokenExchanger) Exchange(ctx context.Context, _ statecas.GrantKey, refreshToken string) (*statecas.TokenExchangeResult, error) {
	meta, ok := ctx.Value(mcpExchangeMetaKey{}).(mcpExchangeMeta)
	if !ok || meta.tokenEndpoint == "" {
		return nil, &statecas.ExchangeError{
			Outcome: statecas.OutcomeNotSent,
			Err:     errors.New("missing token endpoint metadata for upstream refresh"),
		}
	}

	sentAt := time.Now().UTC()
	traceCtx, traceState := statecas.TrackHTTPRequestSent(ctx)
	resp, err := postUpstreamRefreshToken(
		traceCtx, e.httpClient,
		meta.tokenEndpoint, meta.clientID, meta.configClientSecret,
		meta.resourceParam, meta.upstreamServer, refreshToken,
	)
	if err != nil {
		var statusCode int
		var retryAfter time.Duration
		if tokenErr, ok := errors.AsType[*tokenEndpointError](err); ok {
			statusCode = tokenErr.StatusCode
			retryAfter = tokenErr.RetryAfter
		}
		return nil, statecas.ClassifyTokenExchangeError(statusCode, traceState, retryAfter, err)
	}

	nextRT := resp.RefreshToken
	if nextRT == "" {
		nextRT = refreshToken
	}
	expiresAt := statecas.EffectiveTokenExpiry(sentAt, time.Duration(resp.ExpiresIn)*time.Second, resp.AccessToken)
	return &statecas.TokenExchangeResult{
		AccessToken:  resp.AccessToken,
		RefreshToken: nextRT,
		ExpiresIn:    expiresAt.Sub(sentAt),
		ExpiresAt:    expiresAt,
	}, nil
}

// mcpGrantCoordinator coordinates per-user upstream MCP OAuth grants through
// statecas.GrantOwner for ext_proc (GetUpstreamToken), portal refresh
// (RefreshRoutes), connect (ConnectGet), authorize (Authorize), route listing
// (InspectActiveToken), and disconnect (Disconnect).
type mcpGrantCoordinator struct {
	owner *statecas.GrantOwner
}

func newMCPGrantCoordinator(store statecas.Store, revocations *statecas.RevocationList, replicaID string, httpClient *http.Client) *mcpGrantCoordinator {
	if replicaID == "" {
		replicaID = "mcp-replica"
	}
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	owner := statecas.NewGrantOwner(replicaID, store, &mcpTokenExchanger{httpClient: httpClient})
	owner.Revocations = revocations
	owner.RefreshMargin = time.Minute
	return &mcpGrantCoordinator{owner: owner}
}

func grantKeyForToken(userID, routeID, upstreamServer string) statecas.GrantKey {
	return statecas.GrantKey{
		ViewerID:     userID,
		Upstream:     upstreamServer,
		AuthzContext: routeID,
	}
}

func grantRecordToProto(userID, routeID, upstreamServer string, rec statecas.GrantRecord) *oauth21proto.UpstreamMCPToken {
	return &oauth21proto.UpstreamMCPToken{
		UserId:                    userID,
		RouteId:                   routeID,
		UpstreamServer:            upstreamServer,
		AccessToken:               rec.AccessToken,
		RefreshToken:              rec.RefreshToken,
		TokenType:                 rec.TokenType,
		IssuedAt:                  timestamppb.New(rec.IssuedAt),
		ExpiresAt:                 timestamppb.New(rec.ExpiresAt),
		Scopes:                    append([]string(nil), rec.Scopes...),
		ClientId:                  rec.ClientID,
		AuthorizationServerIssuer: rec.Issuer,
		TokenEndpoint:             rec.TokenEndpoint,
		ResourceParam:             rec.ResourceParam,
	}
}

// Supersede records a fresh per-user upstream OAuth grant from an interactive
// OAuth callback. Upstream MCP connections are keyed per user (matching
// upstream Core) so a single browser session sign-out does not disconnect them.
func (c *mcpGrantCoordinator) Supersede(ctx context.Context, token *oauth21proto.UpstreamMCPToken) error {
	if c == nil {
		return errors.New("mcp: grant authority not configured")
	}
	if token == nil {
		return nil
	}
	exp := time.Now().UTC().Add(time.Hour)
	if token.ExpiresAt != nil {
		exp = token.ExpiresAt.AsTime().UTC()
	}
	if jwtExp := statecas.JWTExpiry(token.AccessToken); !jwtExp.IsZero() && jwtExp.Before(exp) {
		exp = jwtExp
	}
	gk := grantKeyForToken(token.UserId, token.RouteId, token.UpstreamServer)
	meta := statecas.GrantMetadata{
		Issuer:        token.AuthorizationServerIssuer,
		TokenEndpoint: token.TokenEndpoint,
		ClientID:      token.ClientId,
		ResourceParam: token.GetResourceParam(),
		TokenType:     token.TokenType,
		Scopes:        append([]string(nil), token.Scopes...),
	}
	_, err := c.owner.SupersedeWithMetadata(ctx, gk, token.AccessToken, token.RefreshToken, exp, time.Now().UTC().Add(defaultGrantRecordTTL), meta)
	return err
}

// Disconnect writes a durable GrantRevoked tombstone so no in-flight refresh
// across any replica can resurrect the disconnected grant.
func (c *mcpGrantCoordinator) Disconnect(ctx context.Context, userID, routeID, upstreamServer string) error {
	if c == nil {
		return errors.New("mcp: grant authority not configured")
	}
	return c.owner.Logout(ctx, grantKeyForToken(userID, routeID, upstreamServer), "mcp route disconnected")
}

// ResolveToken reads and, when due or forced, coordinates single-owner refresh
// for ext_proc (GetUpstreamToken), portal refresh (RefreshRoutes), connect
// (ConnectGet), and authorize (Authorize). Temporary revocation-store errors
// fail closed without modifying stored grants.
func (c *mcpGrantCoordinator) ResolveToken(
	ctx context.Context,
	userID, routeID, upstreamServer, configClientSecret string,
	force bool,
) (*oauth21proto.UpstreamMCPToken, error) {
	if c == nil {
		return nil, errors.New("mcp: grant authority not configured")
	}

	gk := grantKeyForToken(userID, routeID, upstreamServer)
	existingRec, getErr := c.owner.Get(ctx, gk)
	if errors.Is(getErr, statecas.ErrNotFound) {
		return nil, nil
	}
	if getErr != nil {
		return nil, fmt.Errorf("reading statecas grant: %w", getErr)
	}

	if activeErr := c.owner.CheckActive(gk, existingRec); activeErr != nil {
		if errors.Is(activeErr, statecas.ErrRevocationNotReady) || errors.Is(activeErr, statecas.ErrContainmentActive) {
			return nil, activeErr
		}
		if force && (existingRec.Status == statecas.GrantRevoked || existingRec.Status == statecas.GrantReauthRequired) {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: %w", errUpstreamTokenCleared, activeErr)
	}

	if existingRec.Status == statecas.GrantUncertain {
		if !force {
			return grantRecordToProto(userID, routeID, upstreamServer, existingRec), nil
		}
		return nil, fmt.Errorf("upstream refresh outcome unknown: %w", statecas.ErrGrantUncertain)
	}

	now := time.Now().UTC()
	needsRefresh := force || c.owner.RefreshDue(existingRec, now)
	if needsRefresh && (existingRec.RefreshToken == "" || existingRec.TokenEndpoint == "") {
		if force {
			return nil, errTokenNotRefreshable
		}
		if existingRec.AccessToken != "" && existingRec.ExpiresAt.After(now) {
			return grantRecordToProto(userID, routeID, upstreamServer, existingRec), nil
		}
		_ = c.Disconnect(ctx, userID, routeID, upstreamServer)
		return nil, fmt.Errorf("%w: expired with no refresh capability", errUpstreamTokenCleared)
	}

	exCtx := context.WithValue(ctx, mcpExchangeMetaKey{}, mcpExchangeMeta{
		tokenEndpoint:      existingRec.TokenEndpoint,
		clientID:           existingRec.ClientID,
		configClientSecret: configClientSecret,
		resourceParam:      existingRec.ResourceParam,
		upstreamServer:     upstreamServer,
	})

	var (
		rec statecas.GrantRecord
		err error
	)
	if force {
		rec, err = c.owner.ForceRefresh(exCtx, gk)
	} else {
		rec, err = c.owner.GetFreshToken(exCtx, gk)
	}
	if err != nil {
		if errors.Is(err, statecas.ErrRevocationNotReady) || errors.Is(err, statecas.ErrContainmentActive) {
			return nil, err
		}
		if errors.Is(err, statecas.ErrGrantUncertain) && !errors.Is(err, statecas.ErrReauthRequired) {
			return nil, fmt.Errorf("refreshing upstream token: %w", err)
		}
		if errors.Is(err, statecas.ErrReauthRequired) {
			return nil, fmt.Errorf("%w: %w", errUpstreamTokenCleared, err)
		}
		return nil, fmt.Errorf("refreshing upstream token: %w", err)
	}

	return grantRecordToProto(userID, routeID, upstreamServer, rec), nil
}

// InspectActiveToken returns the usable token from statecas authority without
// triggering an upstream refresh (used by StateCASStorage.GetUpstreamMCPToken
// and portal route listing). Temporary revocation-store errors fail closed.
func (c *mcpGrantCoordinator) InspectActiveToken(
	ctx context.Context,
	userID, routeID, upstreamServer string,
) (*oauth21proto.UpstreamMCPToken, error) {
	if c == nil {
		return nil, errors.New("mcp: grant authority not configured")
	}
	gk := grantKeyForToken(userID, routeID, upstreamServer)
	rec, err := c.owner.Get(ctx, gk)
	if errors.Is(err, statecas.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if activeErr := c.owner.CheckActive(gk, rec); activeErr != nil {
		if errors.Is(activeErr, statecas.ErrRevocationNotReady) || errors.Is(activeErr, statecas.ErrContainmentActive) {
			return nil, activeErr
		}
		return nil, nil
	}
	return grantRecordToProto(userID, routeID, upstreamServer, rec), nil
}
