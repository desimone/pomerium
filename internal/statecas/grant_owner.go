package statecas

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sync/singleflight"
)

var (
	// ErrReauthRequired indicates the grant cannot be refreshed safely (either
	// revoked by logout, permanently rejected by the IdP, expired past
	// RecordExpiresAt, or left in an unrecoverable uncertain state after a
	// winner crash). The user must re-authenticate interactively.
	ErrReauthRequired = errors.New("statecas: re-authentication required")
	// ErrGrantUncertain indicates the refresh request was sent to the IdP (or a
	// winner crashed mid-exchange) with an unknown outcome. The refresh token is
	// cleared and must never be resent, while callers may continue using an
	// unexpired access token until it expires.
	ErrGrantUncertain = errors.New("statecas: refresh outcome unknown")
	// ErrTransientRefresh indicates the IdP failed transiently without
	// consuming the refresh token (for example, pre-send dial/connect error).
	ErrTransientRefresh = errors.New("statecas: transient refresh error")
)

// GrantKey uniquely identifies one upstream OAuth grant: one viewer, one
// upstream authorization server, and one authorization context (for example,
// route/scope/session context). All consumers of the same grant (portal,
// ext_proc, MCP connect/refresh, browser) share one GrantID and owner.
type GrantKey struct {
	ViewerID     string `json:"viewer_id"`
	Upstream     string `json:"upstream"`
	AuthzContext string `json:"authz_context"`
}

const browserGrantPrefix = "pomerium-browser-idp:"

// BrowserGrantKey identifies the IdP grant shared by a browser session and its consumers.
func BrowserGrantKey(userID, idpID, sessionID string) GrantKey {
	return GrantKey{ViewerID: userID, Upstream: browserGrantPrefix + idpID, AuthzContext: "session:" + sessionID}
}

func (k GrantKey) isBrowserGrant() bool { return strings.HasPrefix(k.Upstream, browserGrantPrefix) }

// ID returns the stable, URL-safe key suffix for this grant.
func (k GrantKey) ID() string {
	canon := url.Values{
		"v": {k.ViewerID},
		"u": {k.Upstream},
		"c": {k.AuthzContext},
	}.Encode()
	sum := sha256.Sum256([]byte(canon))
	return hex.EncodeToString(sum[:16])
}

// GrantStatus describes the lifecycle state of a persisted grant.
type GrantStatus string

const (
	GrantActive         GrantStatus = "active"
	GrantRevoked        GrantStatus = "revoked"
	GrantReauthRequired GrantStatus = "reauth_required"
	GrantUncertain      GrantStatus = "uncertain"
)

// AttemptState records a single-owner refresh claim persisted at
// attempts/<grant-id>/<gen>-<retry>.json.
type AttemptState struct {
	AttemptID string    `json:"attempt_id"`
	Owner     string    `json:"owner"`
	Gen       uint64    `json:"gen"`
	Retry     uint64    `json:"retry"`
	StartedAt time.Time `json:"started_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// GrantMetadata carries immutable authentication binding fields and non-secret
// upstream OAuth exchange metadata persisted alongside the grant so cold
// replicas can refresh strictly from shared statecas storage without consulting
// any legacy Databroker copy. Configured client secrets are NEVER stored here.
type GrantMetadata struct {
	SessionID     string        `json:"session_id,omitempty"`
	Issuer        string        `json:"issuer,omitempty"`
	IDPSessionID  string        `json:"idp_session_id,omitempty"`
	TokenEndpoint string        `json:"token_endpoint,omitempty"`
	ClientID      string        `json:"client_id,omitempty"`
	ResourceParam string        `json:"resource_param,omitempty"`
	TokenType     string        `json:"token_type,omitempty"`
	Scopes        []string      `json:"scopes,omitempty"`
	RollingTTL    time.Duration `json:"rolling_ttl,omitempty"`
}

// GrantRecord is the canonical persisted state for one upstream OAuth grant.
type GrantRecord struct {
	Key             GrantKey      `json:"key"`
	Generation      uint64        `json:"generation"`
	RetryEpoch      uint64        `json:"retry_epoch"`
	Status          GrantStatus   `json:"status"`
	StatusReason    string        `json:"status_reason,omitempty"`
	AccessToken     string        `json:"access_token"`
	RefreshToken    string        `json:"refresh_token"`
	IssuedAt        time.Time     `json:"issued_at"` // immutable grant issuance time (reset only on Supersede)
	SessionID       string        `json:"session_id,omitempty"`
	Issuer          string        `json:"issuer,omitempty"`
	IDPSessionID    string        `json:"idp_session_id,omitempty"`
	TokenEndpoint   string        `json:"token_endpoint,omitempty"`
	ClientID        string        `json:"client_id,omitempty"`
	ResourceParam   string        `json:"resource_param,omitempty"`
	TokenType       string        `json:"token_type,omitempty"`
	Scopes          []string      `json:"scopes,omitempty"`
	ExpiresAt       time.Time     `json:"expires_at"`            // access token expiry
	RecordExpiresAt time.Time     `json:"record_expires_at"`     // explicit absolute grant expiry
	RollingTTL      time.Duration `json:"rolling_ttl,omitempty"` // optional rolling lifetime for authorized long-lived consumers (e.g. MCP); zero for browser-only grants
	NextRetryAt     time.Time     `json:"next_retry_at,omitempty"`
	DeletedAt       *time.Time    `json:"deleted_at,omitempty"`
	LastAttemptID   string        `json:"last_attempt_id,omitempty"`
	Extra           []byte        `json:"extra,omitempty"`
	UpdatedAt       time.Time     `json:"updated_at"`
}

// TokenExchangeResult is returned by an upstream OAuth token endpoint.
type TokenExchangeResult struct {
	AccessToken  string
	RefreshToken string
	ExpiresIn    time.Duration
	ExpiresAt    time.Time // optional exact expiry computed before the request was sent (clamped by JWT exp)
	Extra        []byte
}

// JWTExpiry parses the signed payload's exp claim when rawToken is a JWT.
// Returns the zero time if rawToken is opaque or has no positive numeric exp.
func JWTExpiry(rawToken string) time.Time {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.Exp <= 0 {
		return time.Time{}
	}
	return time.Unix(claims.Exp, 0).UTC()
}

// EffectiveTokenExpiry computes the effective access token expiry starting
// from sentAt (recorded before the token request was sent) plus expiresIn,
// clamped to the access token's JWT exp claim when it is a JWT.
func EffectiveTokenExpiry(sentAt time.Time, expiresIn time.Duration, accessToken string) time.Time {
	if sentAt.IsZero() {
		sentAt = time.Now().UTC()
	}
	if expiresIn <= 0 {
		expiresIn = time.Hour
	}
	exp := sentAt.UTC().Add(expiresIn)
	if jwtExp := JWTExpiry(accessToken); !jwtExp.IsZero() && jwtExp.Before(exp) {
		exp = jwtExp
	}
	return exp
}

// EarlyRefreshMargin returns the early refresh lead time using the shared
// browser/MCP rule: min(maxMargin, (expiresAt - issuedAt) / 5).
func EarlyRefreshMargin(issuedAt, expiresAt time.Time, maxMargin time.Duration) time.Duration {
	if maxMargin <= 0 || expiresAt.IsZero() {
		return 0
	}
	margin := maxMargin
	if !issuedAt.IsZero() && expiresAt.After(issuedAt) {
		if fifth := expiresAt.Sub(issuedAt) / 5; fifth < margin {
			margin = fifth
		}
	}
	if margin < 0 {
		return 0
	}
	return margin
}

// ExchangeOutcome classifies the result of one upstream token refresh attempt.
type ExchangeOutcome int

const (
	// OutcomeNotSent means the refresh token was not consumed (pre-send lookup,
	// config, dial, DNS, or TLS failure, or HTTP 429). Keep the token and allow retry.
	OutcomeNotSent ExchangeOutcome = iota
	// OutcomeRefused means the authorization server definitely rejected the
	// refresh token (HTTP 4xx other than 408 and 429). Clear and reconnect.
	OutcomeRefused
	// OutcomeUnknown means the refresh token may have been consumed (HTTP 408,
	// 5xx, post-send timeout/drop, unreadable 200 body). Never resend; keep any
	// still-valid access token until expiry, then reconnect.
	OutcomeUnknown
	// OutcomeSuccess means the authorization server returned a fresh token.
	OutcomeSuccess
)

// ExchangeError classifies upstream token endpoint failures using one shared
// ExchangeOutcome across browser, MCP upstream, and MCP client refresh paths.
type ExchangeError struct {
	Outcome    ExchangeOutcome
	RetryAfter time.Duration
	Err        error
}

func (e *ExchangeError) Error() string { return e.Err.Error() }
func (e *ExchangeError) Unwrap() error { return e.Err }

// HTTPTraceState records whether the HTTP transport started a connection
// attempt (DNS/TCP/TLS) and whether any request bytes were written to the wire.
type HTTPTraceState struct {
	Attempted atomic.Bool
	Sent      atomic.Bool
}

// TrackHTTPRequestSent wraps ctx with a ClientTrace recording connection
// attempt start and wire request writes.
func TrackHTTPRequestSent(ctx context.Context) (context.Context, *HTTPTraceState) {
	st := &HTTPTraceState{}
	markAttempt := func() { st.Attempted.Store(true) }
	markSent := func() {
		st.Attempted.Store(true)
		st.Sent.Store(true)
	}
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GetConn:           func(string) { markAttempt() },
		DNSStart:          func(httptrace.DNSStartInfo) { markAttempt() },
		ConnectStart:      func(string, string) { markAttempt() },
		TLSHandshakeStart: func() { markAttempt() },
		WroteHeaders:      func() { markSent() },
		WroteRequest:      func(httptrace.WroteRequestInfo) { markSent() },
	}), st
}

// ParseRetryAfter parses an HTTP Retry-After header (seconds or HTTP-date).
func ParseRetryAfter(h http.Header, now time.Time) time.Duration {
	if h == nil {
		return 0
	}
	raw := strings.TrimSpace(h.Get("Retry-After"))
	if raw == "" {
		return 0
	}
	if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
		return time.Duration(secs) * time.Second
	}
	if ts, err := http.ParseTime(raw); err == nil {
		if now.IsZero() {
			now = time.Now().UTC()
		}
		if d := ts.Sub(now); d > 0 {
			return d
		}
	}
	return 0
}

func isPreSendTransportError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return true
	}
	return false
}

// ClassifyTokenExchangeError maps an HTTP status code (0 if no HTTP response
// was received), the HTTP trace state (nil if no trace ran), optional
// Retry-After duration, and err onto one ExchangeOutcome:
//   - HTTP 429: OutcomeNotSent (not consumed; honor Retry-After)
//   - HTTP 408 or >= 500: OutcomeUnknown (never resend)
//   - Other HTTP 4xx: OutcomeRefused (clear and reconnect)
//   - No HTTP response, trace ran (DNS/TCP/TLS started) and Sent == false: OutcomeNotSent
//   - No HTTP response, !Sent, and dial/DNS/ECONNREFUSED: OutcomeNotSent
//   - Anything else (untraced client, timeout, dropped connection, unreadable 200 body): OutcomeUnknown
func ClassifyTokenExchangeError(statusCode int, trace *HTTPTraceState, retryAfter time.Duration, err error) *ExchangeError {
	if statusCode > 0 {
		switch {
		case statusCode == http.StatusTooManyRequests:
			return &ExchangeError{Outcome: OutcomeNotSent, RetryAfter: retryAfter, Err: err}
		case statusCode == http.StatusRequestTimeout || statusCode >= http.StatusInternalServerError:
			return &ExchangeError{Outcome: OutcomeUnknown, Err: err}
		case statusCode >= http.StatusBadRequest && statusCode < http.StatusInternalServerError:
			return &ExchangeError{Outcome: OutcomeRefused, Err: err}
		}
	}
	sent := trace != nil && trace.Sent.Load()
	if !sent && trace != nil && trace.Attempted.Load() {
		return &ExchangeError{Outcome: OutcomeNotSent, Err: err}
	}
	if !sent && isPreSendTransportError(err) {
		return &ExchangeError{Outcome: OutcomeNotSent, Err: err}
	}
	return &ExchangeError{Outcome: OutcomeUnknown, Err: err}
}

// TokenExchanger executes one refresh_token grant against an upstream IdP.
type TokenExchanger interface {
	Exchange(ctx context.Context, key GrantKey, refreshToken string) (*TokenExchangeResult, error)
}

// GrantOwner coordinates leaderless single-owner refresh across all local
// handlers and remote replicas sharing a Store:
//  1. GET grants/<shard>/<id>.json
//  2. Atomic PutIfNoneMatch attempts/<id>/<gen>-<retry>.json (sole owner claim)
//  3. Winner exchanges the refresh token once at the IdP
//  4. Winner publishes the replacement via PutIfMatch grants/<shard>/<id>.json
type GrantOwner struct {
	ReplicaID      string
	Store          Store
	Exchanger      TokenExchanger
	AttemptTTL     time.Duration
	PublishGrace   time.Duration // extra time peers wait after AttemptTTL for winner publish (default min(AttemptTTL, 5s))
	PublishTimeout time.Duration // max time winner retries saving a newly rotated token after IdP success (default 5m)
	PollInterval   time.Duration
	WaitTimeout    time.Duration
	MaxCacheAge    time.Duration   // independent ceiling on local RAM cache trust
	RefreshMargin  time.Duration   // optional early-refresh lead time (capped at 1/5 of token lifetime)
	NotSentBackoff time.Duration   // default cooldown after OutcomeNotSent when Retry-After is absent
	MaxRetryAfter  time.Duration   // upper bound on Retry-After cooldown (default 30s)
	Revocations    *RevocationList // optional CAS-managed revocation list
	Now            func() time.Time

	sf            singleflight.Group
	localAttempts sync.Map // attemptID -> struct{} for attempts actively executing in this process

	mu    sync.RWMutex
	cache map[string]cachedGrant
}

type cachedGrant struct {
	rec      GrantRecord
	cachedAt time.Time // monotonic-bearing timestamp for MaxCacheAge
}

// NewGrantOwner creates a GrantOwner with production defaults.
func NewGrantOwner(replicaID string, store Store, exchanger TokenExchanger) *GrantOwner {
	return &GrantOwner{
		ReplicaID:      replicaID,
		Store:          store,
		Exchanger:      exchanger,
		AttemptTTL:     30 * time.Second,
		PublishTimeout: 5 * time.Minute,
		PollInterval:   50 * time.Millisecond,
		WaitTimeout:    35 * time.Second,
		MaxCacheAge:    60 * time.Second,
		NotSentBackoff: 2 * time.Second,
		MaxRetryAfter:  30 * time.Second,
		Now:            time.Now,
		cache:          map[string]cachedGrant{},
	}
}

func (g *GrantOwner) publishTimeout() time.Duration {
	if g.PublishTimeout > 0 {
		return g.PublishTimeout
	}
	return 5 * time.Minute
}

func (g *GrantOwner) takeoverTimeout() time.Duration {
	grace := g.PublishGrace
	if grace <= 0 {
		grace = min(g.AttemptTTL, 5*time.Second)
	}
	return g.AttemptTTL + grace
}

// RefreshDue reports whether rec needs an access-token refresh at now,
// accounting for GrantOwner.RefreshMargin (capped at 1/5 of token lifetime).
func (g *GrantOwner) RefreshDue(rec GrantRecord, now time.Time) bool {
	if !rec.ExpiresAt.After(now) {
		return true
	}
	if g.RefreshMargin <= 0 {
		return false
	}
	issued := rec.UpdatedAt
	if issued.IsZero() {
		issued = rec.IssuedAt
	}
	margin := EarlyRefreshMargin(issued, rec.ExpiresAt, g.RefreshMargin)
	return margin > 0 && !now.Before(rec.ExpiresAt.Add(-margin))
}

func (g *GrantOwner) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

func grantObjectKey(grantID string) string {
	return fmt.Sprintf("grants/%s/%s.json", grantID[:2], grantID)
}

func splitAttemptKey(grantID string, gen, retry uint64) string {
	return fmt.Sprintf("attempts/%s/%012d-%06d.json", grantID, gen, retry)
}

// Get returns the current persisted GrantRecord without triggering a refresh.
func (g *GrantOwner) Get(ctx context.Context, key GrantKey) (GrantRecord, error) {
	rec, _, err := g.loadGrant(ctx, key.ID())
	return rec, err
}

// Seed creates an initial active grant at generation 1 with a default 24h
// absolute RecordExpiresAt.
func (g *GrantOwner) Seed(ctx context.Context, key GrantKey, accessToken, refreshToken string, expiresAt time.Time) error {
	return g.SeedWithRecordExpiry(ctx, key, accessToken, refreshToken, expiresAt, g.now().UTC().Add(24*time.Hour))
}

// SeedWithRecordExpiry creates an initial active grant at generation 1 with an
// explicit absolute record expiry.
func (g *GrantOwner) SeedWithRecordExpiry(ctx context.Context, key GrantKey, accessToken, refreshToken string, accessExpiresAt, recordExpiresAt time.Time) error {
	return g.SeedWithMetadata(ctx, key, accessToken, refreshToken, accessExpiresAt, recordExpiresAt, GrantMetadata{})
}

func newGrantRecord(
	key GrantKey,
	gen uint64,
	accessToken, refreshToken string,
	accessExpiresAt, recordExpiresAt, issuedAt, now time.Time,
	meta GrantMetadata,
	extra []byte,
) GrantRecord {
	return GrantRecord{
		Key:             key,
		Generation:      gen,
		Status:          GrantActive,
		AccessToken:     accessToken,
		RefreshToken:    refreshToken,
		IssuedAt:        issuedAt,
		SessionID:       meta.SessionID,
		Issuer:          meta.Issuer,
		IDPSessionID:    meta.IDPSessionID,
		TokenEndpoint:   meta.TokenEndpoint,
		ClientID:        meta.ClientID,
		ResourceParam:   meta.ResourceParam,
		TokenType:       meta.TokenType,
		Scopes:          append([]string(nil), meta.Scopes...),
		ExpiresAt:       accessExpiresAt,
		RecordExpiresAt: recordExpiresAt,
		RollingTTL:      meta.RollingTTL,
		Extra:           append([]byte(nil), extra...),
		UpdatedAt:       now,
	}
}

// SeedWithMetadata creates an initial active grant at generation 1 bound to
// session, issuer, and IdP session metadata.
func (g *GrantOwner) SeedWithMetadata(ctx context.Context, key GrantKey, accessToken, refreshToken string, accessExpiresAt, recordExpiresAt time.Time, meta GrantMetadata) error {
	now := g.now().UTC()
	rec := newGrantRecord(key, 1, accessToken, refreshToken, accessExpiresAt, recordExpiresAt, now, now, meta, nil)
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	id := key.ID()
	if _, err := g.Store.PutIfNoneMatch(ctx, grantObjectKey(id), raw); err != nil {
		return err
	}
	g.putCache(id, rec)
	return nil
}

// Supersede creates or replaces a grant with fresh tokens from an interactive
// OAuth login/reconnect flow. When the grant already exists (active, revoked,
// or reauth_required), Supersede advances Generation by 1 via PutIfMatch so
// any in-flight refresh from an older generation is cleanly fenced out.
func (g *GrantOwner) Supersede(ctx context.Context, key GrantKey, accessToken, refreshToken string, accessExpiresAt, recordExpiresAt time.Time) (GrantRecord, error) {
	return g.SupersedeWithMetadata(ctx, key, accessToken, refreshToken, accessExpiresAt, recordExpiresAt, GrantMetadata{})
}

// SupersedeWithMetadata creates or replaces a grant with fresh interactive
// login tokens and fresh session/issuer/IdP-session revocation bindings.
func (g *GrantOwner) SupersedeWithMetadata(ctx context.Context, key GrantKey, accessToken, refreshToken string, accessExpiresAt, recordExpiresAt time.Time, meta GrantMetadata) (GrantRecord, error) {
	id := key.ID()
	k := grantObjectKey(id)
	for range 8 {
		now := g.now().UTC()
		if recordExpiresAt.IsZero() {
			recordExpiresAt = now.Add(24 * time.Hour)
		}
		var gen uint64 = 1
		var ver string
		obj, err := g.Store.Get(ctx, k)
		if err == nil {
			var prev GrantRecord
			if uerr := json.Unmarshal(obj.Data, &prev); uerr != nil {
				return GrantRecord{}, uerr
			}
			gen = prev.Generation + 1
			ver = obj.Version
		} else if !errors.Is(err, ErrNotFound) {
			return GrantRecord{}, err
		}
		next := newGrantRecord(key, gen, accessToken, refreshToken, accessExpiresAt, recordExpiresAt, now, now, meta, nil)
		if _, perr := g.writeGrant(ctx, id, ver, next); errors.Is(perr, ErrConflict) {
			continue
		} else if perr != nil {
			return GrantRecord{}, perr
		}
		g.putCache(id, next)
		return next, nil
	}
	return GrantRecord{}, fmt.Errorf("statecas: supersede exceeded CAS retries for %s", id)
}

type grantRecordExpiryCtxKey struct{}

// WithGrantRecordExpiry attaches a minimum absolute RecordExpiresAt to ctx so
// a GrantOwner refresh advances the persisted grant's lifetime in the same
// single conditional write that publishes the rotated credential.
func WithGrantRecordExpiry(ctx context.Context, minRecordExpiresAt time.Time) context.Context {
	if minRecordExpiresAt.IsZero() {
		return ctx
	}
	return context.WithValue(ctx, grantRecordExpiryCtxKey{}, minRecordExpiresAt.UTC())
}

func grantRecordExpiryFromContext(ctx context.Context) time.Time {
	if t, ok := ctx.Value(grantRecordExpiryCtxKey{}).(time.Time); ok {
		return t
	}
	return time.Time{}
}

// grantWriteExpiry adds 1h hysteresis on long-lived (>= 24h) grant GC
// envelopes so multiple rapid authorizations or refreshes within an hour do
// not rewrite the same grant key inside the 1-write/sec object-store limit.
func grantWriteExpiry(now, target time.Time) time.Time {
	if target.IsZero() {
		return now.Add(24 * time.Hour)
	}
	if target.Sub(now) >= 24*time.Hour {
		return target.Add(time.Hour)
	}
	return target
}

// SeedOrExtend ensures an active grant record exists with RecordExpiresAt at
// least recordExpiresAt. If the grant does not exist, it is created at
// generation 1 with the supplied tokens, issuance time, metadata, and extra
// payload. If it already exists and is active, its tokens and generation are
// preserved and RecordExpiresAt is extended when needed. Revoked or
// reauth-required grants are never revived and return ErrReauthRequired.
func (g *GrantOwner) SeedOrExtend(
	ctx context.Context,
	key GrantKey,
	accessToken, refreshToken string,
	accessExpiresAt, recordExpiresAt, issuedAt time.Time,
	meta GrantMetadata,
	extra []byte,
) (GrantRecord, error) {
	id := key.ID()
	// Fast path: warm cache already confirms an active, non-revoked grant that
	// covers recordExpiresAt (for example right after executeWinnerSplit wrote
	// the rotated credential and extended RecordExpiresAt in one write).
	if !recordExpiresAt.IsZero() {
		if c, ok := g.getCache(id); ok && c.rec.Status == GrantActive &&
			!c.rec.RecordExpiresAt.IsZero() && !c.rec.RecordExpiresAt.Before(recordExpiresAt) &&
			c.rec.RollingTTL >= meta.RollingTTL &&
			g.checkRevocations(id, key, c.rec) == nil {
			return c.rec, nil
		}
	}
	for range 8 {
		now := g.now().UTC()
		if recordExpiresAt.IsZero() {
			recordExpiresAt = now.Add(24 * time.Hour)
		}
		writeExpiresAt := grantWriteExpiry(now, recordExpiresAt)
		if issuedAt.IsZero() {
			issuedAt = now
		}
		rec, ver, err := g.loadGrant(ctx, id)
		if errors.Is(err, ErrNotFound) {
			candidate := newGrantRecord(key, 1, accessToken, refreshToken, accessExpiresAt, writeExpiresAt, issuedAt.UTC(), now, meta, extra)
			if rerr := g.checkRevocations(id, key, candidate); rerr != nil {
				return GrantRecord{}, g.revocationError(rerr)
			}
			if _, perr := g.writeGrant(ctx, id, "", candidate); errors.Is(perr, ErrConflict) {
				continue
			} else if perr != nil {
				return GrantRecord{}, perr
			}
			g.putCache(id, candidate)
			return candidate, nil
		}
		if err != nil {
			return GrantRecord{}, err
		}
		if rerr := g.checkRevocations(id, key, rec); rerr != nil {
			g.evictCache(id)
			return GrantRecord{}, g.revocationError(rerr)
		}
		if rec.Status == GrantUncertain {
			return rec, g.uncertainError(rec, rec.StatusReason)
		}
		if rec.Status != GrantActive {
			return GrantRecord{}, fmt.Errorf("%w: grant status=%s (%s)", ErrReauthRequired, rec.Status, rec.StatusReason)
		}
		if !rec.RecordExpiresAt.IsZero() && !rec.RecordExpiresAt.Before(recordExpiresAt) && rec.RollingTTL >= meta.RollingTTL {
			return rec, nil
		}
		if rec.RecordExpiresAt.Before(recordExpiresAt) {
			rec.RecordExpiresAt = writeExpiresAt
		}
		if meta.RollingTTL > rec.RollingTTL {
			rec.RollingTTL = meta.RollingTTL
		}
		rec.UpdatedAt = now
		if _, perr := g.writeGrant(ctx, id, ver, rec); errors.Is(perr, ErrConflict) {
			continue
		} else if perr != nil {
			return GrantRecord{}, perr
		}
		g.putCache(id, rec)
		return rec, nil
	}
	return GrantRecord{}, fmt.Errorf("statecas: seed-or-extend exceeded CAS retries for %s", id)
}

// Logout records a terminal grant even if the first exchange has not
// published yet. The winner must not create an active grant after logout.
func (g *GrantOwner) Logout(ctx context.Context, key GrantKey, reason string) error {
	id := key.ID()
	for range 8 {
		rec, version, err := g.loadGrant(ctx, id)
		if errors.Is(err, ErrNotFound) {
			rec = GrantRecord{Key: key, Generation: 1}
		} else if err != nil {
			return err
		}
		if rec.Status == GrantRevoked || rec.Status == GrantReauthRequired {
			return nil
		}
		now := g.now().UTC()
		rec.Status = GrantRevoked
		rec.StatusReason = reason
		rec.AccessToken = ""
		rec.RefreshToken = ""
		rec.Extra = nil
		rec.DeletedAt = &now
		rec.UpdatedAt = now
		// A lost reply can hide a committed tombstone. Read it back on
		// the next iteration before trying another conditional write.
		if _, err := g.writeGrant(ctx, id, version, rec); errors.Is(err, ErrConflict) || (key.isBrowserGrant() && errors.Is(err, ErrAmbiguous)) {
			continue
		} else if err != nil {
			return err
		}
		// Browser grants have no separate RAM cache. Their own tombstone is
		// sufficient, so independent sign-outs need no shared list write.
		if g.Revocations != nil && !key.isBrowserGrant() {
			_ = g.Revocations.RevokeSession(ctx, fmt.Sprintf("%s:g%d", id, rec.Generation), reason, 24*time.Hour)
		}
		g.putCache(id, rec)
		return nil
	}
	return fmt.Errorf("statecas: logout exceeded CAS retries for %s", id)
}

func (g *GrantOwner) getCache(id string) (cachedGrant, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	c, ok := g.cache[id]
	return c, ok
}

func (g *GrantOwner) putCache(id string, rec GrantRecord) {
	// Normal browser requests already use SessionCache. When a refresh or
	// grant extension needs the grant, observe its durable logout directly.
	if rec.Key.isBrowserGrant() {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.cache[id] = cachedGrant{rec: rec, cachedAt: g.now()}
}

func (g *GrantOwner) evictCache(id string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.cache, id)
}

// GetFreshToken returns a valid non-expired access token for the grant,
// coordinating single-owner refresh across all local handlers and remote
// replicas when the current access token has expired.
func (g *GrantOwner) GetFreshToken(ctx context.Context, key GrantKey) (GrantRecord, error) {
	return g.getToken(ctx, key, false, nil)
}

// ForceRefresh triggers a single-owner refresh for the current generation even
// if the access token has not expired yet (used for explicit user-triggered
// refresh endpoints such as MCP route refresh).
func (g *GrantOwner) ForceRefresh(ctx context.Context, key GrantKey) (GrantRecord, error) {
	return g.getToken(ctx, key, true, nil)
}

// RefreshSession starts with the credential already held by the browser
// session. The first durable grant is the result of the exchange, so the
// initial claim and publication always write different object names.
func (g *GrantOwner) RefreshSession(ctx context.Context, initial GrantRecord) (GrantRecord, error) {
	initial.Generation = 1
	initial.Status = GrantActive
	return g.getToken(ctx, initial.Key, false, &initial)
}

func (g *GrantOwner) revocationError(rerr error) error {
	if errors.Is(rerr, ErrContainmentActive) || errors.Is(rerr, ErrRevocationNotReady) {
		return rerr
	}
	return fmt.Errorf("%w: %w", ErrReauthRequired, rerr)
}

func (g *GrantOwner) uncertainError(rec GrantRecord, reason string) error {
	if rec.AccessToken != "" && rec.ExpiresAt.After(g.now()) {
		return fmt.Errorf("%w: %s", ErrGrantUncertain, reason)
	}
	return fmt.Errorf("%w: %w: %s", ErrGrantUncertain, ErrReauthRequired, reason)
}

func (g *GrantOwner) getToken(ctx context.Context, key GrantKey, force bool, initial *GrantRecord) (GrantRecord, error) {
	if err := ctx.Err(); err != nil {
		return GrantRecord{}, err
	}
	id := key.ID()
	now := g.now()

	// Per-replica singleflight collapses concurrent local bursts to 1 store
	// claim per replica. Detach the shared refresh from the first caller's
	// cancellation so a closed tab cannot lose a rotated token or fail waiters,
	// while each caller can still return promptly on its own ctx.Done().
	sfKey := id
	if force {
		sfKey = id + ":force"
	}
	workTimeout := max(g.WaitTimeout, g.takeoverTimeout()) + g.publishTimeout() + 10*time.Second
	startRefresh := func() <-chan singleflight.Result {
		return g.sf.DoChan(sfKey, func() (any, error) {
			workCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), workTimeout)
			defer cancel()
			return g.refreshSplitAttemptCAS(workCtx, key, force, initial)
		})
	}

	// Fast path: warm local cache hit when not forced and:
	//  (a) record is active (or uncertain with a still-valid access token),
	//  (b) CAS-managed RevocationList (if wired) has not revoked this grant
	//      and is ready/not contained,
	//  (c) explicit RecordExpiresAt has not elapsed,
	//  (d) access token ExpiresAt has not elapsed, AND
	//  (e) local cache entry is younger than independent MaxCacheAge.
	// While the access token is still valid, never block the request waiting
	// for an early refresh — kick off the singleflight exchange in background.
	if !force {
		if c, ok := g.getCache(id); ok && (c.rec.Status == GrantActive || c.rec.Status == GrantUncertain) {
			if rerr := g.checkRevocations(id, key, c.rec); rerr != nil {
				g.evictCache(id)
				if errors.Is(rerr, ErrContainmentActive) || errors.Is(rerr, ErrRevocationNotReady) {
					return GrantRecord{}, rerr
				}
			} else if !c.rec.RecordExpiresAt.IsZero() && !c.rec.RecordExpiresAt.After(now) {
				g.evictCache(id)
				return GrantRecord{}, fmt.Errorf("%w: grant record expired at %s", ErrReauthRequired, c.rec.RecordExpiresAt.Format(time.RFC3339))
			} else if (g.MaxCacheAge <= 0 || now.Sub(c.cachedAt) < g.MaxCacheAge) && c.rec.AccessToken != "" && c.rec.ExpiresAt.After(now) {
				if c.rec.Status == GrantActive && g.RefreshDue(c.rec, now) && (c.rec.NextRetryAt.IsZero() || !now.Before(c.rec.NextRetryAt)) {
					_ = startRefresh()
				}
				return c.rec, nil
			}
		} else {
			// Cold read: if the authoritative grant still has an unexpired
			// access token, return it immediately and run any due early refresh
			// in the background without blocking the caller.
			rec, _, lerr := g.loadGrant(ctx, id)
			if lerr != nil && initial != nil && errors.Is(lerr, ErrNotFound) {
				rec, lerr = *initial, nil
			}
			if lerr == nil && g.CheckActive(key, rec) == nil && rec.AccessToken != "" && rec.ExpiresAt.After(now) {
				if rec.Status == GrantActive && g.RefreshDue(rec, now) && (rec.NextRetryAt.IsZero() || !now.Before(rec.NextRetryAt)) {
					_ = startRefresh()
				}
				return rec, nil
			}
		}
	}

	ch := startRefresh()
	select {
	case <-ctx.Done():
		return GrantRecord{}, fmt.Errorf("%w: %w", ErrTransientRefresh, ctx.Err())
	case r := <-ch:
		if r.Err != nil {
			if rec, ok := r.Val.(GrantRecord); ok {
				return rec, r.Err
			}
			return GrantRecord{}, r.Err
		}
		// Single return boundary for winner, local singleflight waiters, remote
		// waiters, and ambiguous readback paths: verify status, revocations,
		// absolute record expiry, and access-token expiry before handing out a token.
		return g.validateDeliverable(id, key, r.Val.(GrantRecord))
	}
}

// CheckActive validates that rec is not revoked, within its absolute
// RecordExpiresAt bound, and either active or uncertain with an unexpired
// access token (revocation always wins).
func (g *GrantOwner) CheckActive(key GrantKey, rec GrantRecord) error {
	now := g.now()
	if rerr := g.checkRevocations(key.ID(), key, rec); rerr != nil {
		return g.revocationError(rerr)
	}
	if !rec.RecordExpiresAt.IsZero() && !rec.RecordExpiresAt.After(now) {
		return fmt.Errorf("%w: grant record expired at %s", ErrReauthRequired, rec.RecordExpiresAt.Format(time.RFC3339))
	}
	switch rec.Status {
	case GrantActive:
		return nil
	case GrantUncertain:
		if rec.AccessToken != "" && rec.ExpiresAt.After(now) {
			return nil
		}
		return g.uncertainError(rec, rec.StatusReason)
	default:
		return fmt.Errorf("%w: grant status=%s (%s)", ErrReauthRequired, rec.Status, rec.StatusReason)
	}
}

func (g *GrantOwner) validateDeliverable(id string, key GrantKey, rec GrantRecord) (GrantRecord, error) {
	if err := g.CheckActive(key, rec); err != nil {
		g.evictCache(id)
		return GrantRecord{}, err
	}
	if !rec.ExpiresAt.After(g.now()) {
		g.evictCache(id)
		return GrantRecord{}, fmt.Errorf("%w: grant access token expired at %s", ErrReauthRequired, rec.ExpiresAt.Format(time.RFC3339))
	}
	return rec, nil
}

func (g *GrantOwner) loadGrant(ctx context.Context, id string) (GrantRecord, string, error) {
	obj, err := g.Store.Get(ctx, grantObjectKey(id))
	if err != nil {
		return GrantRecord{}, "", err
	}
	var rec GrantRecord
	if err := json.Unmarshal(obj.Data, &rec); err != nil {
		return GrantRecord{}, "", err
	}
	g.putCache(id, rec)
	return rec, obj.Version, nil
}

func (g *GrantOwner) writeGrant(ctx context.Context, id, version string, rec GrantRecord) (string, error) {
	raw, err := json.Marshal(rec)
	if err != nil {
		return "", err
	}
	if version == "" {
		return g.Store.PutIfNoneMatch(ctx, grantObjectKey(id), raw)
	}
	return g.Store.PutIfMatch(ctx, grantObjectKey(id), version, raw)
}

func (g *GrantOwner) refreshSplitAttemptCAS(ctx context.Context, key GrantKey, force bool, initial *GrantRecord) (GrantRecord, error) {
	id := key.ID()
	if g.Revocations != nil {
		if rerr := g.Revocations.Check("", "", "", "", time.Time{}); errors.Is(rerr, ErrContainmentActive) || errors.Is(rerr, ErrRevocationNotReady) {
			g.evictCache(id)
			return GrantRecord{}, rerr
		}
	}
	// Waiters must see the same generation even if the first owner dies
	// before it writes the grant. A persisted record always takes precedence.
	load := func() (GrantRecord, string, error) {
		rec, ver, err := g.loadGrant(ctx, id)
		if initial != nil && errors.Is(err, ErrNotFound) {
			return *initial, "", nil
		}
		if err == nil {
			initial = nil
		}
		return rec, ver, err
	}
	var deadline time.Time
	var minGeneration uint64

	for {
		rec, ver, err := load()
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				return GrantRecord{}, fmt.Errorf("%w: grant missing", ErrReauthRequired)
			}
			return GrantRecord{}, err
		}
		if rerr := g.checkRevocations(id, key, rec); rerr != nil {
			g.evictCache(id)
			return GrantRecord{}, g.revocationError(rerr)
		}
		if !rec.RecordExpiresAt.IsZero() && !rec.RecordExpiresAt.After(g.now()) {
			return GrantRecord{}, fmt.Errorf("%w: grant record expired", ErrReauthRequired)
		}
		if rec.Status == GrantUncertain {
			if !force && rec.AccessToken != "" && rec.ExpiresAt.After(g.now()) {
				return rec, nil
			}
			return rec, g.uncertainError(rec, rec.StatusReason)
		}
		if rec.Status != GrantActive {
			return GrantRecord{}, fmt.Errorf("%w: grant status=%s (%s)", ErrReauthRequired, rec.Status, rec.StatusReason)
		}
		if force && minGeneration == 0 {
			minGeneration = rec.Generation + 1
		}
		if (!force && !g.RefreshDue(rec, g.now())) || (force && rec.Generation >= minGeneration) {
			return rec, nil
		}
		// Honor shared retry backoff after 429 or pre-send connection failure:
		// keep a still-valid access token in use, otherwise return transient
		// error without hitting the IdP or rewriting the grant.
		if !rec.NextRetryAt.IsZero() && g.now().Before(rec.NextRetryAt) {
			if !force && rec.AccessToken != "" && rec.ExpiresAt.After(g.now()) {
				return rec, nil
			}
			rem := rec.NextRetryAt.Sub(g.now())
			return GrantRecord{}, fmt.Errorf("%w: %w", ErrTransientRefresh, &ExchangeError{
				Outcome:    OutcomeNotSent,
				RetryAfter: rem,
				Err:        fmt.Errorf("retry backoff active until %s", rec.NextRetryAt.Format(time.RFC3339)),
			})
		}

		// Try to claim ownership for (Generation, RetryEpoch) via atomic create.
		claimMonotonicStart := g.now()
		attempt := AttemptState{
			AttemptID: randomHex(8),
			Owner:     g.ReplicaID,
			Gen:       rec.Generation,
			Retry:     rec.RetryEpoch,
			StartedAt: claimMonotonicStart.UTC(),
			ExpiresAt: claimMonotonicStart.UTC().Add(g.AttemptTTL),
		}
		attemptRaw, err := json.Marshal(attempt)
		if err != nil {
			return GrantRecord{}, err
		}
		aKey := splitAttemptKey(id, rec.Generation, rec.RetryEpoch)

		_, claimErr := g.Store.PutIfNoneMatch(ctx, aKey, attemptRaw)
		if claimErr == nil {
			return g.executeWinnerSplit(ctx, key, rec, ver, attempt, force)
		}
		// Ambiguous storage commit on claim (lost ack / timeout / SDK retry false 412):
		// read back the attempt object and compare AttemptID. If ours landed,
		// we ARE the winner with 0 stalled wait and 0 lost ownership.
		if errors.Is(claimErr, ErrAmbiguous) || errors.Is(claimErr, ErrConflict) {
			if aObj, aerr := g.Store.Get(ctx, aKey); aerr == nil {
				var existing AttemptState
				if uerr := json.Unmarshal(aObj.Data, &existing); uerr == nil && existing.AttemptID == attempt.AttemptID {
					return g.executeWinnerSplit(ctx, key, rec, ver, attempt, force)
				}
			}
		}
		if !errors.Is(claimErr, ErrConflict) {
			return GrantRecord{}, claimErr
		}

		// Another replica already claimed (Generation, RetryEpoch). Track
		// takeover timing on our local monotonic clock from first observation
		// of the attempt, waiting longer than AttemptTTL + publish write time
		// so a slow IdP answer near AttemptTTL still has time to publish.
		observedStart := g.now()
		// Start both clocks together. A slow conditional create or read must
		// not consume part of the time needed to record an unknown outcome.
		if deadline.IsZero() {
			deadline = observedStart.Add(g.WaitTimeout)
		}
		takeoverAfter := g.takeoverTimeout()
		poll := g.PollInterval
		if poll <= 0 {
			poll = 50 * time.Millisecond
		}
		maxPoll := min(time.Second, max(g.AttemptTTL/4, poll))
		for {
			if g.now().Sub(observedStart) >= takeoverAfter {
				latest, latestVer, lerr := load()
				if lerr == nil && latest.Generation > rec.Generation && latest.Status == GrantActive {
					return latest, nil
				}
				if lerr == nil && latest.Generation == rec.Generation && latest.RetryEpoch == rec.RetryEpoch && latest.Status == GrantActive {
					var prevAttemptID string
					if aObj, aerr := g.Store.Get(ctx, aKey); aerr == nil {
						var prevAttempt AttemptState
						if uerr := json.Unmarshal(aObj.Data, &prevAttempt); uerr == nil {
							prevAttemptID = prevAttempt.AttemptID
						}
					}
					updated, _ := g.markUncertain(ctx, id, latest, latestVer, prevAttemptID, "previous refresh attempt expired with unknown IdP outcome")
					if !force && updated.AccessToken != "" && updated.ExpiresAt.After(g.now()) {
						return updated, nil
					}
					return updated, g.uncertainError(updated, "previous refresh attempt timed out with unknown outcome")
				}
				break
			}
			if g.now().After(deadline) {
				return GrantRecord{}, fmt.Errorf("%w: timed out waiting for peer refresh", ErrTransientRefresh)
			}
			wait := poll
			if rem := takeoverAfter - g.now().Sub(observedStart); rem > 0 && rem < wait {
				wait = rem
			}
			select {
			case <-ctx.Done():
				return GrantRecord{}, ctx.Err()
			case <-time.After(wait):
			}
			if poll < maxPoll {
				poll = min(poll*2, maxPoll)
			}
			latest, _, lerr := load()
			if lerr != nil {
				continue
			}
			if rerr := g.checkRevocations(id, key, latest); rerr != nil {
				g.evictCache(id)
				return GrantRecord{}, g.revocationError(rerr)
			}
			if latest.Status == GrantUncertain {
				if !force && latest.AccessToken != "" && latest.ExpiresAt.After(g.now()) {
					return latest, nil
				}
				return latest, g.uncertainError(latest, latest.StatusReason)
			}
			if latest.Status != GrantActive {
				return GrantRecord{}, fmt.Errorf("%w: grant status=%s (%s)", ErrReauthRequired, latest.Status, latest.StatusReason)
			}
			if latest.Generation > rec.Generation && (force || latest.ExpiresAt.After(g.now())) {
				return latest, nil
			}
			if latest.RetryEpoch != rec.RetryEpoch {
				// Winner hit a not-sent error and bumped RetryEpoch/NextRetryAt.
				break
			}
		}
	}
}

func (g *GrantOwner) checkWinner(cur, orig GrantRecord, attemptID string) error {
	if cur.Status == GrantRevoked && orig.Key.isBrowserGrant() {
		return g.revocationError(ErrSessionRevoked)
	}
	if cur.DeletedAt == nil && cur.Generation == orig.Generation {
		if cur.Status == GrantActive || cur.Status == GrantUncertain && (cur.LastAttemptID == "" || cur.LastAttemptID == attemptID) {
			return nil
		}
	}
	return fmt.Errorf("%w: grant %s during refresh (%s)", ErrReauthRequired, cur.Status, cur.StatusReason)
}

func (g *GrantOwner) executeWinnerSplit(
	ctx context.Context,
	key GrantKey,
	rec GrantRecord,
	ver string,
	attempt AttemptState,
	force bool,
) (GrantRecord, error) {
	id := key.ID()
	if attempt.AttemptID != "" {
		g.localAttempts.Store(attempt.AttemptID, struct{}{})
		defer g.localAttempts.Delete(attempt.AttemptID)
	}

	// Detach the won IdP exchange from caller cancellation while keeping context
	// values (trace, metadata, expiry). Start the post-exchange storage save
	// deadline ONLY AFTER the provider answers so a slow 29s IdP response plus
	// a transient bucket outage never drops the rotated refresh token.
	exCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), g.AttemptTTL)
	defer cancel()

	res, exErr := g.Exchanger.Exchange(exCtx, key, rec.RefreshToken)
	if exErr != nil {
		errWriteCtx, errWriteCancel := context.WithTimeout(context.WithoutCancel(ctx), max(g.WaitTimeout, 30*time.Second))
		defer errWriteCancel()
		var ee *ExchangeError
		if errors.As(exErr, &ee) {
			switch ee.Outcome {
			case OutcomeRefused:
				_ = g.markReauthRequired(errWriteCtx, id, rec, ver, "idp permanently rejected refresh token: "+ee.Error())
				return GrantRecord{}, fmt.Errorf("%w: %w", ErrReauthRequired, ee)
			case OutcomeNotSent:
				// Definite not-sent failure (pre-send dial/DNS/TLS/lookup error or HTTP 429):
				// advance RetryEpoch and persist shared NextRetryAt backoff in one write.
				now := g.now().UTC()
				wait := ee.RetryAfter
				if wait <= 0 {
					wait = g.NotSentBackoff
				}
				maxWait := g.MaxRetryAfter
				if maxWait <= 0 {
					maxWait = 30 * time.Second
				}
				if wait > maxWait {
					wait = maxWait
				}
				next := rec
				next.RetryEpoch++
				if wait > 0 {
					next.NextRetryAt = now.Add(wait)
				}
				next.UpdatedAt = now
				if _, werr := g.writeGrant(errWriteCtx, id, ver, next); werr == nil {
					g.putCache(id, next)
				}
				if !force && next.AccessToken != "" && next.ExpiresAt.After(now) {
					return next, nil
				}
				return GrantRecord{}, fmt.Errorf("%w: %w", ErrTransientRefresh, ee)
			}
		}
		// Never replay a potentially-consumed refresh token; preserve any
		// unexpired access token until it expires, then require sign-in.
		updated, _ := g.markUncertain(errWriteCtx, id, rec, ver, attempt.AttemptID, "uncertain IdP refresh outcome: "+exErr.Error())
		if !force && updated.AccessToken != "" && updated.ExpiresAt.After(g.now()) {
			return updated, nil
		}
		return updated, g.uncertainError(updated, "uncertain exchange: "+exErr.Error())
	}

	writeCtx, writeCancel := context.WithTimeout(context.WithoutCancel(ctx), g.publishTimeout())
	defer writeCancel()

	// Publish only if the grant still matches the original read (or a peer's
	// timeout GrantUncertain for this exact generation and attempt). Preserve
	// immutable IssuedAt/SessionID/Issuer/IDPSessionID and advance
	// RecordExpiresAt in the same single conditional write when requested.
	now := g.now().UTC()
	updated := rec
	updated.Status = GrantActive
	updated.StatusReason = ""
	updated.Generation = rec.Generation + 1
	updated.RetryEpoch = 0
	updated.NextRetryAt = time.Time{}
	updated.AccessToken = res.AccessToken
	updated.RefreshToken = res.RefreshToken
	if !res.ExpiresAt.IsZero() {
		updated.ExpiresAt = res.ExpiresAt.UTC()
	} else {
		updated.ExpiresAt = now.Add(res.ExpiresIn)
	}
	desiredExp := grantRecordExpiryFromContext(ctx)
	if rec.RollingTTL > 0 {
		if rolled := now.Add(rec.RollingTTL); rolled.After(desiredExp) {
			desiredExp = rolled
		}
	}
	if !desiredExp.IsZero() && updated.RecordExpiresAt.Before(desiredExp) {
		updated.RecordExpiresAt = grantWriteExpiry(now, desiredExp)
	}
	updated.LastAttemptID = attempt.AttemptID
	updated.Extra = res.Extra
	updated.UpdatedAt = now

	curVer := ver
	// Re-check authoritative grant before conditional publish so a logout or
	// superseding write aborts cleanly without an extra write, and so a peer's
	// timeout GrantUncertain for this exact (Generation, AttemptID) is reclaimed.
	if pre, preVer, preErr := g.loadGrant(writeCtx, id); preErr == nil {
		if pre.Generation > rec.Generation {
			g.putCache(id, pre)
			return pre, nil
		}
		if err := g.checkWinner(pre, rec, attempt.AttemptID); err != nil {
			return GrantRecord{}, err
		}
		curVer = preVer
	}

	// Retry failed publish inside writeCtx with LastAttemptID read-back so a
	// transient or ambiguous bucket failure never drops a newly rotated token.
	backoff := 50 * time.Millisecond
	var lastErr error
	for {
		if _, putErr := g.writeGrant(writeCtx, id, curVer, updated); putErr == nil {
			g.putCache(id, updated)
			return updated, nil
		} else {
			lastErr = putErr
		}

		latest, latestVer, getErr := g.loadGrant(writeCtx, id)
		if getErr == nil {
			if latest.LastAttemptID == attempt.AttemptID && latest.Status == GrantActive {
				g.putCache(id, latest)
				return latest, nil
			}
			if latest.Generation > rec.Generation {
				g.putCache(id, latest)
				return latest, nil
			}
			if err := g.checkWinner(latest, rec, attempt.AttemptID); err != nil {
				return GrantRecord{}, err
			}
			curVer = latestVer
		}

		select {
		case <-writeCtx.Done():
			return GrantRecord{}, fmt.Errorf("statecas: publish rotated credential failed: %w", lastErr)
		case <-time.After(backoff):
		}
		if backoff < 800*time.Millisecond {
			backoff = min(backoff*2, 800*time.Millisecond)
		}
	}
}

func (g *GrantOwner) markUncertain(ctx context.Context, id string, rec GrantRecord, ver, attemptID, reason string) (GrantRecord, error) {
	updated := rec
	updated.Status = GrantUncertain
	updated.StatusReason = reason
	updated.RefreshToken = ""
	// Always overwrite LastAttemptID (clearing any prior generation's attempt ID
	// when attemptID is empty because the attempt object could not be read).
	updated.LastAttemptID = attemptID
	updated.UpdatedAt = g.now().UTC()
	_, err := g.writeGrant(ctx, id, ver, updated)
	if err == nil {
		g.putCache(id, updated)
		return updated, nil
	}
	g.evictCache(id)
	return updated, err
}

func (g *GrantOwner) markReauthRequired(ctx context.Context, id string, rec GrantRecord, ver, reason string) error {
	updated := rec
	updated.Status = GrantReauthRequired
	updated.StatusReason = reason
	updated.AccessToken = ""
	updated.RefreshToken = ""
	updated.Extra = nil
	updated.UpdatedAt = g.now().UTC()
	_, err := g.writeGrant(ctx, id, ver, updated)
	if err == nil {
		g.putCache(id, updated)
	}
	return err
}

func (g *GrantOwner) checkRevocations(id string, key GrantKey, rec GrantRecord) error {
	if g.Revocations == nil {
		return nil
	}
	issuedAt := rec.IssuedAt
	if issuedAt.IsZero() {
		issuedAt = rec.UpdatedAt
	}
	// Check per-generation grant revocation tombstone (id:gN).
	if err := g.Revocations.Check(fmt.Sprintf("%s:g%d", id, rec.Generation), key.ViewerID, rec.Issuer, rec.IDPSessionID, issuedAt); err != nil {
		return err
	}
	// Check bound browser session ID if present.
	if rec.SessionID != "" {
		if err := g.Revocations.Check(rec.SessionID, key.ViewerID, rec.Issuer, rec.IDPSessionID, issuedAt); err != nil {
			return err
		}
	}
	return nil
}

// HasRemotePendingAttempt reports whether the backing store is reachable and
// either the grant is already uncertain/reauth-required or an attempt not
// executing in this process (another replica, or a prior crashed process even
// if a restarted container reused the same ReplicaID) holds the next rotation.
// Store errors are returned so callers keep ordinary dependency outages
// distinct from pending external owners.
func (g *GrantOwner) HasRemotePendingAttempt(ctx context.Context, key GrantKey) (bool, error) {
	id := key.ID()
	gen, retry := uint64(1), uint64(0)
	rec, _, err := g.loadGrant(ctx, id)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return false, err
	}
	if err == nil {
		if rec.Status == GrantUncertain || rec.Status == GrantReauthRequired {
			return true, nil
		}
		if rec.Status == GrantActive && !g.RefreshDue(rec, g.now()) {
			return false, nil
		}
		gen, retry = rec.Generation, rec.RetryEpoch
	}
	obj, err := g.Store.Get(ctx, splitAttemptKey(id, gen, retry))
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var attempt AttemptState
	if err := json.Unmarshal(obj.Data, &attempt); err != nil {
		return false, err
	}
	if attempt.AttemptID == "" {
		return false, nil
	}
	_, ownedLocally := g.localAttempts.Load(attempt.AttemptID)
	return !ownedLocally, nil
}
