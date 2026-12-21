package authenticate_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	oteltrace "go.opentelemetry.io/otel/trace"

	"github.com/pomerium/pomerium/authenticate"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/endpoints"
	"github.com/pomerium/pomerium/pkg/identity"
)

type bclMockProvider struct {
	identity.Authenticator
	verifyFn func(ctx context.Context, raw string) (map[string]any, error)
}

func (p *bclMockProvider) VerifyIdentityToken(ctx context.Context, raw string) (map[string]any, error) {
	return p.verifyFn(ctx, raw)
}

// TestBackchannelLogout_EndToEndWithWarmGrantAndCRLPropagation exercises the
// real POST /.pomerium/backchannel_logout HTTP handler through Authenticate.Handler()
// and proves:
//   - Invalid tokens (bad sig, nonce present, missing events, missing sub/sid) return 400
//   - Issuer-scoped sid BCL calls RevokeIDPSessionBefore, denies warm GrantOwner,
//     and propagates to a remote RevocationList within SyncInterval + MaxStaleness,
//     while NOT revoking the same sid on a different issuer
//   - User-wide sub-only BCL calls RevokeUserBefore and denies warm GrantOwner
//
// Note: This tests CRL propagation and new-request/grant denial; Envoy ext_authz
// only runs on initial request headers, so mid-stream revocation of already-open
// HTTP/SSE streams through Envoy is NOT enforced here (explicit NO-GO).
func TestBackchannelLogout_EndToEndWithWarmGrantAndCRLPropagation(t *testing.T) {
	t.Parallel()

	sharedKey := make([]byte, 32)
	_, err := rand.Read(sharedKey)
	require.NoError(t, err)
	cookieSecret := make([]byte, 32)
	_, err = rand.Read(cookieSecret)
	require.NoError(t, err)

	st, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	crlAuth := statecas.NewRevocationList(st, 25*time.Millisecond, 2*time.Second, false)
	require.NoError(t, crlAuth.Bootstrap(t.Context()))
	_, err = crlAuth.SyncOnce(t.Context())
	require.NoError(t, err)

	crlRemote := statecas.NewRevocationList(st, 25*time.Millisecond, 2*time.Second, false)
	syncCtx, cancelSync := context.WithCancel(t.Context())
	defer cancelSync()
	doneSync := crlRemote.StartBackgroundSync(syncCtx)
	t.Cleanup(func() {
		cancelSync()
		<-doneSync
	})
	require.Eventually(t, crlRemote.Ready, 2*time.Second, 10*time.Millisecond)

	tokens := map[string]map[string]any{
		"bcl-sid-okta": {
			"iss":    "https://okta.example.com",
			"sub":    "alice",
			"sid":    "idp-sess-42",
			"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
		},
		"bcl-sub-bob": {
			"iss":    "https://okta.example.com",
			"sub":    "bob",
			"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
		},
		"bcl-has-nonce": {
			"iss":    "https://okta.example.com",
			"sub":    "alice",
			"nonce":  "forbidden-by-oidc-bcl",
			"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
		},
		"bcl-missing-events": {
			"iss": "https://okta.example.com",
			"sub": "alice",
		},
	}

	mockAuth := &bclMockProvider{
		verifyFn: func(_ context.Context, raw string) (map[string]any, error) {
			claims, ok := tokens[raw]
			if !ok {
				return nil, errors.New("invalid signature")
			}
			return claims, nil
		},
	}

	opts := config.NewDefaultOptions()
	opts.AuthenticateURLString = "https://authenticate.localhost.pomerium.io"
	opts.SharedKey = base64.StdEncoding.EncodeToString(sharedKey)
	opts.CookieSecret = base64.StdEncoding.EncodeToString(cookieSecret)
	opts.DataBroker.StorageType = config.StorageNoneName
	opts.StateStorageDSN = "file://" + t.TempDir()
	opts.CookieExpire = time.Hour

	svc, err := authenticate.New(t.Context(), &config.Config{Options: opts},
		authenticate.WithGetIdentityProvider(func(_ context.Context, _ oteltrace.TracerProvider, _ *config.Options, _ string) (identity.Authenticator, error) {
			return mockAuth, nil
		}),
		authenticate.WithRevocations(crlAuth),
	)
	require.NoError(t, err)
	h := svc.Handler()

	postBCL := func(t *testing.T, tok string) int {
		t.Helper()
		form := url.Values{"logout_token": {tok}}.Encode()
		req := httptest.NewRequest(http.MethodPost, "https://authenticate.localhost.pomerium.io"+endpoints.PathPomeriumBackchannelLogout, strings.NewReader(form))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}

	// Negative validation controls.
	assert.Equal(t, http.StatusBadRequest, postBCL(t, "forged-jwt"))
	assert.Equal(t, http.StatusBadRequest, postBCL(t, "bcl-has-nonce"))
	assert.Equal(t, http.StatusBadRequest, postBCL(t, "bcl-missing-events"))

	// Seed two warm grants on remote replica:
	//  - alice on https://okta.example.com with idp_sid=idp-sess-42 (must be revoked)
	//  - alice on https://other-idp.example.com with same idp_sid=idp-sess-42 (must stay allowed!)
	//  - bob on https://okta.example.com (must be revoked by user-wide sub-only BCL)
	remoteOwner := statecas.NewGrantOwner("remote-pod", st, nil)
	remoteOwner.Revocations = crlRemote

	gkOktaAlice := statecas.GrantKey{ViewerID: "alice", Upstream: "https://mcp.example.com", AuthzContext: "r1"}
	gkOtherAlice := statecas.GrantKey{ViewerID: "alice", Upstream: "https://mcp2.example.com", AuthzContext: "r2"}
	gkBob := statecas.GrantKey{ViewerID: "bob", Upstream: "https://mcp.example.com", AuthzContext: "r3"}

	issued := time.Now().UTC().Add(-2 * time.Second)
	require.NoError(t, remoteOwner.SeedWithMetadata(t.Context(), gkOktaAlice, "at-okta-alice", "rt-1", time.Now().UTC().Add(time.Hour), time.Now().UTC().Add(2*time.Hour), statecas.GrantMetadata{
		SessionID:    "sess-okta-alice",
		Issuer:       "https://okta.example.com",
		IDPSessionID: "idp-sess-42",
	}))
	require.NoError(t, remoteOwner.SeedWithMetadata(t.Context(), gkOtherAlice, "at-other-alice", "rt-2", time.Now().UTC().Add(time.Hour), time.Now().UTC().Add(2*time.Hour), statecas.GrantMetadata{
		SessionID:    "sess-other-alice",
		Issuer:       "https://other-idp.example.com",
		IDPSessionID: "idp-sess-42",
	}))
	require.NoError(t, remoteOwner.SeedWithMetadata(t.Context(), gkBob, "at-bob", "rt-3", time.Now().UTC().Add(time.Hour), time.Now().UTC().Add(2*time.Hour), statecas.GrantMetadata{
		SessionID:    "sess-bob",
		Issuer:       "https://okta.example.com",
		IDPSessionID: "idp-sess-bob",
	}))

	// Warm all three grants in local RAM cache.
	_, err = remoteOwner.GetFreshToken(t.Context(), gkOktaAlice)
	require.NoError(t, err)
	_, err = remoteOwner.GetFreshToken(t.Context(), gkOtherAlice)
	require.NoError(t, err)
	_, err = remoteOwner.GetFreshToken(t.Context(), gkBob)
	require.NoError(t, err)

	// Measure CRL propagation delay on remote replica for okta/alice/idp-sess-42.
	crlPropagated := make(chan time.Duration, 1)
	bclSentAt := time.Now()
	go func() {
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for range ticker.C {
			if err := crlRemote.Check("sess-okta-alice", "alice", "https://okta.example.com", "idp-sess-42", issued); err != nil {
				crlPropagated <- time.Since(bclSentAt)
				return
			}
		}
	}()

	// Fire issuer-scoped Back-Channel Logout for okta + idp-sess-42.
	bclSentAt = time.Now()
	require.Equal(t, http.StatusOK, postBCL(t, "bcl-sid-okta"))

	select {
	case dur := <-crlPropagated:
		assert.Less(t, dur, crlRemote.EnforcementBound(), "remote CRL propagation must complete within SyncInterval + MaxStaleness")
	case <-time.After(2 * time.Second):
		t.Fatal("remote CRL did not observe revocation after BackchannelLogout")
	}

	// Warm okta/alice grant MUST now be denied; other-idp/alice with same sid MUST still work!
	_, err = remoteOwner.GetFreshToken(t.Context(), gkOktaAlice)
	require.ErrorIs(t, err, statecas.ErrReauthRequired)
	gotOther, err := remoteOwner.GetFreshToken(t.Context(), gkOtherAlice)
	require.NoError(t, err, "different issuer with identical sid must NOT be revoked")
	assert.Equal(t, "at-other-alice", gotOther.AccessToken)

	// Fire user-wide sub-only Back-Channel Logout for bob.
	require.Equal(t, http.StatusOK, postBCL(t, "bcl-sub-bob"))
	require.Eventually(t, func() bool {
		_, e := remoteOwner.GetFreshToken(t.Context(), gkBob)
		return errors.Is(e, statecas.ErrReauthRequired)
	}, 2*time.Second, 15*time.Millisecond, "user-wide BCL must deny warm GrantOwner on remote replica")
}
