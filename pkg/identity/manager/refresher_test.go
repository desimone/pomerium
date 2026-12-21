package manager_test

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/identity"
	idstate "github.com/pomerium/pomerium/pkg/identity/identity"
	"github.com/pomerium/pomerium/pkg/identity/manager"
)

type fakeAuthenticator struct {
	identity.Authenticator
	refreshFn        func(context.Context, *oauth2.Token, idstate.State) (*oauth2.Token, error)
	updateUserInfoFn func(context.Context, *oauth2.Token, any) error
}

func (f *fakeAuthenticator) Refresh(ctx context.Context, t *oauth2.Token, s idstate.State) (*oauth2.Token, error) {
	return f.refreshFn(ctx, t, s)
}

func (f *fakeAuthenticator) UpdateUserInfo(ctx context.Context, t *oauth2.Token, v any) error {
	return f.updateUserInfoFn(ctx, t, v)
}

func TestSessionRefresher_IdentityOnlySkipsRotation_UserInfoAndLogoutDuringRefresh(t *testing.T) {
	ctx := t.Context()
	db, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	defer db.Close()

	rev := statecas.NewRevocationList(db, time.Second, time.Minute, true)
	require.NoError(t, rev.Bootstrap(ctx))
	cache, err := statecas.NewSessionCache(ctx, rev)
	require.NoError(t, err)

	var refreshCalls, userInfoCalls atomic.Int32
	blockRefresh := make(chan struct{})
	inRefresh := make(chan struct{})
	var blockOnce sync.Once

	auth := &fakeAuthenticator{
		refreshFn: func(_ context.Context, t *oauth2.Token, _ idstate.State) (*oauth2.Token, error) {
			n := refreshCalls.Add(1)
			if n == 2 {
				blockOnce.Do(func() { close(inRefresh) })
				<-blockRefresh
			}
			return &oauth2.Token{
				AccessToken:  "at-rotated-" + t.RefreshToken,
				RefreshToken: "rt-next-" + t.RefreshToken,
				Expiry:       time.Now().Add(time.Hour),
			}, nil
		},
		updateUserInfoFn: func(_ context.Context, _ *oauth2.Token, v any) error {
			userInfoCalls.Add(1)
			if u, ok := v.(interface{ UnmarshalJSON([]byte) error }); ok {
				return u.UnmarshalJSON([]byte(`{"department":"security","email":"alice@example.com"}`))
			}
			return nil
		},
	}

	refresher := manager.NewSessionRefresher(db, "r1", rev,
		manager.WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) {
			return auth, nil
		}),
	)

	h := session.NewHandle("idp")
	h.UserId = "alice"
	s := session.Create(h.IdentityProviderId, h.Id, h.UserId, time.Now(), time.Hour)
	s.OauthToken = &session.OAuthToken{
		AccessToken:  "at-1",
		RefreshToken: "rt-1",
		ExpiresAt:    timestamppb.New(time.Now().Add(-time.Minute)), // expired!
	}
	require.NoError(t, cache.Save(ctx, h, &statecas.SessionView{
		Session: s,
		User:    &user.User{Id: "alice", Email: "alice@example.com"},
	}))

	// 1. Bounded-identity route (needOAuthToken=false, userInfoInterval=0) does NOT rotate token.
	v, err := cache.Get(ctx, h)
	require.NoError(t, err)
	same, err := refresher.RefreshCached(ctx, cache, v, false, false, 0)
	require.NoError(t, err)
	require.Equal(t, v.Revision, same.Revision)
	require.Equal(t, int32(0), refreshCalls.Load())
	require.Equal(t, int32(0), userInfoCalls.Load())

	// 2. Token-bearing + UserInfo-dependent route rotates once and updates UserInfo claims.
	refreshed, err := refresher.RefreshCached(ctx, cache, v, true, true, time.Second)
	require.NoError(t, err)
	require.Equal(t, int32(1), refreshCalls.Load())
	require.Equal(t, int32(1), userInfoCalls.Load())
	require.Equal(t, "at-rotated-rt-1", refreshed.Session.GetOauthToken().GetAccessToken())
	require.Equal(t, "security", refreshed.Session.GetClaims()["department"].GetValues()[0].GetStringValue())

	// 3. Logout during in-flight refresh on a fresh session: logout wins and
	//    revoked session is never resurrected.
	h2 := session.NewHandle("idp")
	h2.UserId = "bob"
	s2 := session.Create(h2.IdentityProviderId, h2.Id, h2.UserId, time.Now(), time.Hour)
	s2.OauthToken = &session.OAuthToken{
		AccessToken:  "at-bob-1",
		RefreshToken: "rt-bob-1",
		ExpiresAt:    timestamppb.New(time.Now().Add(-time.Minute)),
	}
	require.NoError(t, cache.Save(ctx, h2, &statecas.SessionView{
		Session: s2,
		User:    &user.User{Id: "bob", Email: "bob@example.com"},
	}))
	vExp, err := cache.Get(ctx, h2)
	require.NoError(t, err)

	refreshDone := make(chan error, 1)
	go func() {
		_, rerr := refresher.RefreshCached(ctx, cache, vExp, true, false, 0)
		refreshDone <- rerr
	}()
	<-inRefresh
	_, err = cache.Revoke(ctx, h2)
	require.NoError(t, err)
	close(blockRefresh)

	require.ErrorIs(t, <-refreshDone, statecas.ErrSessionRevoked)
	_, err = cache.Get(ctx, h2)
	require.ErrorIs(t, err, statecas.ErrSessionRevoked)
	// The first exchange must not leave a usable grant behind after logout.
	peer := statecas.NewGrantOwner("peer", db, nil)
	grant, err := peer.Get(ctx, manager.SessionGrantKey(s2))
	require.NoError(t, err)
	require.Equal(t, statecas.GrantRevoked, grant.Status)
	require.Empty(t, grant.RefreshToken)
}

func TestSessionRefresher_UserInfoActivityDoesNotMaskStaleness_AndRemovedClaimDoesNotSurviveMerge(t *testing.T) {
	ctx := t.Context()
	db, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	defer db.Close()

	rev := statecas.NewRevocationList(db, time.Second, time.Minute, true)
	require.NoError(t, rev.Bootstrap(ctx))
	replicaA, err := statecas.NewSessionCache(ctx, rev)
	require.NoError(t, err)
	replicaB, err := statecas.NewSessionCache(ctx, rev)
	require.NoError(t, err)

	var clockMu sync.RWMutex
	t0 := time.Now().UTC()
	now := t0
	clock := func() time.Time {
		clockMu.RLock()
		defer clockMu.RUnlock()
		return now
	}
	setClock := func(ts time.Time) {
		clockMu.Lock()
		now = ts.UTC()
		clockMu.Unlock()
	}

	var uiPayload atomic.Value
	uiPayload.Store(`{"email":"alice@example.com","userinfo_clearance":["clearance-alpha"]}`)
	var userInfoCalls atomic.Int32
	auth := &fakeAuthenticator{
		refreshFn: func(_ context.Context, _ *oauth2.Token, _ idstate.State) (*oauth2.Token, error) {
			t.Fatal("unexpected OAuth token refresh while access token is still valid")
			return nil, nil
		},
		updateUserInfoFn: func(_ context.Context, _ *oauth2.Token, v any) error {
			userInfoCalls.Add(1)
			if u, ok := v.(interface{ UnmarshalJSON([]byte) error }); ok {
				return u.UnmarshalJSON([]byte(uiPayload.Load().(string)))
			}
			return nil
		},
	}
	refA := manager.NewSessionRefresher(db, "rep-A", rev,
		manager.WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) { return auth, nil }),
		manager.WithNow(clock),
	)
	refB := manager.NewSessionRefresher(db, "rep-B", rev,
		manager.WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) { return auth, nil }),
		manager.WithNow(clock),
	)

	// Build a minimal verified-style raw ID token carrying an ID-token-only claim ("amr")
	// while "userinfo_clearance" is present ONLY in UserInfo.
	idPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"alice","amr":["pwd"]}`))
	rawIDToken := "eyJhbGciOiJSUzI1NiJ9." + idPayload + ".sig"

	h := session.NewHandle("idp")
	h.UserId = "alice"
	s := session.Create("idp", h.Id, "alice", t0, time.Hour)
	s.SetRawIDToken(rawIDToken)
	s.OauthToken = &session.OAuthToken{
		AccessToken:  "at-valid",
		RefreshToken: "rt-1",
		ExpiresAt:    timestamppb.New(t0.Add(time.Hour)),
	}
	s.UserInfoClaimKeys = []string{"userinfo_clearance", "email"}
	s.AddClaims(identity.Claims{
		"amr":                []any{"pwd"},
		"userinfo_clearance": []any{"clearance-alpha"},
		"email":              "alice@example.com",
	}.Flatten())
	u := &user.User{Id: "alice", Email: "alice@example.com"}
	u.PopulateFromClaims(map[string]any{
		"userinfo_clearance": []any{"clearance-alpha"},
		"email":              "alice@example.com",
	})
	require.NoError(t, replicaA.Save(ctx, h, &statecas.SessionView{
		Session:             s,
		User:                u,
		LastAccessedAt:      t0,
		UserInfoRefreshedAt: t0,
	}))

	// Warm replica B with revision 1 (carrying userinfo_clearance).
	vBInit, err := replicaB.Get(ctx, h)
	require.NoError(t, err)
	require.NotNil(t, vBInit.Session.GetClaims()["userinfo_clearance"])

	// Simulate continuous strict-idle activity advancing AccessedAt at +1.5s and +2.7s
	// (strictly keeping AccessedAt fresh inside 3s interval while UserInfoRefreshedAt ages).
	vA, err := replicaA.Get(ctx, h)
	require.NoError(t, err)
	vA, err = replicaA.EnforceStrictIdle(ctx, vA, 12*time.Second, t0.Add(1500*time.Millisecond))
	require.NoError(t, err)
	vA, err = replicaA.EnforceStrictIdle(ctx, vA, 12*time.Second, t0.Add(2700*time.Millisecond))
	require.NoError(t, err)
	require.True(t, vA.UserInfoRefreshedAt.Equal(t0), "strict-idle activity must NOT advance UserInfoRefreshedAt")

	// Remove userinfo_clearance from Keycloak UserInfo response and cross the 3s bound at +3.1s.
	uiPayload.Store(`{"email":"alice@example.com"}`)
	setClock(t0.Add(3100 * time.Millisecond))

	// Even though AccessedAt was updated only 400ms ago, UserInfoRefreshedAt is 3.1s old (>= 3s).
	refreshedA, err := refA.RefreshCached(ctx, replicaA, vA, false, true, 3*time.Second)
	require.NoError(t, err)
	require.Equal(t, int32(1), userInfoCalls.Load(), "activity must NOT mask UserInfo staleness")
	require.Nil(t, refreshedA.Session.GetClaims()["userinfo_clearance"], "deleted UserInfo claim must not survive in Session.Claims")
	require.Nil(t, refreshedA.User.GetClaims()["userinfo_clearance"], "deleted UserInfo claim must not survive in User.Claims")
	require.NotNil(t, refreshedA.Session.GetClaims()["amr"], "ID-token-only claim must still be preserved")

	// Replica B (still holding warm revision 1) sees staleness, reads authoritative
	// revision committed by Replica A, and drops the removed claim with ZERO second UserInfo call.
	refreshedB, err := refB.RefreshCached(ctx, replicaB, vBInit, false, true, 3*time.Second)
	require.NoError(t, err)
	require.Equal(t, int32(1), userInfoCalls.Load(), "Replica B must observe Replica A's fresher commit without a duplicate UserInfo call")
	require.Nil(t, refreshedB.Session.GetClaims()["userinfo_clearance"])
	require.Nil(t, refreshedB.User.GetClaims()["userinfo_clearance"])

	// Competing strict-idle write during a held UserInfo refresh: Replica A holds
	// /userinfo while Replica B commits an idle-activity update carrying old claims.
	// RefreshCached must NOT swallow ErrConflict and return stale claims; it must
	// reapply the fresh UserInfo response onto the winning revision without a
	// second UserInfo call.
	hRace := session.NewHandle("idp")
	hRace.UserId = "carol"
	sRace := session.Create("idp", hRace.Id, "carol", t0, time.Hour)
	sRace.SetRawIDToken(rawIDToken)
	sRace.OauthToken = &session.OAuthToken{
		AccessToken:  "at-carol-valid",
		RefreshToken: "rt-carol-1",
		ExpiresAt:    timestamppb.New(t0.Add(time.Hour)),
	}
	sRace.UserInfoClaimKeys = []string{"userinfo_clearance", "email"}
	sRace.AddClaims(identity.Claims{
		"amr":                []any{"pwd"},
		"userinfo_clearance": []any{"clearance-alpha"},
		"email":              "carol@example.com",
	}.Flatten())
	uRace := &user.User{Id: "carol", Email: "carol@example.com"}
	uRace.PopulateFromClaims(map[string]any{
		"userinfo_clearance": []any{"clearance-alpha"},
		"email":              "carol@example.com",
	})
	require.NoError(t, replicaA.Save(ctx, hRace, &statecas.SessionView{
		Session:             sRace,
		User:                uRace,
		LastAccessedAt:      t0,
		UserInfoRefreshedAt: t0,
	}))

	inUI := make(chan struct{})
	releaseUI := make(chan struct{})
	var uiRaceCalls atomic.Int32
	raceAuth := &fakeAuthenticator{
		refreshFn: func(_ context.Context, _ *oauth2.Token, _ idstate.State) (*oauth2.Token, error) {
			t.Fatal("unexpected OAuth refresh during UserInfo conflict test")
			return nil, nil
		},
		updateUserInfoFn: func(_ context.Context, _ *oauth2.Token, v any) error {
			if uiRaceCalls.Add(1) == 1 {
				close(inUI)
				<-releaseUI
			}
			if u, ok := v.(interface{ UnmarshalJSON([]byte) error }); ok {
				return u.UnmarshalJSON([]byte(`{"email":"carol@example.com"}`))
			}
			return nil
		},
	}
	refRaceA := manager.NewSessionRefresher(db, "rep-race-A", rev,
		manager.WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) { return raceAuth, nil }),
		manager.WithNow(clock),
	)

	vRaceA, err := replicaA.Get(ctx, hRace)
	require.NoError(t, err)
	vRaceB, err := replicaB.Get(ctx, hRace)
	require.NoError(t, err)

	setClock(t0.Add(3100 * time.Millisecond))
	var gotRace *statecas.SessionView
	var errRace error
	var wg sync.WaitGroup
	wg.Go(func() {
		gotRace, errRace = refRaceA.RefreshCached(ctx, replicaA, vRaceA, false, true, 3*time.Second)
	})
	<-inUI
	// Commit a competing strict-idle activity update on Replica B while /userinfo is held.
	idleAt := t0.Add(3200 * time.Millisecond)
	_, err = replicaB.EnforceStrictIdle(ctx, vRaceB, 12*time.Second, idleAt)
	require.NoError(t, err)
	close(releaseUI)
	wg.Wait()

	require.NoError(t, errRace)
	require.Equal(t, int32(1), uiRaceCalls.Load(), "ErrConflict reapply must not issue a second UserInfo call")
	require.Nil(t, gotRace.Session.GetClaims()["userinfo_clearance"], "competing idle write must NOT win with old UserInfo claims")
	require.Nil(t, gotRace.User.GetClaims()["userinfo_clearance"])
	require.NotNil(t, gotRace.Session.GetClaims()["amr"])
	require.True(t, gotRace.LastAccessedAt.Equal(idleAt), "newer competing LastAccessedAt must be preserved")
}

func TestSessionRefresher_PreSendRetry_UnknownContinueUntilExpiry_DefiniteRefusalImmediate(t *testing.T) {
	ctx := t.Context()
	db, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	defer func() { _ = db.Close() }()

	rev := statecas.NewRevocationList(db, time.Hour, time.Hour, false)
	require.NoError(t, rev.Bootstrap(ctx))
	cache, err := statecas.NewSessionCache(ctx, rev)
	require.NoError(t, err)

	base := time.Now().UTC().Truncate(time.Second)
	var clockMu sync.Mutex
	cur := base
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return cur
	}
	setClock := func(ts time.Time) {
		clockMu.Lock()
		cur = ts
		clockMu.Unlock()
	}

	saveSess := func(sid string, atExp time.Time) (*session.Handle, *statecas.SessionView) {
		h := &session.Handle{Id: sid, UserId: "u-" + sid, IdentityProviderId: "idp-1"}
		s := session.New("idp-1", sid)
		s.UserId = h.UserId
		s.IssuedAt = timestamppb.New(cur)
		s.AccessedAt = timestamppb.New(cur)
		s.ExpiresAt = timestamppb.New(cur.Add(time.Hour))
		s.IdToken = &session.IDToken{Issuer: "https://idp.example", IssuedAt: timestamppb.New(cur)}
		s.OauthToken = &session.OAuthToken{
			AccessToken:  "at-init-" + sid,
			RefreshToken: "rt-init-" + sid,
			ExpiresAt:    timestamppb.New(atExp),
		}
		require.NoError(t, cache.Save(ctx, h, &statecas.SessionView{
			Session: s,
			User:    &user.User{Id: h.UserId, Email: sid + "@example.com"},
		}))
		v, gerr := cache.Get(ctx, h)
		require.NoError(t, gerr)
		return h, v
	}

	// 1. Clear pre-send failure (dial ECONNREFUSED before sending): keep session & retry.
	t.Run("pre-send failure keeps session and retries cleanly", func(t *testing.T) {
		setClock(base)
		h, v := saveSess("sess-presend", base.Add(15*time.Second))
		var calls atomic.Int32
		auth := &fakeAuthenticator{
			refreshFn: func(_ context.Context, tok *oauth2.Token, _ idstate.State) (*oauth2.Token, error) {
				if calls.Add(1) == 1 {
					return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
				}
				return &oauth2.Token{
					AccessToken:  "at-rotated",
					RefreshToken: "rt-rotated",
					Expiry:       clock().Add(15 * time.Second),
				}, nil
			},
		}
		ref := manager.NewSessionRefresher(db, "rep-presend", rev,
			manager.WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) { return auth, nil }),
			manager.WithNow(clock),
		)
		// At t=13s (within 3s grace, before 15s AT expiry): early refresh runs
		// asynchronously without blocking; pre-send dial error keeps session alive.
		setClock(cur.Add(13 * time.Second))
		kept, rerr := ref.RefreshCached(ctx, cache, v, true, false, 0)
		require.NoError(t, rerr)
		require.Equal(t, "at-init-sess-presend", kept.Session.GetOauthToken().GetAccessToken())
		require.Eventually(t, func() bool { return calls.Load() == 1 }, 2*time.Second, 10*time.Millisecond)

		// Advance past R3's 2s shared NotSentBackoff cooldown; next hit retries the SAME refresh token and rotates cleanly.
		setClock(cur.Add(2 * time.Second))
		rotated, rerr := ref.RefreshCached(ctx, cache, kept, true, false, 0)
		require.NoError(t, rerr)
		require.Equal(t, "at-rotated", rotated.Session.GetOauthToken().GetAccessToken())
		require.Equal(t, int32(2), calls.Load())
		_, gerr := cache.Get(ctx, h)
		require.NoError(t, gerr)
	})

	// 2. Post-send unknown outcome (503/drop/timeout): NEVER resend RT, continue until AT expires, then ErrSessionExpired.
	t.Run("unknown post-send outcome never resends RT and continues until AT expires", func(t *testing.T) {
		setClock(base)
		h, v := saveSess("sess-uncertain", base.Add(15*time.Second))
		var calls atomic.Int32
		auth := &fakeAuthenticator{
			refreshFn: func(_ context.Context, _ *oauth2.Token, _ idstate.State) (*oauth2.Token, error) {
				calls.Add(1)
				return nil, &oauth2.RetrieveError{
					Response: &http.Response{StatusCode: http.StatusServiceUnavailable},
					Body:     []byte(`{"error":"temporarily_unavailable"}`),
				}
			},
		}
		ref := manager.NewSessionRefresher(db, "rep-uncertain", rev,
			manager.WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) { return auth, nil }),
			manager.WithNow(clock),
		)
		// At t=13s (2s left on current AT): early refresh runs in background;
		// 503 disables further refresh without resending RT, user continues.
		setClock(cur.Add(13 * time.Second))
		cont, rerr := ref.RefreshCached(ctx, cache, v, true, false, 0)
		require.NoError(t, rerr)
		require.NotNil(t, cont)
		require.Eventually(t, func() bool {
			latest, err := cache.Get(ctx, h)
			return err == nil && latest.Session.GetRefreshDisabled() && latest.Session.GetOauthToken().GetRefreshToken() == ""
		}, 2*time.Second, 10*time.Millisecond)
		require.Equal(t, int32(1), calls.Load())

		// Second request at t=14s: still allowed, ZERO additional IdP calls.
		setClock(cur.Add(1 * time.Second))
		v2, gerr := cache.Get(ctx, h)
		require.NoError(t, gerr)
		cont2, rerr := ref.RefreshCached(ctx, cache, v2, true, false, 0)
		require.NoError(t, rerr)
		require.Equal(t, "at-init-sess-uncertain", cont2.Session.GetOauthToken().GetAccessToken())
		require.Equal(t, int32(1), calls.Load())

		// At t=16s (past current AT expiry): session expired, ZERO additional IdP calls.
		setClock(cur.Add(2 * time.Second))
		require.False(t, clock().Before(cont2.Session.GetExpiresAt().AsTime()))
		require.Equal(t, int32(1), calls.Load())
	})

	// 3. Definite IdP refusal (400 invalid_grant): ends access AT ONCE even before AT expires.
	t.Run("definite IdP refusal ends access immediately", func(t *testing.T) {
		setClock(base)
		h, v := saveSess("sess-refused", base.Add(15*time.Second))
		auth := &fakeAuthenticator{
			refreshFn: func(_ context.Context, _ *oauth2.Token, _ idstate.State) (*oauth2.Token, error) {
				return nil, &oauth2.RetrieveError{
					Response: &http.Response{StatusCode: http.StatusBadRequest},
					Body:     []byte(`{"error":"invalid_grant"}`),
				}
			},
		}
		ref := manager.NewSessionRefresher(db, "rep-refused", rev,
			manager.WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) { return auth, nil }),
			manager.WithNow(clock),
		)
		setClock(cur.Add(13 * time.Second))
		_, _ = ref.RefreshCached(ctx, cache, v, true, false, 0)
		// Background refresh revokes the session immediately even though 2s remain on AT.
		require.Eventually(t, func() bool {
			_, gerr := cache.Get(ctx, h)
			return errors.Is(gerr, statecas.ErrSessionRevoked)
		}, 2*time.Second, 10*time.Millisecond)
	})

	// 4. Local authenticator lookup error (A10): not sent, keeps refresh token for retry.
	t.Run("local authenticator lookup error keeps refresh token", func(t *testing.T) {
		setClock(base)
		h, v := saveSess("sess-auth-lookup-err", base.Add(15*time.Second))
		var failOnce atomic.Bool
		failOnce.Store(true)
		var lookupCalls atomic.Int32
		var refreshCalls atomic.Int32
		auth := &fakeAuthenticator{
			refreshFn: func(_ context.Context, _ *oauth2.Token, _ idstate.State) (*oauth2.Token, error) {
				refreshCalls.Add(1)
				return &oauth2.Token{
					AccessToken:  "at-after-lookup-recovery",
					RefreshToken: "rt-after-lookup-recovery",
					Expiry:       cur.Add(time.Hour),
				}, nil
			},
		}
		ref := manager.NewSessionRefresher(db, "rep-lookup", rev,
			manager.WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) {
				lookupCalls.Add(1)
				if failOnce.CompareAndSwap(true, false) {
					return nil, errors.New("config reload in progress")
				}
				return auth, nil
			}),
			manager.WithNow(clock),
		)
		setClock(cur.Add(13 * time.Second))
		v1, err1 := ref.RefreshCached(ctx, cache, v, true, false, 0)
		require.NoError(t, err1, "pre-send lookup failure before AT expiry must keep session alive")
		require.NotNil(t, v1)
		require.Eventually(t, func() bool { return lookupCalls.Load() == 1 }, 2*time.Second, 10*time.Millisecond)
		require.Equal(t, int32(0), refreshCalls.Load())

		// Advance past R3's 2s shared NotSentBackoff cooldown; session is NOT revoked and retry succeeds.
		setClock(cur.Add(2 * time.Second))
		v2, err2 := ref.RefreshCached(ctx, cache, v1, true, false, 0)
		require.NoError(t, err2)
		require.Equal(t, int32(1), refreshCalls.Load())
		require.Equal(t, "at-after-lookup-recovery", v2.Session.GetOauthToken().GetAccessToken())
		got, gerr := cache.Get(ctx, h)
		require.NoError(t, gerr)
		require.Equal(t, "at-after-lookup-recovery", got.Session.GetOauthToken().GetAccessToken())
	})
}

type blockingGrantPutStore struct {
	statecas.Store
	onGrantPut func(key string)
}

func (b *blockingGrantPutStore) PutIfNoneMatch(ctx context.Context, key string, data []byte) (string, error) {
	if strings.HasPrefix(key, "grants/") && b.onGrantPut != nil {
		b.onGrantPut(key)
	}
	return b.Store.PutIfNoneMatch(ctx, key, data)
}

func (b *blockingGrantPutStore) PutIfMatch(ctx context.Context, key, expectedVersion string, data []byte) (string, error) {
	if strings.HasPrefix(key, "grants/") && b.onGrantPut != nil {
		b.onGrantPut(key)
	}
	return b.Store.PutIfMatch(ctx, key, expectedVersion, data)
}

// TestSessionRefresher_CallerCancellation_DoesNotLoseRotatedToken covers A8:
// closing the first browser tab before the IdP answers or between the IdP
// answer and the bucket write must still save the rotated token with 1 IdP call
// and deliver the refreshed session to waiting requests.
func TestSessionRefresher_CallerCancellation_DoesNotLoseRotatedToken(t *testing.T) {
	for _, cancelPhase := range []string{"before_idp_answer", "between_answer_and_bucket_write"} {
		t.Run(cancelPhase, func(t *testing.T) {
			ctx := t.Context()
			raw, err := statecas.OpenSQLite("memory://")
			require.NoError(t, err)
			defer raw.Close()

			idpEntered := make(chan struct{}, 2)
			idpRelease := make(chan struct{})
			writeEntered := make(chan struct{}, 2)
			writeRelease := make(chan struct{})

			var st statecas.Store = raw
			if cancelPhase == "between_answer_and_bucket_write" {
				var once sync.Once
				st = &blockingGrantPutStore{
					Store: raw,
					onGrantPut: func(_ string) {
						once.Do(func() {
							writeEntered <- struct{}{}
							<-writeRelease
						})
					},
				}
			}

			rev := statecas.NewRevocationList(st, time.Second, time.Minute, true)
			require.NoError(t, rev.Bootstrap(ctx))
			cache, err := statecas.NewSessionCache(ctx, rev)
			require.NoError(t, err)

			now := time.Now().UTC()
			h := session.NewHandle("okta")
			h.Id = "sess-cancel-" + cancelPhase
			h.UserId = "alice"
			s := session.Create("okta", h.Id, "alice", now.Add(-time.Minute), time.Hour)
			s.OauthToken = &session.OAuthToken{
				AccessToken:  "at-expired",
				RefreshToken: "rt-initial",
				ExpiresAt:    timestamppb.New(now.Add(-time.Second)),
			}
			view := &statecas.SessionView{Session: s, User: &user.User{Id: "alice", Email: "alice@example.com"}}
			require.NoError(t, cache.Save(ctx, h, view))

			var idpCalls atomic.Int32
			auth := &fakeAuthenticator{
				refreshFn: func(rctx context.Context, _ *oauth2.Token, _ idstate.State) (*oauth2.Token, error) {
					idpCalls.Add(1)
					idpEntered <- struct{}{}
					select {
					case <-idpRelease:
					case <-rctx.Done():
						return nil, rctx.Err()
					}
					return &oauth2.Token{
						AccessToken:  "at-rotated-ok",
						RefreshToken: "rt-rotated-ok",
						Expiry:       now.Add(time.Hour),
					}, nil
				},
			}
			ref := manager.NewSessionRefresher(st, "rep-cancel", rev,
				manager.WithGetAuthenticator(func(context.Context, string) (identity.Authenticator, error) { return auth, nil }),
			)

			ctx1, cancel1 := context.WithCancel(ctx)
			var err1, err2 error
			var out2 *statecas.SessionView
			var wg sync.WaitGroup

			wg.Go(func() {
				_, err1 = ref.RefreshCached(ctx1, cache, view, true, false, 0)
			})
			<-idpEntered
			wg.Go(func() {
				out2, err2 = ref.RefreshCached(ctx, cache, view, true, false, 0)
			})
			time.Sleep(30 * time.Millisecond)

			if cancelPhase == "before_idp_answer" {
				cancel1()
				time.Sleep(30 * time.Millisecond)
				close(idpRelease)
			} else {
				close(idpRelease)
				<-writeEntered
				cancel1()
				time.Sleep(30 * time.Millisecond)
				close(writeRelease)
			}

			wg.Wait()
			require.ErrorIs(t, err1, context.Canceled)
			require.NoError(t, err2)
			require.NotNil(t, out2)
			require.Equal(t, "at-rotated-ok", out2.Session.GetOauthToken().GetAccessToken())
			require.Equal(t, int32(1), idpCalls.Load(), "must call IdP exactly once")

			persisted, perr := cache.Refresh(ctx, h.Id)
			require.NoError(t, perr)
			require.Equal(t, "at-rotated-ok", persisted.Session.GetOauthToken().GetAccessToken())
		})
	}
}

type transientSessionPutStore struct {
	statecas.Store
	failRemaining atomic.Int32
	sessionPuts   atomic.Int32
}

func (s *transientSessionPutStore) PutIfMatch(ctx context.Context, key, expectedVersion string, data []byte) (string, error) {
	if strings.HasPrefix(key, "sessions/") {
		s.sessionPuts.Add(1)
		if s.failRemaining.Add(-1) >= 0 {
			return "", errors.New("transient 503 session write failure")
		}
	}
	return s.Store.PutIfMatch(ctx, key, expectedVersion, data)
}

func TestSessionRefresher_TokenRefreshPreservesUserInfo_AndSavesOnUserInfoOrStorageFailure(t *testing.T) {
	ctx := t.Context()

	t.Run("token refresh preserves UserInfo claims and does not advance UserInfoCheckedAt", func(t *testing.T) {
		db, err := statecas.OpenSQLite("memory://")
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		rev := statecas.NewRevocationList(db, time.Hour, time.Hour, false)
		require.NoError(t, rev.Bootstrap(ctx))
		cache, err := statecas.NewSessionCache(ctx, rev)
		require.NoError(t, err)

		t0 := time.Now().UTC().Truncate(time.Second)
		var refreshCalls atomic.Int32
		auth := &fakeAuthenticator{
			refreshFn: func(_ context.Context, _ *oauth2.Token, st idstate.State) (*oauth2.Token, error) {
				refreshCalls.Add(1)
				if u, ok := st.(interface{ UnmarshalJSON([]byte) error }); ok {
					require.NoError(t, u.UnmarshalJSON([]byte(`{"sub":"alice","email":"alice@example.com"}`)))
				}
				return &oauth2.Token{
					AccessToken:  "at-rotated",
					RefreshToken: "rt-rotated",
					Expiry:       t0.Add(time.Hour),
				}, nil
			},
		}
		ref := manager.NewSessionRefresher(db, "rep-preserve", rev,
			manager.WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) { return auth, nil }),
			manager.WithNow(func() time.Time { return t0.Add(2 * time.Minute) }),
		)

		h := session.NewHandle("idp")
		h.UserId = "alice"
		s := session.Create("idp", h.Id, "alice", t0, time.Hour)
		s.OauthToken = &session.OAuthToken{
			AccessToken:  "at-1",
			RefreshToken: "rt-1",
			ExpiresAt:    timestamppb.New(t0.Add(time.Minute)),
		}
		s.UserInfoCheckedAt = timestamppb.New(t0)
		s.UserInfoClaimKeys = []string{"groups"}
		s.AddClaims(identity.Claims{"email": "alice@example.com", "groups": []any{"finance"}}.Flatten())
		require.NoError(t, cache.Save(ctx, h, &statecas.SessionView{
			Session: s,
			User:    &user.User{Id: "alice", Email: "alice@example.com", Claims: s.Claims},
		}))

		v, err := cache.Get(ctx, h)
		require.NoError(t, err)
		got, err := ref.RefreshCached(ctx, cache, v, true, false, 0)
		require.NoError(t, err)
		require.Equal(t, int32(1), refreshCalls.Load())
		require.Equal(t, "at-rotated", got.Session.GetOauthToken().GetAccessToken())
		require.Equal(t, []any{"finance"}, got.Session.GetClaims()["groups"].AsSlice(), "token refresh must preserve UserInfo-only claims")
		require.Equal(t, []string{"groups"}, got.Session.GetUserInfoClaimKeys())
		require.True(t, got.Session.GetUserInfoCheckedAt().AsTime().Equal(t0), "token refresh must not advance UserInfoCheckedAt")
	})

	t.Run("UserInfo temporary failure after token refresh still saves new token", func(t *testing.T) {
		db, err := statecas.OpenSQLite("memory://")
		require.NoError(t, err)
		defer func() { _ = db.Close() }()

		rev := statecas.NewRevocationList(db, time.Hour, time.Hour, false)
		require.NoError(t, rev.Bootstrap(ctx))
		cache, err := statecas.NewSessionCache(ctx, rev)
		require.NoError(t, err)

		t0 := time.Now().UTC().Truncate(time.Second)
		var refreshCalls, uiCalls atomic.Int32
		auth := &fakeAuthenticator{
			refreshFn: func(_ context.Context, _ *oauth2.Token, _ idstate.State) (*oauth2.Token, error) {
				refreshCalls.Add(1)
				return &oauth2.Token{
					AccessToken:  "at-saved-despite-ui-fail",
					RefreshToken: "rt-saved-despite-ui-fail",
					Expiry:       t0.Add(time.Hour),
				}, nil
			},
			updateUserInfoFn: func(_ context.Context, _ *oauth2.Token, _ any) error {
				uiCalls.Add(1)
				return context.DeadlineExceeded
			},
		}
		ref := manager.NewSessionRefresher(db, "rep-ui-fail", rev,
			manager.WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) { return auth, nil }),
			manager.WithNow(func() time.Time { return t0.Add(2 * time.Minute) }),
		)

		h := session.NewHandle("idp")
		h.UserId = "bob"
		s := session.Create("idp", h.Id, "bob", t0, time.Hour)
		s.OauthToken = &session.OAuthToken{
			AccessToken:  "at-1",
			RefreshToken: "rt-1",
			ExpiresAt:    timestamppb.New(t0.Add(time.Minute)),
		}
		s.UserInfoCheckedAt = timestamppb.New(t0)
		s.UserInfoClaimKeys = []string{"groups"}
		s.AddClaims(identity.Claims{"groups": []any{"finance"}}.Flatten())
		require.NoError(t, cache.Save(ctx, h, &statecas.SessionView{
			Session: s,
			User:    &user.User{Id: "bob", Claims: s.Claims},
		}))

		v, err := cache.Get(ctx, h)
		require.NoError(t, err)
		_, err = ref.RefreshCached(ctx, cache, v, true, true, time.Second)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, int32(1), refreshCalls.Load())
		require.Equal(t, int32(1), uiCalls.Load())

		saved, gerr := cache.Refresh(ctx, h.Id)
		require.NoError(t, gerr)
		require.Equal(t, "at-saved-despite-ui-fail", saved.Session.GetOauthToken().GetAccessToken())
		require.Equal(t, "rt-saved-despite-ui-fail", saved.Session.GetOauthToken().GetRefreshToken())
		require.Equal(t, []any{"finance"}, saved.Session.GetClaims()["groups"].AsSlice())
		require.True(t, saved.Session.GetUserInfoCheckedAt().AsTime().Equal(t0))
	})

	t.Run("transient storage failure retries session save without a second IdP exchange", func(t *testing.T) {
		mem, err := statecas.OpenSQLite("memory://")
		require.NoError(t, err)
		defer func() { _ = mem.Close() }()
		store := &transientSessionPutStore{Store: mem}

		rev := statecas.NewRevocationList(store, time.Hour, time.Hour, false)
		require.NoError(t, rev.Bootstrap(ctx))
		cache, err := statecas.NewSessionCache(ctx, rev)
		require.NoError(t, err)

		t0 := time.Now().UTC().Truncate(time.Second)
		var refreshCalls atomic.Int32
		auth := &fakeAuthenticator{
			refreshFn: func(_ context.Context, _ *oauth2.Token, _ idstate.State) (*oauth2.Token, error) {
				refreshCalls.Add(1)
				return &oauth2.Token{
					AccessToken:  "at-after-storage-retry",
					RefreshToken: "rt-after-storage-retry",
					Expiry:       t0.Add(time.Hour),
				}, nil
			},
		}
		ref := manager.NewSessionRefresher(store, "rep-storage-retry", rev,
			manager.WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) { return auth, nil }),
			manager.WithNow(func() time.Time { return t0.Add(2 * time.Minute) }),
		)

		h := session.NewHandle("idp")
		h.UserId = "carol"
		s := session.Create("idp", h.Id, "carol", t0, time.Hour)
		s.OauthToken = &session.OAuthToken{
			AccessToken:  "at-1",
			RefreshToken: "rt-1",
			ExpiresAt:    timestamppb.New(t0.Add(time.Minute)),
		}
		require.NoError(t, cache.Save(ctx, h, &statecas.SessionView{
			Session: s,
			User:    &user.User{Id: "carol"},
		}))

		v, err := cache.Get(ctx, h)
		require.NoError(t, err)
		store.failRemaining.Store(2)

		got, err := ref.RefreshCached(ctx, cache, v, true, false, 0)
		require.NoError(t, err)
		require.Equal(t, int32(1), refreshCalls.Load(), "storage retry must not trigger a second IdP exchange")
		require.GreaterOrEqual(t, store.sessionPuts.Load(), int32(3))
		require.Equal(t, "at-after-storage-retry", got.Session.GetOauthToken().GetAccessToken())
	})
}

type blockingReadStore struct {
	statecas.Store
	block   atomic.Bool
	release chan struct{}
}

func (b *blockingReadStore) Get(ctx context.Context, key string) (*statecas.Object, error) {
	if b.block.Load() {
		select {
		case <-b.release:
			return nil, errors.New("store closed during outage")
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return b.Store.Get(ctx, key)
}

func TestRefreshCached_DependencyOutageStaysTransientBeforeDeadline(t *testing.T) {
	ctx := t.Context()
	raw, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	defer raw.Close()

	store := &blockingReadStore{Store: raw, release: make(chan struct{})}
	defer close(store.release)
	rev := statecas.NewRevocationList(store, time.Minute, time.Hour, false)
	require.NoError(t, rev.Bootstrap(ctx))
	cache, err := statecas.NewSessionCache(ctx, rev)
	require.NoError(t, err)

	now := time.Now().UTC()
	h := session.NewHandle("idp")
	h.UserId = "outage-user"
	s := session.Create("idp", h.Id, h.UserId, now.Add(-time.Minute), time.Hour)
	s.OauthToken = &session.OAuthToken{
		AccessToken:  "expired-at",
		RefreshToken: "rt-1",
		ExpiresAt:    timestamppb.New(now.Add(-time.Second)),
	}
	require.NoError(t, cache.Save(ctx, h, &statecas.SessionView{
		Session: s,
		User:    &user.User{Id: h.UserId},
	}))
	v, err := cache.Get(ctx, h)
	require.NoError(t, err)

	var calls atomic.Int32
	auth := &fakeAuthenticator{refreshFn: func(context.Context, *oauth2.Token, idstate.State) (*oauth2.Token, error) {
		calls.Add(1)
		return nil, errors.New("unexpected IdP call during store outage")
	}}
	ref := manager.NewSessionRefresher(store, "rep-outage", rev,
		manager.WithGetAuthenticator(func(context.Context, string) (identity.Authenticator, error) { return auth, nil }),
	)

	store.block.Store(true)
	reqCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	got, err := ref.RefreshCached(reqCtx, cache, v, true, false, 0)
	store.block.Store(false)

	require.Nil(t, got)
	require.ErrorIs(t, err, statecas.ErrTransientRefresh, "ordinary store outage must stay transient 503, not sign-in")
	require.NotErrorIs(t, err, statecas.ErrSessionExpired)
	require.NotErrorIs(t, err, statecas.ErrReauthRequired)
	require.Zero(t, calls.Load())
}
