package authorize

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/identity"
	identitystate "github.com/pomerium/pomerium/pkg/identity/identity"
	"github.com/pomerium/pomerium/pkg/identity/manager"
	"github.com/pomerium/pomerium/pkg/policy/parser"
)

type failingSessionPutStore struct {
	statecas.Store
	failRemaining atomic.Int32
	putAttempts   atomic.Int32
}

func (f *failingSessionPutStore) PutIfMatch(ctx context.Context, key, expectedVersion string, data []byte) (string, error) {
	if strings.HasPrefix(key, "sessions/") {
		f.putAttempts.Add(1)
		if f.failRemaining.Add(-1) >= 0 {
			return "", errors.New("transient 503 storage unavailable")
		}
	}
	return f.Store.PutIfMatch(ctx, key, expectedVersion, data)
}

type stateCASUserInfoEnv struct {
	store     *failingSessionPutStore
	sessions  *statecas.SessionCache
	provider  *userInfoProvider
	refresher *userInfoRefresher
}

func newStateCASUserInfoEnv(t *testing.T) *stateCASUserInfoEnv {
	t.Helper()
	ctx := t.Context()
	mem, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	t.Cleanup(func() { _ = mem.Close() })

	store := &failingSessionPutStore{Store: mem}
	rev := statecas.NewRevocationList(store, 24*time.Hour, 24*time.Hour, false)
	require.NoError(t, rev.Bootstrap(ctx))
	sessions, err := statecas.NewSessionCache(ctx, rev)
	require.NoError(t, err)

	options := config.NewDefaultOptions()
	options.Provider = "oidc"
	options.AuthenticateURLString = "https://authenticate.example.com"
	require.True(t, options.SupportsUserRefresh())

	e := &stateCASUserInfoEnv{
		store:    store,
		sessions: sessions,
		provider: &userInfoProvider{response: `{"groups":["finance"]}`},
	}
	e.refresher = newUserInfoRefresher(nil, options, nil)
	e.refresher.useStateCAS(sessions)
	e.refresher.getAuthenticator = func(context.Context, string) (identity.Authenticator, error) { return e.provider, nil }

	h := session.NewHandle("idp")
	h.Id = "s1"
	h.UserId = "u1"
	now := time.Now().UTC()
	s := session.Create("idp", "s1", "u1", now, 14*time.Hour)
	s.OauthToken = &session.OAuthToken{AccessToken: "a1", ExpiresAt: s.ExpiresAt}
	s.UserInfoCheckedAt = timestamppb.New(now)
	s.UserInfoClaimKeys = []string{"groups"}
	s.AddClaims(identity.Claims{"groups": []any{"finance"}}.Flatten())
	u := &user.User{Id: "u1", Claims: s.Claims}
	require.NoError(t, sessions.Save(ctx, h, &statecas.SessionView{
		Session:             s,
		User:                u,
		UserInfoRefreshedAt: now,
	}))
	return e
}

func (e *stateCASUserInfoEnv) request(route *config.Policy) error {
	synctest.Wait()
	s := e.session()
	if s == nil {
		return errors.New("test fixture: session unexpectedly nil")
	}
	err := e.refresher.ensureFresh(context.Background(), s, route)
	synctest.Wait()
	return err
}

func (e *stateCASUserInfoEnv) session() *session.Session {
	v, err := e.sessions.Refresh(context.Background(), "s1")
	if err != nil {
		return nil
	}
	return v.Session
}

func (e *stateCASUserInfoEnv) groups() []any {
	v, err := e.sessions.Refresh(context.Background(), "s1")
	if err != nil {
		return nil
	}
	fromSession := v.Session.GetClaims()["groups"].AsSlice()
	fromUser := v.User.GetClaims()["groups"].AsSlice()
	if len(fromSession) != len(fromUser) {
		panic("the session and the user differ")
	}
	return fromSession
}

func TestUserInfoRefresher_StateCAS(t *testing.T) {
	test := func(name string, f func(t *testing.T, e *stateCASUserInfoEnv)) {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { f(t, newStateCASUserInfoEnv(t)) })
		})
	}

	test("age starts when request is sent and rereads do not renew it", func(t *testing.T, e *stateCASUserInfoEnv) {
		initialChecked := e.session().GetUserInfoCheckedAt().AsTime()
		time.Sleep(30 * time.Second)
		_, err := e.sessions.Refresh(context.Background(), "s1")
		require.NoError(t, err)
		assert.True(t, e.session().GetUserInfoCheckedAt().AsTime().Equal(initialChecked))

		// At 60s, send starts a slow provider response (5s). Request does not
		// block; once the 5s answer arrives, CheckedAt must be stamped when
		// Core sent the request (t=60s), not when the answer arrived (t=65s).
		time.Sleep(30 * time.Second)
		sendTime := time.Now().UTC()
		e.provider.delay = 5 * time.Second
		e.provider.set(`{"groups":[]}`, nil)
		require.NoError(t, e.request(payroll))
		assert.Equal(t, 1, e.provider.count())
		assert.Equal(t, []any{"finance"}, e.groups(), "at 60s request must not wait for 5s provider response")
		time.Sleep(5 * time.Second)
		synctest.Wait()
		assert.Empty(t, e.groups())
		assert.True(t, e.session().GetUserInfoCheckedAt().AsTime().Equal(sendTime))
	})

	test("refreshes in background at 60s and respects 10s cool-off", func(t *testing.T, e *stateCASUserInfoEnv) {
		e.provider.set("", &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusTooManyRequests}})
		time.Sleep(time.Minute)
		for range 60 {
			require.NoError(t, e.request(wiki))
			time.Sleep(time.Second)
		}
		assert.LessOrEqual(t, e.provider.count(), 6)
		assert.GreaterOrEqual(t, e.provider.count(), 5)
	})

	test("stops only claim-using routes at 2m outage and keeps session", func(t *testing.T, e *stateCASUserInfoEnv) {
		e.provider.set("", &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusServiceUnavailable}})
		time.Sleep(time.Minute)
		require.NoError(t, e.request(payroll))
		assert.Equal(t, 1, e.provider.count())

		time.Sleep(time.Minute - 1)
		require.NoError(t, e.request(payroll))
		time.Sleep(1)
		assert.Error(t, e.request(payroll))
		assert.NoError(t, e.request(wiki))
		assert.NotNil(t, e.session(), "outage must keep session")

		e.provider.set("", &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusRequestTimeout}})
		time.Sleep(userInfoCoolOff)
		assert.Error(t, e.request(payroll))
		assert.NoError(t, e.request(wiki))
		assert.NotNil(t, e.session())

		e.provider.set("", &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusTooManyRequests}})
		time.Sleep(time.Hour)
		assert.Error(t, e.request(payroll))
		assert.NoError(t, e.request(wiki))
		assert.NotNil(t, e.session())

		e.provider.set(`{"groups":["finance"]}`, nil)
		time.Sleep(userInfoCoolOff)
		assert.NoError(t, e.request(payroll))
	})

	test("shares one in-flight request across 100 concurrent callers", func(t *testing.T, e *stateCASUserInfoEnv) {
		e.provider.delay = time.Second
		time.Sleep(2 * time.Minute)
		var wg sync.WaitGroup
		for range 100 {
			wg.Go(func() { assert.NoError(t, e.refresher.ensureFresh(t.Context(), e.session(), payroll)) })
		}
		wg.Wait()
		assert.Equal(t, 1, e.provider.count())
	})

	test("401 ends session on StateCAS", func(t *testing.T, e *stateCASUserInfoEnv) {
		e.provider.set("", &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusUnauthorized}})
		time.Sleep(time.Minute)
		old := e.session()
		require.NoError(t, e.request(wiki))
		assert.Nil(t, e.session())
		assert.ErrorIs(t, e.refresher.ensureFresh(t.Context(), old, wiki), errSessionEnded)
	})

	test("does not restore a session revoked during the check", func(t *testing.T, e *stateCASUserInfoEnv) {
		e.provider.delay = time.Second
		e.provider.during = func() { _ = e.sessions.RevokeByID(context.Background(), "s1") }
		time.Sleep(2 * time.Minute)
		assert.ErrorIs(t, e.request(payroll), errSessionEnded)
		assert.Nil(t, e.session())
	})

	test("refusal for previous access token does not end a refreshed session", func(t *testing.T, e *stateCASUserInfoEnv) {
		e.provider.set("", &oauth2.RetrieveError{Response: &http.Response{StatusCode: http.StatusUnauthorized}})
		e.provider.during = func() {
			_, err := e.sessions.Update(context.Background(), nil, "s1", func(s *session.Session, _ *user.User) error {
				s.OauthToken.AccessToken = "a2"
				return nil
			})
			require.NoError(t, err)
		}
		time.Sleep(time.Minute)
		require.NoError(t, e.request(wiki))
		assert.Equal(t, "a2", e.session().GetOauthToken().GetAccessToken())
	})

	test("applies answer onto concurrent session change via CAS", func(t *testing.T, e *stateCASUserInfoEnv) {
		var concurrentAccessed time.Time
		e.provider.set(`{"groups":[]}`, nil)
		e.provider.during = func() {
			concurrentAccessed = time.Now().UTC().Add(5 * time.Second)
			_, err := e.sessions.Update(context.Background(), nil, "s1", func(s *session.Session, _ *user.User) error {
				s.AccessedAt = timestamppb.New(concurrentAccessed)
				return nil
			})
			require.NoError(t, err)
		}
		time.Sleep(time.Minute)
		require.NoError(t, e.request(wiki))
		assert.Equal(t, 1, e.provider.count())
		assert.True(t, e.session().GetAccessedAt().AsTime().Equal(concurrentAccessed))
		assert.Empty(t, e.groups())
	})

	test("retries transient storage failure without a second provider call", func(t *testing.T, e *stateCASUserInfoEnv) {
		e.provider.set(`{"groups":["eng"]}`, nil)
		e.store.failRemaining.Store(2)
		time.Sleep(2 * time.Minute)
		require.NoError(t, e.request(payroll))
		assert.Equal(t, 1, e.provider.count(), "storage retry must not re-call provider")
		assert.GreaterOrEqual(t, e.store.putAttempts.Load(), int32(3))
		assert.Equal(t, []any{"eng"}, e.groups())
	})
}

func TestRouteUsesUserInfo_UnknownCriterionCountsAsUsesClaims(t *testing.T) {
	p, err := parser.ParseJSON(strings.NewReader(`{"allow":{"and":[{"custom_future_criterion":"x"}]}}`))
	require.NoError(t, err)
	assert.True(t, routeUsesUserInfo(&config.Policy{Policy: &config.PPLPolicy{Policy: p}}, new(config.Options)))
}

// TestRecreateSessionFromGrant_SingleSessionWritePerSecond reproduces the real
// GCS mcp-lifetime Case A DATA 429: RecreateSessionFromGrant saved a new
// session object without UserInfoCheckedAt, so the very next authorized request
// 26 ms later immediately wrote the exact same session object a second time.
func TestRecreateSessionFromGrant_SingleSessionWritePerSecond(t *testing.T) {
	ctx := t.Context()
	raw, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	defer raw.Close()

	var (
		mu         sync.Mutex
		writeTimes = map[string][]time.Time{}
	)
	recordWrite := func(key string) {
		mu.Lock()
		writeTimes[key] = append(writeTimes[key], time.Now())
		mu.Unlock()
	}
	countingStore := &writeTrackingStore{Store: raw, onWrite: recordWrite}

	rev := statecas.NewRevocationList(countingStore, time.Second, time.Minute, false)
	require.NoError(t, rev.Bootstrap(ctx))
	sessions, err := statecas.NewSessionCache(ctx, rev)
	require.NoError(t, err)

	provider := &userInfoProvider{response: `{"groups":["engineering"]}`}
	opts := config.NewDefaultOptions()
	opts.Provider = "oidc"
	opts.AuthenticateURLString = "https://authenticate.example.com"
	require.True(t, opts.SupportsUserRefresh())

	// Seed an initial browser session + durable grant, then let the browser
	// session expire naturally (Case A).
	t0 := time.Now().Add(-30 * time.Second)
	srcSess := session.Create("idp-1", "src-browser-session", "user-1", t0, 12*time.Second)
	srcSess.OauthToken = &session.OAuthToken{
		AccessToken:  "at-1",
		RefreshToken: "rt-1",
		ExpiresAt:    timestamppb.New(t0.Add(15 * time.Second)),
	}
	srcSess.UserInfoCheckedAt = timestamppb.New(t0)

	refresher := manager.NewSessionRefresher(
		countingStore,
		"rep-a",
		rev,
		manager.WithGetAuthenticator(func(context.Context, string) (identity.Authenticator, error) {
			return &recreateMockAuth{provider: provider}, nil
		}),
	)
	require.NoError(t, refresher.EnsureSessionGrant(ctx, srcSess, time.Now().Add(24*time.Hour), 24*time.Hour))

	// Recreate session after natural browser expiry (MCP /token refresh).
	recreated, err := refresher.RecreateSessionFromGrant(ctx, sessions, srcSess.Id, "user-1", "idp-1", time.Hour, time.Now().Add(24*time.Hour))
	require.NoError(t, err)
	require.NotNil(t, recreated)

	// Immediately follow with an authorized request through userInfoRefresher
	// (exact mcp-lifetime Case A post_refresh_upstream ~26ms after /token).
	uiRef := newUserInfoRefresher(nil, opts, nil)
	uiRef.getAuthenticator = func(context.Context, string) (identity.Authenticator, error) {
		return &recreateMockAuth{provider: provider}, nil
	}
	uiRef.useStateCAS(sessions)

	wiki := new(config.Policy)
	require.NoError(t, uiRef.ensureFresh(ctx, recreated.Session, wiki))
	// Give any background UserInfo goroutine a brief window to execute if triggered.
	time.Sleep(100 * time.Millisecond)

	sessKey := statecas.SessionObjectKey(recreated.Session.GetId())
	mu.Lock()
	ts := append([]time.Time(nil), writeTimes[sessKey]...)
	mu.Unlock()

	maxInWindow := 0
	for i := range ts {
		cnt := 0
		for j := i; j < len(ts) && ts[j].Sub(ts[i]) < time.Second; j++ {
			cnt++
		}
		if cnt > maxInWindow {
			maxInWindow = cnt
		}
	}
	assert.Equal(t, 1, len(ts), "recreated session %s must be written once (not double-written by userInfoRefresher); write times=%v", sessKey, ts)
	assert.LessOrEqual(t, maxInWindow, 1, "writes per second to %s must not exceed 1; write times=%v", sessKey, ts)
}

type writeTrackingStore struct {
	statecas.Store
	onWrite func(key string)
}

func (s *writeTrackingStore) PutIfNoneMatch(ctx context.Context, key string, data []byte) (string, error) {
	s.onWrite(key)
	return s.Store.PutIfNoneMatch(ctx, key, data)
}

func (s *writeTrackingStore) PutIfMatch(ctx context.Context, key, version string, data []byte) (string, error) {
	s.onWrite(key)
	return s.Store.PutIfMatch(ctx, key, version, data)
}

func (s *writeTrackingStore) DeleteIfMatch(ctx context.Context, key, version string) error {
	s.onWrite(key)
	return s.Store.DeleteIfMatch(ctx, key, version)
}

type recreateMockAuth struct {
	identity.Authenticator
	provider *userInfoProvider
}

func (a *recreateMockAuth) Refresh(_ context.Context, _ *oauth2.Token, _ identitystate.State) (*oauth2.Token, error) {
	return &oauth2.Token{
		AccessToken:  "at-2",
		RefreshToken: "rt-2",
		Expiry:       time.Now().Add(time.Hour),
	}, nil
}

func (a *recreateMockAuth) UpdateUserInfo(ctx context.Context, tok *oauth2.Token, v any) error {
	return a.provider.UpdateUserInfo(ctx, tok, v)
}
