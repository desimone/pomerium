package manager_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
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

type tailDelayedStore struct {
	statecas.Store
	grantDelay   time.Duration
	attemptDelay time.Duration
	fallbackHits atomic.Int32
}

func (s *tailDelayedStore) Get(ctx context.Context, key string) (*statecas.Object, error) {
	if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= 10*time.Second {
		var d time.Duration
		switch {
		case strings.HasPrefix(key, "grants/"):
			d = s.grantDelay
		case strings.HasPrefix(key, "attempts/"):
			d = s.attemptDelay
		}
		if d > 0 {
			s.fallbackHits.Add(1)
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(d):
			}
		}
	}
	return s.Store.Get(ctx, key)
}

// Two independent refreshers share a store. A owns the exchange. B starts a
// request just before expiry, then at expiry with the normal 10s RPC budget.
func TestRefreshDuringTakeover(t *testing.T) {
	// A process restart can reuse the same hostname and PID.
	for _, secondID := range []string{"peer", "original"} {
		for _, outcome := range []string{"published", "uncertain", "pending", "late-success"} {
			t.Run(outcome+"/reader="+secondID, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					ctx := t.Context()
					db, err := statecas.OpenSQLite("memory://")
					require.NoError(t, err)
					defer db.Close()
					rev := statecas.NewRevocationList(db, time.Minute, time.Hour, false)
					require.NoError(t, rev.Bootstrap(ctx))
					cacheA, err := statecas.NewSessionCache(ctx, rev)
					require.NoError(t, err)
					cacheB, err := statecas.NewSessionCache(ctx, rev)
					require.NoError(t, err)
					start := time.Now()
					h := session.NewHandle("idp")
					h.UserId = "fixture"
					s := session.Create(h.IdentityProviderId, h.Id, h.UserId, start, time.Hour)
					s.IdToken = &session.IDToken{IssuedAt: timestamppb.New(start)}
					s.OauthToken = &session.OAuthToken{AccessToken: "first", RefreshToken: "initial", ExpiresAt: timestamppb.New(start.Add(15 * time.Second))}
					require.NoError(t, cacheA.Save(ctx, h, &statecas.SessionView{Session: s, User: &user.User{Id: h.UserId}}))
					vA, err := cacheA.Get(ctx, h)
					require.NoError(t, err)
					vB, err := cacheB.Get(ctx, h)
					require.NoError(t, err)

					var calls atomic.Int32
					release := make(chan struct{})
					defer func() {
						close(release)
						synctest.Wait()
					}()
					auth := &fakeAuthenticator{refreshFn: func(context.Context, *oauth2.Token, idstate.State) (*oauth2.Token, error) {
						calls.Add(1)
						switch outcome {
						case "published", "late-success":
							if outcome == "late-success" {
								time.Sleep(8 * time.Second)
							} else {
								time.Sleep(4 * time.Second)
							}
							return &oauth2.Token{AccessToken: "second", RefreshToken: "rotated", Expiry: time.Now().Add(time.Hour)}, nil
						case "pending":
							// A cannot publish a result during the observation period.
							<-release
						}
						return nil, &oauth2.RetrieveError{Response: &http.Response{StatusCode: 503, Status: "503 Service Unavailable"}}
					}}
					opt := manager.WithGetAuthenticator(func(context.Context, string) (identity.Authenticator, error) { return auth, nil })
					a := manager.NewSessionRefresher(db, "original", rev, opt)
					wire := &tailDelayedStore{Store: db, grantDelay: 900 * time.Millisecond, attemptDelay: 200 * time.Millisecond}
					b := manager.NewSessionRefresher(wire, secondID, rev, opt)
					time.Sleep(13 * time.Second)
					_, err = a.RefreshCached(ctx, cacheA, vA, true, false, 0)
					require.NoError(t, err)
					synctest.Wait()
					require.Equal(t, int32(1), calls.Load())
					time.Sleep(2*time.Second - time.Nanosecond)
					valid, err := b.RefreshCached(ctx, cacheB, vB, true, false, 0)
					require.NoError(t, err)
					require.Equal(t, "first", valid.Session.GetOauthToken().GetAccessToken())
					synctest.Wait()
					time.Sleep(time.Nanosecond)
					require.Equal(t, 15*time.Second, time.Since(start))
					request, cancel := context.WithTimeout(ctx, 10*time.Second)
					defer cancel()
					atExpiry := time.Now()
					got, err := b.RefreshCached(request, cacheB, vB, true, false, 0)
					prompt := errors.Is(err, statecas.ErrSessionExpired) || errors.Is(err, statecas.ErrReauthRequired)
					t.Logf("elapsed=%s prompt=%v deadline=%v transient=%v calls=%d", time.Since(atExpiry), prompt, errors.Is(err, context.DeadlineExceeded), errors.Is(err, statecas.ErrTransientRefresh), calls.Load())
					if outcome == "late-success" {
						require.Positive(t, wire.fallbackHits.Load())
					}
					if outcome == "published" || outcome == "late-success" {
						require.NoError(t, err)
						require.Equal(t, "second", got.Session.GetOauthToken().GetAccessToken())
					} else {
						require.Nil(t, got)
						if outcome == "pending" {
							require.Equal(t, int32(2), wire.fallbackHits.Load())
							time.Sleep(36 * time.Second)
							_, late := cacheB.Refresh(ctx, h.Id)
							require.ErrorIs(t, late, statecas.ErrSessionExpired)
						}
						if !prompt {
							t.Error("caller did not get a sign-in response within the request deadline")
						}
					}
					require.Equal(t, int32(1), calls.Load())
				})
			})
		}
	}
}
