package manager

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/oauth2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/analytics"
	"github.com/pomerium/pomerium/internal/testutil"
	"github.com/pomerium/pomerium/internal/testutil/matchers"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/databroker/mock_databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/identity"
	"github.com/pomerium/pomerium/pkg/protoutil"
)

type mockAuthenticator struct {
	identity.Authenticator

	refreshResult       *oauth2.Token
	refreshError        error
	revokeError         error
	updateUserInfoError error
}

func (mock *mockAuthenticator) Refresh(_ context.Context, _ *oauth2.Token, _ identity.State) (*oauth2.Token, error) {
	return mock.refreshResult, mock.refreshError
}

func (mock *mockAuthenticator) Revoke(_ context.Context, _ *oauth2.Token) error {
	return mock.revokeError
}

func (mock *mockAuthenticator) UpdateUserInfo(_ context.Context, _ *oauth2.Token, _ any) error {
	return mock.updateUserInfoError
}

func TestRefreshSession(t *testing.T) {
	validSession := func() *session.Session {
		iat := time.Now()
		return &session.Session{
			Id:        "session-1",
			UserId:    "user-1",
			IssuedAt:  timestamppb.New(iat),
			ExpiresAt: timestamppb.New(iat.Add(24 * time.Hour)),
			OauthToken: &session.OAuthToken{
				AccessToken:  "fake-access-token",
				RefreshToken: "fake-refresh-token",
			},
		}
	}

	t.Run("session does not exist", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		client := mock_databroker.NewMockDataBrokerServiceClient(ctrl)
		mgr := New(analytics.New(), WithDataBrokerClient(client))
		mgr.refreshSession(t.Context(), "session-1")
		// no databroker calls expected
	})
	t.Run("no authenticator", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		client := mock_databroker.NewMockDataBrokerServiceClient(ctrl)

		mgr := New(
			analytics.New(),
			WithDataBrokerClient(client),
			WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) {
				return nil, errors.New("no authenticator")
			}),
		)

		sess := validSession()
		expectSessionDelete(client, sess)

		mgr.onUpdateSession(t.Context(), sess)
		mgr.refreshSession(t.Context(), "session-1")
	})
	t.Run("session expired", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		client := mock_databroker.NewMockDataBrokerServiceClient(ctrl)
		authenticator := &mockAuthenticator{}
		mgr := New(
			analytics.New(),
			WithDataBrokerClient(client),
			WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) {
				return authenticator, nil
			}),
		)

		sess := validSession()
		sess.ExpiresAt = timestamppb.New(time.Now().Add(-1 * time.Hour))

		expectSessionDelete(client, sess)
		mgr.onUpdateSession(t.Context(), sess)
		mgr.refreshSession(t.Context(), "session-1")
	})
	t.Run("refresh disabled", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		client := mock_databroker.NewMockDataBrokerServiceClient(ctrl)
		authenticator := &mockAuthenticator{}
		mgr := New(
			analytics.New(),
			WithDataBrokerClient(client),
			WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) {
				return authenticator, nil
			}),
		)

		sess := validSession()
		sess.RefreshDisabled = true

		mgr.onUpdateSession(t.Context(), sess)
		mgr.refreshSession(t.Context(), "session-1")
		// no databroker calls expected
	})
	t.Run("missing token", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		client := mock_databroker.NewMockDataBrokerServiceClient(ctrl)
		authenticator := &mockAuthenticator{}
		mgr := New(
			analytics.New(),
			WithDataBrokerClient(client),
			WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) {
				return authenticator, nil
			}),
		)

		sess := validSession()
		sess.OauthToken = nil

		mgr.onUpdateSession(t.Context(), sess)
		mgr.refreshSession(t.Context(), "session-1")
		// no databroker calls expected
	})
	t.Run("refresh temporary error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		client := mock_databroker.NewMockDataBrokerServiceClient(ctrl)
		authenticator := &mockAuthenticator{
			refreshError: context.DeadlineExceeded,
		}
		mgr := New(
			analytics.New(),
			WithDataBrokerClient(client),
			WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) {
				return authenticator, nil
			}),
		)

		sess := validSession()

		mgr.onUpdateSession(t.Context(), sess)
		mgr.refreshSession(t.Context(), "session-1")
		// no databroker calls expected
	})
	t.Run("refresh fatal error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		client := mock_databroker.NewMockDataBrokerServiceClient(ctrl)
		authenticator := &mockAuthenticator{
			refreshError: errors.New("failed to refresh"),
		}
		mgr := New(
			analytics.New(),
			WithDataBrokerClient(client),
			WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) {
				return authenticator, nil
			}),
		)

		sess := validSession()
		expectSessionDelete(client, sess)

		mgr.onUpdateSession(t.Context(), sess)
		mgr.refreshSession(t.Context(), "session-1")
	})
	t.Run("user info temporary error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		client := mock_databroker.NewMockDataBrokerServiceClient(ctrl)
		authenticator := &mockAuthenticator{
			refreshResult: &oauth2.Token{
				AccessToken:  "new-access-token",
				RefreshToken: "new-refresh-token",
				Expiry:       time.Now().Add(1 * time.Hour),
			},
			updateUserInfoError: context.DeadlineExceeded,
		}
		mgr := New(
			analytics.New(),
			WithDataBrokerClient(client),
			WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) {
				return authenticator, nil
			}),
		)

		sess := validSession()
		sess.AddClaims(identity.Claims{"groups": []any{"engineering"}}.Flatten())

		// the provider can refuse the previous refresh token now, so the new one is saved
		var req *databroker.PatchRequest
		client.EXPECT().Patch(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, r *databroker.PatchRequest, _ ...grpc.CallOption) (*databroker.PatchResponse, error) {
				req = r
				return &databroker.PatchResponse{}, nil
			})

		mgr.onUpdateSession(t.Context(), sess)
		mgr.refreshSession(t.Context(), "session-1")
		assert.Equal(t, []string{"oauth_token", "id_token"}, req.GetFieldMask().GetPaths())
		s, _ := mgr.dataStore.getSessionAndUser("session-1")
		assert.Equal(t, "new-refresh-token", s.GetOauthToken().GetRefreshToken())
		assert.Equal(t, sess.GetClaims(), s.GetClaims())
		assert.Nil(t, s.GetUserInfoCheckedAt())
	})
	t.Run("user info fatal error", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		client := mock_databroker.NewMockDataBrokerServiceClient(ctrl)
		authenticator := &mockAuthenticator{
			refreshResult: &oauth2.Token{
				AccessToken:  "new-access-token",
				RefreshToken: "new-refresh-token",
				Expiry:       time.Now().Add(1 * time.Hour),
			},
			updateUserInfoError: errors.New("failed to get user info"),
		}
		mgr := New(
			analytics.New(),
			WithDataBrokerClient(client),
			WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) {
				return authenticator, nil
			}),
		)

		sess := validSession()
		expectSessionDelete(client, sess)

		mgr.onUpdateSession(t.Context(), sess)
		mgr.refreshSession(t.Context(), "session-1")
	})
	t.Run("ok", func(t *testing.T) {
		ctrl := gomock.NewController(t)
		client := mock_databroker.NewMockDataBrokerServiceClient(ctrl)
		newToken := &oauth2.Token{
			AccessToken:  "new-access-token",
			RefreshToken: "new-refresh-token",
			Expiry:       time.Now().Add(1 * time.Hour),
		}
		authenticator := &mockAuthenticator{
			refreshResult: newToken,
		}
		mgr := New(
			analytics.New(),
			WithDataBrokerClient(client),
			WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) {
				return authenticator, nil
			}),
		)

		sess := validSession()
		updated := proto.Clone(sess).(*session.Session)
		updated.OauthToken = &session.OAuthToken{
			AccessToken:  "new-access-token",
			RefreshToken: "new-refresh-token",
			ExpiresAt:    timestamppb.New(newToken.Expiry),
		}
		start := time.Now()
		client.EXPECT().Patch(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, req *databroker.PatchRequest, _ ...grpc.CallOption) (*databroker.PatchResponse, error) {
				var saved session.Session
				require.NoError(t, req.GetRecords()[0].GetData().UnmarshalTo(&saved))
				assert.WithinRange(t, saved.GetUserInfoCheckedAt().AsTime(), start, time.Now())
				updated.UserInfoCheckedAt = saved.UserInfoCheckedAt
				testutil.AssertProtoEqual(t, &databroker.PatchRequest{
					Records: []*databroker.Record{{
						Type: "type.googleapis.com/session.Session",
						Id:   updated.Id,
						Data: protoutil.NewAny(updated),
					}},
					FieldMask: &fieldmaskpb.FieldMask{
						Paths: []string{"oauth_token", "id_token", "claims", "user_info_claim_keys", "user_info_checked_at"},
					},
				}, req)
				return &databroker.PatchResponse{}, nil
			})
		u := &user.User{
			Id: "user-1",
		}
		client.EXPECT().Put(gomock.Any(), matchers.ProtoEq(&databroker.PutRequest{
			Records: []*databroker.Record{{
				Type: "type.googleapis.com/user.User",
				Id:   "user-1",
				Data: protoutil.NewAny(u),
			}},
		}))

		mgr.onUpdateUser(t.Context(), u)
		mgr.onUpdateSession(t.Context(), sess)
		mgr.refreshSession(t.Context(), "session-1")
	})
}

func expectSessionDelete(client *mock_databroker.MockDataBrokerServiceClient, s *session.Session) {
	record := &databroker.Record{
		Type: "type.googleapis.com/session.Session",
		Id:   s.Id,
		Data: protoutil.NewAny(s),
	}
	client.EXPECT().Get(gomock.Any(), matchers.ProtoEq(&databroker.GetRequest{
		Type: "type.googleapis.com/session.Session",
		Id:   s.Id,
	})).Return(&databroker.GetResponse{Record: record}, nil)
	client.EXPECT().Put(gomock.Any(), mock_databroker.DeleteRequestFor(record))
}

func TestRefreshSession_StoreOutage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client := mock_databroker.NewMockDataBrokerServiceClient(gomock.NewController(t))
		outageEnds := time.Now().Add(time.Minute)
		var saved session.Session
		client.EXPECT().Patch(gomock.Any(), gomock.Any()).DoAndReturn(
			func(ctx context.Context, req *databroker.PatchRequest, _ ...grpc.CallOption) (*databroker.PatchResponse, error) {
				if ctx.Err() != nil || time.Now().Before(outageEnds) {
					return nil, status.Error(codes.Unavailable, "outage")
				}
				return &databroker.PatchResponse{}, req.GetRecords()[0].GetData().UnmarshalTo(&saved)
			}).AnyTimes()
		refreshes := 0
		mgr := New(analytics.New(), WithDataBrokerClient(client),
			WithGetAuthenticator(func(_ context.Context, _ string) (identity.Authenticator, error) {
				refreshes++
				return &mockAuthenticator{refreshResult: &oauth2.Token{AccessToken: "a2", RefreshToken: "r2", Expiry: time.Now().Add(time.Hour)}}, nil
			}))
		ctx, loseLease := context.WithCancel(t.Context())
		time.AfterFunc(30*time.Second, loseLease)

		s := session.Create("idp", "session-1", "user-1", time.Now(), 24*time.Hour)
		s.OauthToken = &session.OAuthToken{AccessToken: "a1", RefreshToken: "r1"}
		mgr.onUpdateSession(ctx, s)
		mgr.refreshSession(ctx, "session-1")
		mgr.onDeleteAllSessions(ctx)

		assert.Equal(t, "r2", saved.GetOauthToken().GetRefreshToken())
		assert.Equal(t, 1, refreshes)
	})
}

func TestUserInfo_RemovedProfile(t *testing.T) {
	apply := func(response string, s *session.Session, u *user.User) {
		info := new(UserInfo)
		require.NoError(t, json.Unmarshal([]byte(response), info))
		require.NoError(t, info.Apply(s, u))
	}
	s, u := session.New("idp", "session-1"), &user.User{Id: "user-1"}
	apply(`{"name":"Alice","email":"alice@example.com"}`, s, u)
	assert.Equal(t, []string{"Alice", "alice@example.com"}, []string{u.Name, u.Email})
	apply(`{"name":"Alice"}`, s, u)
	assert.Equal(t, []string{"Alice", ""}, []string{u.Name, u.Email})
}
