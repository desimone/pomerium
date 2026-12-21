package manager

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"time"

	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/identity"
)

// RefreshSessionAtIDTokenExpiration indicates whether a session refresh should be
// scheduled at the expiration time of the ID token.
type RefreshSessionAtIDTokenExpiration bool

func nextSessionRefresh(
	s *session.Session,
	lastRefresh time.Time,
	gracePeriod time.Duration,
	coolOffDuration time.Duration,
	refreshAtIDTokenExpiration RefreshSessionAtIDTokenExpiration,
) time.Time {
	var tm time.Time

	if exp := s.GetOauthToken().GetExpiresAt(); exp.IsValid() {
		tm = exp.AsTime()
	}
	if exp := s.GetIdToken().GetExpiresAt(); bool(refreshAtIDTokenExpiration) && exp.IsValid() {
		if t := exp.AsTime(); !t.IsZero() && (tm.IsZero() || t.Before(tm)) {
			tm = t
		}
	}
	if !tm.IsZero() {
		// For short-lived tokens a fixed grace period can make a new token
		// immediately due. Use the current issuance, not the browser login time.
		issued := s.GetIdToken().GetIssuedAt()
		if issued.IsValid() && tm.After(issued.AsTime()) {
			gracePeriod = min(gracePeriod, tm.Sub(issued.AsTime())/5)
		}
		tm = tm.Add(-gracePeriod)
	}
	if exp := s.GetExpiresAt(); exp.IsValid() {
		if t := exp.AsTime(); !t.IsZero() && (tm.IsZero() || t.Before(tm)) {
			tm = t
		}
	}

	// don't refresh any quicker than the cool-off duration
	v := lastRefresh.Add(coolOffDuration)
	if tm.Before(v) {
		tm = v
	}

	return tm
}

// UserInfo is an answer of the provider about a user.
type UserInfo struct {
	checkedAt time.Time
	responses []json.RawMessage // some providers need more than one request
}

// GetUserInfo asks the provider about the user of the token.
func GetUserInfo(ctx context.Context, authenticator Authenticator, token *session.OAuthToken) (*UserInfo, error) {
	info := &UserInfo{checkedAt: time.Now()}
	if err := authenticator.UpdateUserInfo(ctx, FromOAuthToken(token), info); err != nil {
		return nil, err
	}
	return info, nil
}

// UnmarshalJSON keeps a response.
func (info *UserInfo) UnmarshalJSON(data []byte) error {
	info.responses = append(info.responses, slices.Clone(data))
	return nil
}

// Apply replaces what the previous answer said about the session and the user.
func (info *UserInfo) Apply(s *session.Session, u *user.User) error {
	var claims identity.FlattenedClaims
	for _, response := range info.responses {
		if err := errors.Join(json.Unmarshal(response, &claims), json.Unmarshal(response, newUserUnmarshaler(u))); err != nil {
			return err
		}
	}
	if claims != nil { // the provider has user info
		for _, key := range s.UserInfoClaimKeys {
			delete(s.Claims, key)
			if _, ok := claims[key]; !ok && u != nil {
				switch key {
				case "email":
					u.Email = ""
				case "name":
					u.Name = ""
				}
			}
		}
		s.UserInfoClaimKeys = slices.Sorted(maps.Keys(claims))
		s.AddClaims(claims)
	}
	s.UserInfoCheckedAt = timestamppb.New(info.checkedAt)
	if u != nil {
		u.Claims = maps.Clone(s.GetClaims())
	}
	return nil
}

// SessionUnmarshaler wraps a session and implements json.Unmarshaler
// to populate the session with claims from an ID token.
type SessionUnmarshaler struct {
	*session.Session
}

// NewSessionUnmarshaler creates a new SessionUnmarshaler for the given session.
func NewSessionUnmarshaler(s *session.Session) *SessionUnmarshaler {
	return &SessionUnmarshaler{Session: s}
}

// UnmarshalJSON replaces the claims of the session with those of a new ID token.
func (dst *SessionUnmarshaler) UnmarshalJSON(data []byte) error {
	if dst.Session == nil {
		return nil
	}

	var claims identity.FlattenedClaims
	err := json.Unmarshal(data, &claims)
	if err != nil {
		return err
	}

	// To preserve existing behavior: filter out claims not related to user info.
	delete(claims, "iss")
	delete(claims, "sub")
	delete(claims, "exp")
	delete(claims, "iat")

	maps.DeleteFunc(dst.Claims, func(key string, _ *structpb.ListValue) bool {
		// these describe the original sign-in, and a refreshed ID token can omit them
		return !slices.Contains([]string{"iss", "sub", "exp", "iat", "acr", "amr", "auth_time"}, key)
	})
	dst.AddClaims(claims)
	dst.UserInfoClaimKeys = nil

	return nil
}

type userUnmarshaler struct {
	*user.User
}

func newUserUnmarshaler(u *user.User) *userUnmarshaler {
	return &userUnmarshaler{User: u}
}

func (dst *userUnmarshaler) UnmarshalJSON(data []byte) error {
	if dst.User == nil {
		return nil
	}

	var raw map[string]json.RawMessage
	err := json.Unmarshal(data, &raw)
	if err != nil {
		return err
	}

	if name, ok := raw["name"]; ok {
		_ = json.Unmarshal(name, &dst.User.Name)
		delete(raw, "name")
	}
	if email, ok := raw["email"]; ok {
		_ = json.Unmarshal(email, &dst.User.Email)
		delete(raw, "email")
	}

	dst.User.AddClaims(identity.NewClaimsFromRaw(raw).Flatten())

	return nil
}
