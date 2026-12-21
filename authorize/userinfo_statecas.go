package authorize

import (
	"context"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/identity/manager"
	"github.com/pomerium/pomerium/pkg/identity/oidc"
)

func (r *userInfoRefresher) useStateCAS(sessions *statecas.SessionCache) {
	r.refresh = func(ctx context.Context, id string) error {
		return r.refreshStateCAS(ctx, sessions, id)
	}
}

func (r *userInfoRefresher) refreshStateCAS(ctx context.Context, sessions *statecas.SessionCache, sessionID string) error {
	load := func() (*statecas.SessionView, error) {
		v, err := sessions.Refresh(ctx, sessionID)
		if errors.Is(err, statecas.ErrNotFound) ||
			errors.Is(err, statecas.ErrSessionRevoked) ||
			errors.Is(err, statecas.ErrSessionExpired) {
			return nil, errSessionEnded
		}
		return v, err
	}

	cur, err := load()
	if err != nil {
		return err
	}
	if time.Since(cur.Session.GetUserInfoCheckedAt().AsTime()) < userInfoRefreshAge {
		return nil // another replica was first; local cache is now updated
	}
	token := cur.Session.GetOauthToken()
	if token == nil {
		return nil
	}
	if expiry := token.GetExpiresAt(); expiry.GetSeconds() > 0 && !expiry.AsTime().After(time.Now()) {
		return errors.New("the access token expired")
	}

	authenticator, err := r.getAuthenticator(ctx, cur.Session.GetIdpId())
	if err != nil {
		return err
	}
	info, err := manager.GetUserInfo(ctx, authenticator, token)
	if oidc.IsTemporaryError(err) {
		return err
	}
	refused := err

	paceRemoteWrite := func(v *statecas.SessionView) error {
		gap := sessions.MinMutationInterval()
		if gap <= 0 || v == nil || v.LastAccessedAt.IsZero() {
			return nil
		}
		if elapsed := time.Since(v.LastAccessedAt); elapsed >= 0 && elapsed < gap {
			timer := time.NewTimer(gap - elapsed)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
		return nil
	}

	if refused == nil {
		cur, err = load()
		if err != nil {
			return err
		}
		if time.Since(cur.Session.GetUserInfoCheckedAt().AsTime()) < userInfoRefreshAge {
			return nil
		}
		if err := paceRemoteWrite(cur); err != nil {
			return err
		}
	}

	// The session can change or end during the request. Never overwrite or
	// restore an ended session, and never end the session on a refusal for a
	// previous access token.
	backoff := 50 * time.Millisecond
	for {
		if refused != nil {
			latest, lerr := load()
			if lerr != nil {
				return lerr
			}
			if latest.Session.GetOauthToken().GetAccessToken() != token.GetAccessToken() {
				return errors.New("the access token changed during the user info request")
			}
			if rerr := sessions.RevokeByID(ctx, sessionID); rerr != nil {
				if errors.Is(rerr, statecas.ErrNotFound) || errors.Is(rerr, statecas.ErrSessionRevoked) {
					return fmt.Errorf("%w: %w", errSessionEnded, refused)
				}
				return rerr
			}
			return fmt.Errorf("%w: %w", errSessionEnded, refused)
		}

		nextView := *cur
		nextView.Session = proto.CloneOf(cur.Session)
		if cur.User != nil {
			nextView.User = proto.CloneOf(cur.User)
		} else {
			nextView.User = &user.User{Id: cur.Session.GetUserId()}
		}
		if err := info.Apply(nextView.Session, nextView.User); err != nil {
			return err
		}
		nextView.UserInfoRefreshedAt = nextView.Session.GetUserInfoCheckedAt().AsTime().UTC()

		err = sessions.Save(ctx, nil, &nextView)
		if err == nil {
			return nil
		}
		if errors.Is(err, statecas.ErrNotFound) ||
			errors.Is(err, statecas.ErrSessionRevoked) ||
			errors.Is(err, statecas.ErrSessionExpired) {
			return errSessionEnded
		}
		if errors.Is(err, statecas.ErrConflict) {
			cur, err = load()
			if err != nil {
				return err
			}
			if time.Since(cur.Session.GetUserInfoCheckedAt().AsTime()) < userInfoRefreshAge {
				return nil
			}
			if cur.Session.GetOauthToken().GetAccessToken() != token.GetAccessToken() {
				return errors.New("the access token changed during the user info request")
			}
			if err := paceRemoteWrite(cur); err != nil {
				return err
			}
			continue
		}
		// Transient storage error: retry the save without calling the provider again.
		select {
		case <-ctx.Done():
			return err
		case <-time.After(backoff):
		}
		if backoff < time.Second {
			backoff = min(backoff*2, time.Second)
		}
	}
}
