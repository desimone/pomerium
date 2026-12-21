package authorize

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	oteltrace "go.opentelemetry.io/otel/trace"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/headertemplate"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/grpcutil"
	"github.com/pomerium/pomerium/pkg/identity"
	"github.com/pomerium/pomerium/pkg/identity/manager"
	"github.com/pomerium/pomerium/pkg/identity/oidc"
	"github.com/pomerium/pomerium/pkg/protoutil"
	"github.com/pomerium/pomerium/pkg/storage"
)

const (
	userInfoRefreshAge = time.Minute
	userInfoMaxAge     = 2 * time.Minute
	userInfoCoolOff    = 10 * time.Second
	userInfoTimeout    = 10 * time.Second
)

var errSessionEnded = errors.New("the session ended")

// A userInfoRefresher asks the identity provider about the users who send
// requests.
type userInfoRefresher struct {
	client           databroker.DataBrokerServiceClient
	options          *config.Options
	getAuthenticator func(ctx context.Context, idpID string) (identity.Authenticator, error)
	refresh          func(ctx context.Context, sessionID string) error

	routes sync.Map // *config.Policy => bool, the result of usesUserInfo

	mu       sync.Mutex
	attempts map[string]*userInfoAttempt // by session id
}

type userInfoAttempt struct {
	done chan struct{}
	err  error
}

func newUserInfoRefresher(
	client databroker.DataBrokerServiceClient, options *config.Options, tracerProvider oteltrace.TracerProvider,
) *userInfoRefresher {
	var authenticators sync.Map
	r := &userInfoRefresher{
		client:   client,
		options:  options,
		attempts: make(map[string]*userInfoAttempt),
		getAuthenticator: func(ctx context.Context, idpID string) (identity.Authenticator, error) {
			if a, ok := authenticators.Load(idpID); ok {
				return a.(identity.Authenticator), nil
			}
			a, err := options.GetAuthenticator(ctx, tracerProvider, idpID)
			if err != nil {
				return nil, err
			}
			authenticators.Store(idpID, a)
			return a, nil
		},
	}
	r.refresh = r.refreshRecord
	return r
}

// ensureFresh starts a refresh if the user info of the session is due. It waits
// for the result only if the route uses user info that is too old.
func (r *userInfoRefresher) ensureFresh(ctx context.Context, s *session.Session, route *config.Policy) error {
	if s.GetOauthToken() == nil || !r.options.SupportsUserRefresh() {
		return nil
	}
	age := time.Since(s.GetUserInfoCheckedAt().AsTime())
	if age < userInfoRefreshAge {
		return nil
	}

	attempt := r.start(ctx, s.GetId())
	if age >= userInfoMaxAge && r.usesUserInfo(route) {
		select {
		case <-attempt.done:
			return attempt.err
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
	select {
	case <-attempt.done:
		if errors.Is(attempt.err, errSessionEnded) {
			return attempt.err
		}
	default:
	}
	return nil
}

// start returns the current attempt for the session. An attempt stays current
// for the cool-off period after it ends.
func (r *userInfoRefresher) start(ctx context.Context, sessionID string) *userInfoAttempt {
	r.mu.Lock()
	defer r.mu.Unlock()
	if attempt, ok := r.attempts[sessionID]; ok {
		return attempt
	}

	attempt := &userInfoAttempt{done: make(chan struct{})}
	r.attempts[sessionID] = attempt
	// other requests use the result too
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), userInfoTimeout)
	go func() {
		defer cancel()
		attempt.err = r.refresh(ctx, sessionID)
		if attempt.err != nil {
			log.Ctx(ctx).Error().Err(attempt.err).Str("session-id", sessionID).Msg("authorize: failed to refresh user info")
		}
		close(attempt.done)
		time.AfterFunc(userInfoCoolOff, func() {
			r.mu.Lock()
			delete(r.attempts, sessionID)
			r.mu.Unlock()
		})
	}()
	return attempt
}

func (r *userInfoRefresher) refreshRecord(ctx context.Context, sessionID string) error {
	sessionRecord, s, err := r.getSession(ctx, sessionID)
	if err != nil {
		return err
	}
	if time.Since(s.GetUserInfoCheckedAt().AsTime()) < userInfoRefreshAge {
		return nil // another replica was first
	}
	token := s.GetOauthToken()
	if expiry := token.GetExpiresAt(); expiry.GetSeconds() > 0 && !expiry.AsTime().After(time.Now()) {
		return errors.New("the access token expired")
	}

	authenticator, err := r.getAuthenticator(ctx, s.GetIdpId())
	if err != nil {
		return err
	}
	info, err := manager.GetUserInfo(ctx, authenticator, token)
	if oidc.IsTemporaryError(err) {
		return err
	}
	refused := err

	// The session can change or end during the request. Never overwrite that.
	for {
		records := []*databroker.Record{sessionRecord}
		if refused != nil {
			sessionRecord.DeletedAt = timestamppb.Now()
		} else {
			userRecord, u, err := getRecord[user.User](ctx, r.client, s.GetUserId())
			if err != nil && !storage.IsNotFound(err) {
				return err
			}
			if err := info.Apply(s, u); err != nil {
				return err
			}
			sessionRecord.Data = protoutil.NewAny(s)
			if u != nil {
				userRecord.Data = protoutil.NewAny(u)
				records = append(records, userRecord)
			}
		}

		res, err := databroker.PutIfMatchVersion(ctx, r.client, records...)
		if err == nil {
			storage.InvalidateCacheForDataBrokerRecords(ctx, res.GetRecords()...)
			if refused != nil {
				return fmt.Errorf("%w: %w", errSessionEnded, refused)
			}
			return nil
		} else if !databroker.IsRecordVersionMismatch(err) {
			return err
		}

		sessionRecord, s, err = r.getSession(ctx, sessionID)
		if err != nil {
			return err
		}
		if s.GetOauthToken().GetAccessToken() != token.GetAccessToken() {
			return errors.New("the access token changed during the user info request")
		}
	}
}

func (r *userInfoRefresher) getSession(ctx context.Context, id string) (*databroker.Record, *session.Session, error) {
	record, s, err := getRecord[session.Session](ctx, r.client, id)
	if storage.IsNotFound(err) {
		return nil, nil, errSessionEnded
	}
	return record, s, err
}

func getRecord[T any, M interface {
	*T
	proto.Message
}](ctx context.Context, client databroker.DataBrokerServiceClient, id string) (*databroker.Record, M, error) {
	msg := M(new(T))
	res, err := client.Get(ctx, &databroker.GetRequest{Type: grpcutil.GetTypeURL(msg), Id: id})
	if err != nil {
		return nil, nil, err
	}
	if err := res.GetRecord().GetData().UnmarshalTo(msg); err != nil {
		return nil, nil, err
	}
	return res.GetRecord(), msg, nil
}

// These criteria do not use a claim of the user.
var criteriaWithoutUserInfo = []string{
	"accept", "authenticated_user", "client_certificate", "cors_preflight", "device", "groups", "http_method",
	"http_path", "invalid_client_certificate", "mcp_tool", "reject", "source_ip", "user",
}

// usesUserInfo reports whether the policy or the headers of the route can
// contain a claim of the user.
func (r *userInfoRefresher) usesUserInfo(route *config.Policy) bool {
	if route == nil {
		return false
	}
	if uses, ok := r.routes.Load(route); ok {
		return uses.(bool)
	}
	uses := routeUsesUserInfo(route, r.options)
	r.routes.Store(route, uses)
	return uses
}

func routeUsesUserInfo(route *config.Policy, options *config.Options) bool {
	if route.GetPassIdentityHeaders(options) ||
		route.KubernetesServiceAccountToken != "" || route.KubernetesServiceAccountTokenFile != "" {
		return true
	}
	for _, value := range route.SetRequestHeaders {
		uses := false
		headertemplate.Render(value, func(ref []string) string {
			uses = uses || slices.Equal(ref, []string{"pomerium", "jwt"})
			return ""
		})
		if uses {
			return true
		}
	}
	for _, sub := range route.SubPolicies {
		if len(sub.Rego) > 0 {
			return true
		}
	}
	for _, rule := range route.ToPPL().Rules {
		for _, criterion := range slices.Concat(rule.And, rule.Or, rule.Not, rule.Nor) {
			if !slices.Contains(criteriaWithoutUserInfo, criterion.Name) {
				return true
			}
		}
	}
	return false
}
