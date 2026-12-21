package authorize

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/grpcutil"
	"github.com/pomerium/pomerium/pkg/identity"
	"github.com/pomerium/pomerium/pkg/policy/parser"
	"github.com/pomerium/pomerium/pkg/protoutil"
)

var (
	errOutage  = context.DeadlineExceeded
	errRefused = errors.New("401 Unauthorized")
)

func TestUserInfoRefresher(t *testing.T) {
	test := func(name string, f func(t *testing.T, e *userInfoEnv)) {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) { f(t, newUserInfoEnv(t)) })
		})
	}

	test("refreshes while in use", func(t *testing.T, e *userInfoEnv) {
		e.provider.set(`{"groups":[]}`, nil)
		time.Sleep(time.Minute - 1)
		require.NoError(t, e.request(payroll))
		assert.Equal(t, 0, e.provider.count())
		assert.Equal(t, []any{"finance"}, e.groups())

		time.Sleep(1)
		require.NoError(t, e.request(payroll))
		assert.Equal(t, 1, e.provider.count())
		assert.Empty(t, e.groups())
	})

	test("does not ask about an idle user", func(t *testing.T, e *userInfoEnv) {
		e.provider.set(`{"groups":[]}`, nil)
		time.Sleep(time.Hour)
		assert.Equal(t, 0, e.provider.count())

		// the first request gets the current answer
		e.provider.delay = time.Second
		require.NoError(t, e.refresher.ensureFresh(t.Context(), e.session(), payroll))
		assert.Empty(t, e.groups())
	})

	test("stops only the routes that need it in an outage", func(t *testing.T, e *userInfoEnv) {
		e.provider.set("", errOutage)
		time.Sleep(time.Minute)
		require.NoError(t, e.request(payroll))
		assert.Equal(t, 1, e.provider.count())

		time.Sleep(time.Minute - 1)
		require.NoError(t, e.request(payroll))
		time.Sleep(1)
		assert.ErrorIs(t, e.request(payroll), errOutage)
		assert.NoError(t, e.request(wiki))

		// a failure does not move the limit, and the session stays
		time.Sleep(time.Hour)
		assert.ErrorIs(t, e.request(payroll), errOutage)
		assert.NoError(t, e.request(wiki))
		e.provider.set(`{"groups":["finance"]}`, nil)
		time.Sleep(userInfoCoolOff)
		assert.NoError(t, e.request(payroll))
	})

	test("retries at most once in each cool-off period", func(t *testing.T, e *userInfoEnv) {
		e.provider.set("", errOutage)
		time.Sleep(time.Minute)
		for range 60 {
			require.NoError(t, e.request(wiki))
			time.Sleep(time.Second)
		}
		assert.LessOrEqual(t, e.provider.count(), 6)
		assert.GreaterOrEqual(t, e.provider.count(), 5)
	})

	test("shares one request", func(t *testing.T, e *userInfoEnv) {
		e.provider.delay = time.Second
		time.Sleep(2 * time.Minute)
		var wg sync.WaitGroup
		for range 100 {
			wg.Go(func() { assert.NoError(t, e.refresher.ensureFresh(t.Context(), e.session(), payroll)) })
		}
		wg.Wait()
		assert.Equal(t, 1, e.provider.count())
	})

	test("ends a refused session", func(t *testing.T, e *userInfoEnv) {
		e.provider.set("", errRefused)
		time.Sleep(time.Minute)
		old := e.session()
		require.NoError(t, e.request(wiki)) // the refusal arrives after this request
		assert.Nil(t, e.session())
		assert.ErrorIs(t, e.refresher.ensureFresh(t.Context(), old, wiki), errSessionEnded)
	})

	test("does not restore a session that ends during the request", func(t *testing.T, e *userInfoEnv) {
		e.provider.delay = time.Second
		e.provider.during = func() { e.client.remove(sessionType, "s1") }
		time.Sleep(2 * time.Minute)
		assert.ErrorIs(t, e.request(payroll), errSessionEnded)
		assert.Nil(t, e.session())
	})

	test("does not end a session for its previous token", func(t *testing.T, e *userInfoEnv) {
		e.provider.set("", errRefused)
		e.provider.during = func() {
			s := e.session()
			s.OauthToken.AccessToken = "a2"
			e.client.put(s)
		}
		time.Sleep(time.Minute)
		require.NoError(t, e.request(wiki))
		assert.Equal(t, "a2", e.session().GetOauthToken().GetAccessToken())
	})

	test("keeps a change made during the request", func(t *testing.T, e *userInfoEnv) {
		e.provider.set(`{"groups":[]}`, nil)
		e.provider.during = func() {
			s := e.session()
			s.AccessedAt = timestamppb.Now()
			e.client.put(s)
		}
		time.Sleep(time.Minute)
		require.NoError(t, e.request(wiki))
		assert.NotNil(t, e.session().GetAccessedAt())
		assert.Empty(t, e.groups())
	})
}

func TestRouteUsesUserInfo(t *testing.T) {
	ppl := func(src string) *config.PPLPolicy {
		p, err := parser.ParseJSON(strings.NewReader(src))
		require.NoError(t, err)
		return &config.PPLPolicy{Policy: p}
	}
	for name, tc := range map[string]struct {
		route  config.Policy
		expect bool
	}{
		"login only":         {config.Policy{AllowAnyAuthenticatedUser: true}, false},
		"directory group":    {config.Policy{Policy: ppl(`{"allow":{"and":[{"groups":{"has":"finance"}}]}}`)}, false},
		"claim":              {config.Policy{Policy: ppl(`{"allow":{"and":[{"claim/groups":"finance"}]}}`)}, true},
		"claim in a deny":    {config.Policy{Policy: ppl(`{"allow":{"and":[{"accept":true}]},"deny":{"and":[{"claim/groups":"finance"}]}}`)}, true},
		"email":              {config.Policy{AllowedUsers: []string{"a@example.com"}}, true},
		"domain":             {config.Policy{AllowedDomains: []string{"example.com"}}, true},
		"custom rego":        {config.Policy{SubPolicies: []config.SubPolicy{{Rego: []string{"package x"}}}}, true},
		"identity headers":   {config.Policy{AllowAnyAuthenticatedUser: true, PassIdentityHeaders: new(true)}, true},
		"assertion template": {config.Policy{SetRequestHeaders: map[string]string{"x": "${pomerium.jwt}"}}, true},
		"other template":     {config.Policy{SetRequestHeaders: map[string]string{"x": "${pomerium.client_cert_fingerprint}"}}, false},
		"kubernetes":         {config.Policy{KubernetesServiceAccountToken: "t"}, true},
	} {
		assert.Equal(t, tc.expect, routeUsesUserInfo(&tc.route, new(config.Options)), name)
	}
}

const sessionType = "type.googleapis.com/session.Session"

var (
	wiki    = &config.Policy{AllowAnyAuthenticatedUser: true}
	payroll = &config.Policy{AllowAnyAuthenticatedUser: true, PassIdentityHeaders: new(true)}
)

// userInfoEnv has a user in finance whose user info was confirmed just now.
type userInfoEnv struct {
	client    *recordClient
	provider  *userInfoProvider
	refresher *userInfoRefresher
}

func newUserInfoEnv(t *testing.T) *userInfoEnv {
	options := config.NewDefaultOptions()
	options.Provider = "oidc"
	options.AuthenticateURLString = "https://authenticate.example.com"
	require.True(t, options.SupportsUserRefresh())

	e := &userInfoEnv{
		client:   &recordClient{records: map[string]*databroker.Record{}},
		provider: &userInfoProvider{response: `{"groups":["finance"]}`},
	}
	e.refresher = newUserInfoRefresher(e.client, options, nil)
	e.refresher.getAuthenticator = func(context.Context, string) (identity.Authenticator, error) { return e.provider, nil }

	s := session.Create("idp", "s1", "u1", time.Now(), 14*time.Hour)
	s.OauthToken = &session.OAuthToken{AccessToken: "a1", ExpiresAt: s.ExpiresAt}
	s.UserInfoCheckedAt = timestamppb.Now()
	s.UserInfoClaimKeys = []string{"groups"}
	s.AddClaims(identity.Claims{"groups": []any{"finance"}}.Flatten())
	e.client.put(s)
	e.client.put(&user.User{Id: "u1", Claims: s.Claims})
	return e
}

// request sends a request after the timers that are due, and waits for the
// background work that it starts.
func (e *userInfoEnv) request(route *config.Policy) error {
	synctest.Wait()
	err := e.refresher.ensureFresh(context.Background(), e.session(), route)
	synctest.Wait()
	return err
}

func (e *userInfoEnv) session() *session.Session {
	record := e.client.get(sessionType, "s1")
	if record == nil {
		return nil
	}
	s := new(session.Session)
	_ = record.Data.UnmarshalTo(s)
	return s
}

// groups returns the groups of the session and checks that the user has the same.
func (e *userInfoEnv) groups() []any {
	u := new(user.User)
	_ = e.client.get("type.googleapis.com/user.User", "u1").Data.UnmarshalTo(u)
	fromUser := u.Claims["groups"].AsSlice()
	fromSession := e.session().Claims["groups"].AsSlice()
	if len(fromUser) != len(fromSession) {
		panic("the session and the user differ")
	}
	return fromSession
}

type userInfoProvider struct {
	identity.Authenticator
	mu       sync.Mutex
	calls    int
	response string
	err      error
	delay    time.Duration
	during   func()
}

func (p *userInfoProvider) set(response string, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.response, p.err = response, err
}

func (p *userInfoProvider) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls
}

func (p *userInfoProvider) UpdateUserInfo(_ context.Context, _ *oauth2.Token, v any) error {
	p.mu.Lock()
	p.calls++
	response, err := p.response, p.err
	p.mu.Unlock()
	time.Sleep(p.delay)
	if p.during != nil {
		p.during()
	}
	if err != nil {
		return err
	}
	return json.Unmarshal([]byte(response), v)
}

// recordClient has the conditional write of the databroker.
type recordClient struct {
	databroker.DataBrokerServiceClient
	mu      sync.Mutex
	version uint64
	records map[string]*databroker.Record
}

func (c *recordClient) get(recordType, id string) *databroker.Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	return proto.CloneOf(c.records[recordType+id])
}

func (c *recordClient) put(msg interface {
	proto.Message
	GetId() string
}) {
	_, _ = c.Put(context.Background(), &databroker.PutRequest{Records: []*databroker.Record{{
		Type: grpcutil.GetTypeURL(msg), Id: msg.GetId(), Data: protoutil.NewAny(msg),
	}}})
}

func (c *recordClient) remove(recordType, id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.records, recordType+id)
}

func (c *recordClient) Get(_ context.Context, req *databroker.GetRequest, _ ...grpc.CallOption) (*databroker.GetResponse, error) {
	record := c.get(req.GetType(), req.GetId())
	if record == nil {
		return nil, status.Error(codes.NotFound, "not found")
	}
	return &databroker.GetResponse{Record: record}, nil
}

func (c *recordClient) Put(_ context.Context, req *databroker.PutRequest, _ ...grpc.CallOption) (*databroker.PutResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, record := range req.GetRecords() {
		if req.GetIfMatchVersion() && c.records[record.Type+record.Id].GetVersion() != record.Version {
			return nil, databroker.ErrRecordVersionMismatch
		}
	}
	for _, record := range req.GetRecords() {
		c.version++
		record = proto.CloneOf(record)
		record.Version = c.version
		c.records[record.Type+record.Id] = record
		if record.DeletedAt != nil {
			delete(c.records, record.Type+record.Id)
		}
	}
	return &databroker.PutResponse{Records: req.GetRecords()}, nil
}
