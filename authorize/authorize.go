// Package authorize is a pomerium service that is responsible for determining
// if a given request should be authorized (AuthZ).
package authorize

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"

	envoy_service_auth_v3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	envoy_eds_v3 "github.com/envoyproxy/go-control-plane/envoy/service/endpoint/v3"
	envoy_service_ratelimit_v3 "github.com/envoyproxy/go-control-plane/envoy/service/ratelimit/v3"
	"github.com/rs/zerolog"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
	oteltrace "go.opentelemetry.io/otel/trace"
	"golang.org/x/sync/errgroup"
	googlegrpc "google.golang.org/grpc"

	extensions_ssh "github.com/pomerium/envoy-custom/api/extensions/filters/network/ssh"
	extensions_event_sinks_grpc "github.com/pomerium/envoy-custom/api/extensions/health_check/event_sinks/grpc"
	"github.com/pomerium/pomerium/authorize/evaluator"
	"github.com/pomerium/pomerium/authorize/internal/store"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/recording"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/internal/telemetry/metrics"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/ssh"
	ssh_cli "github.com/pomerium/pomerium/pkg/ssh/cli"
	"github.com/pomerium/pomerium/pkg/ssh/code"
	"github.com/pomerium/pomerium/pkg/ssh/ratelimit"
	"github.com/pomerium/pomerium/pkg/ssh/tui/style"
	"github.com/pomerium/pomerium/pkg/telemetry/trace"
)

// Authorize struct holds
type Authorize struct {
	logDuration metric.Int64Histogram

	state            atomic.Pointer[authorizeState]
	currentConfig    atomic.Pointer[config.Config]
	extAuthzToken    atomic.Pointer[[]byte]
	accessTracker    *AccessTracker
	ssh              *ssh.StreamManager
	policyIndexer    ssh.PolicyIndexer
	accessRequestMgr *ssh.StreamAccessRequestManager

	tracerProvider oteltrace.TracerProvider
	tracer         oteltrace.Tracer

	outboundGrpcConn grpc.CachedOutboundGRPClientConn
	*ratelimit.RateLimiter
	recordingServer atomic.Pointer[recording.Server]

	sessions    *statecas.SessionCache
	revocations *statecas.RevocationList
	stateStore  statecas.Store
	devices     *statecas.DeviceStore
	records     *statecas.RecordSnapshotStore
	replicaID   string
	reloadMu    sync.Mutex

	routeObsMu   sync.RWMutex
	lastRouteGen map[string]uint64
}

type options struct {
	policyIndexerCtor func(ssh.SSHEvaluator) ssh.PolicyIndexer
	cliController     ssh_cli.InternalCLIController
	rls               envoy_service_ratelimit_v3.RateLimitServiceServer
	sessions          *statecas.SessionCache
	revocations       *statecas.RevocationList
	stateStore        statecas.Store
	replicaID         string
}

// Option configures the Authorize service.
type Option func(*options)

// WithPolicyIndexer sets the policy indexer constructor.
func WithPolicyIndexer(ctor func(ssh.SSHEvaluator) ssh.PolicyIndexer) Option {
	return func(o *options) {
		o.policyIndexerCtor = ctor
	}
}

func WithInternalCLIController(cliCtrl ssh_cli.InternalCLIController) Option {
	return func(o *options) {
		o.cliController = cliCtrl
	}
}

// WithRateLimitServer sets the rate limit server implementation
func WithRateLimitServer(rls envoy_service_ratelimit_v3.RateLimitServiceServer) Option {
	return func(o *options) {
		o.rls = rls
	}
}

func WithRevocations(revocations *statecas.RevocationList) Option {
	return func(o *options) { o.revocations = revocations }
}

func WithStateStore(st statecas.Store, replicaID string) Option {
	return func(o *options) {
		o.stateStore = st
		o.replicaID = replicaID
	}
}

func WithSessionCache(c *statecas.SessionCache) Option {
	return func(o *options) { o.sessions = c }
}

// New validates and creates a new Authorize service from a set of config options.
func New(ctx context.Context, cfg *config.Config, opts ...Option) (*Authorize, error) {
	tracerProvider := trace.NewTracerProvider(ctx, "Authorize")
	tracer := tracerProvider.Tracer(trace.PomeriumCoreTracer)

	o := &options{
		policyIndexerCtor: func(eval ssh.SSHEvaluator) ssh.PolicyIndexer {
			return ssh.NewInMemoryPolicyIndexer(eval)
		},
		cliController: ssh.NewDefaultCLIController(cfg,
			style.NewTheme(style.Ansi16Colors,
				style.WithDeemphasizedColors(style.Ansi16Deemphasized))),
		rls: nil,
	}
	for _, opt := range opts {
		opt(o)
	}

	a := &Authorize{
		logDuration: metrics.Int64Histogram("authorize.log.duration",
			metric.WithDescription("Duration of authorize log execution."),
			metric.WithUnit("ms")),

		tracerProvider:  tracerProvider,
		tracer:          tracer,
		recordingServer: atomic.Pointer[recording.Server]{},

		outboundGrpcConn: grpc.CachedOutboundGRPClientConn{Name: "authorize"},
		sessions:         o.sessions,
		revocations:      o.revocations,
		stateStore:       o.stateStore,
		replicaID:        o.replicaID,
		lastRouteGen:     map[string]uint64{},
	}
	if a.stateStore != nil {
		a.devices = statecas.NewDeviceStore(a.stateStore, a.revocations)
		a.records = statecas.NewRecordSnapshotStore(a.stateStore, a.revocations)
	}
	a.updateExtAuthzToken(cfg)
	state, err := newAuthorizeStateFromConfig(ctx, nil, tracerProvider, cfg, store.New(), &a.outboundGrpcConn, a.stateStore, a.replicaID, a.revocations, a.sessions)
	if err != nil {
		return nil, err
	}
	a.publish(state)
	rls := ratelimit.NewRateLimiter(trace.NewTracerProvider(ctx, "RLS"), o.rls)
	a.RateLimiter = rls
	var codeIssuer code.Issuer
	if !cfg.Options.LegacyDataBrokerDisabled() {
		codeIssuer = code.NewIssuer(ctx, a)
		a.accessRequestMgr = ssh.NewStreamAccessRequestManager(a)
		a.accessTracker = NewAccessTracker(a, accessTrackerMaxSize, accessTrackerDebouncePeriod)
	} else if a.stateStore != nil && a.sessions != nil {
		codeIssuer = code.NewStateCASIssuer(ctx, a.stateStore)
		a.accessRequestMgr = ssh.NewStateCASStreamAccessRequestManager(a.stateStore, a.sessions, a.replicaID)
	}
	a.policyIndexer = o.policyIndexerCtor(a)
	sshAuthOpts := []ssh.Option{
		ssh.WithMetricMeter(otel.Meter("ssh_auth_code")),
		ssh.WithTracer(a.tracerProvider.Tracer(trace.PomeriumCoreTracer)),
	}
	if a.stateStore != nil && a.sessions != nil {
		sshAuthOpts = append(sshAuthOpts,
			ssh.WithSessionResolver(a.resolveSSHSessionStateCAS),
			ssh.WithSessionDeleter(a.sessions.RevokeByID),
		)
	}
	a.ssh = ssh.NewStreamManager(
		ctx,
		ssh.NewAuth(
			a, &a.currentConfig, a.tracerProvider, codeIssuer, a.accessRequestMgr,
			sshAuthOpts...,
		),
		a.policyIndexer,
		a.accessRequestMgr,
		o.cliController,
		cfg,
	)
	if a.revocations != nil {
		prev := a.revocations.OnChange
		a.revocations.OnChange = func() {
			if prev != nil {
				prev()
			}
			a.ssh.TriggerReauth()
		}
	}
	return a, nil
}

func (a *Authorize) RegisterGRPCServices(server *googlegrpc.Server, cfg *config.Config) {
	envoy_service_auth_v3.RegisterAuthorizationServer(server, extAuthzTokenGate{a})
	if a.ssh != nil {
		extensions_ssh.RegisterStreamManagementServer(server, a)
		envoy_eds_v3.RegisterEndpointDiscoveryServiceServer(server, a.ssh)
		extensions_event_sinks_grpc.RegisterHealthCheckEventSinkServer(server, a.ssh)
	}
	if cfg.Options.SSHRLSEnabled {
		envoy_service_ratelimit_v3.RegisterRateLimitServiceServer(server, a.RateLimiter)
	}
}

// GetDataBrokerServiceClient returns the current DataBrokerServiceClient.
func (a *Authorize) GetDataBrokerServiceClient() databroker.DataBrokerServiceClient {
	return a.state.Load().dataBrokerClient
}

// Run runs the authorize service.
func (a *Authorize) Run(ctx context.Context) error {
	defer a.stopped()
	eg, ctx := errgroup.WithContext(ctx)
	if a.ssh != nil {
		eg.Go(func() error {
			return a.ssh.Run(ctx)
		})
	}
	if a.policyIndexer != nil {
		eg.Go(func() error {
			return a.policyIndexer.Run(ctx)
		})
	}
	if a.accessRequestMgr != nil {
		eg.Go(func() error {
			return a.accessRequestMgr.Run(ctx)
		})
	}
	if a.accessTracker != nil {
		eg.Go(func() error {
			a.accessTracker.Run(ctx)
			return nil
		})
	}
	if a.ssh == nil && a.policyIndexer == nil && a.accessRequestMgr == nil && a.accessTracker == nil {
		<-ctx.Done()
		return context.Cause(ctx)
	}
	return eg.Wait()
}

// stopped is called after Run completes
func (a *Authorize) stopped() {
	// stop any active sync queriers
	for _, q := range a.state.Load().syncQueriers {
		q.Stop()
	}
}

func (a *Authorize) publish(state *authorizeState) {
	a.state.Store(state)
	a.currentConfig.Store(state.cfg)
}

func validateOptions(o *config.Options) error {
	sharedKey, err := o.GetSharedKey()
	if err != nil {
		return fmt.Errorf("authorize: bad 'SHARED_SECRET': %w", err)
	}
	if _, err := cryptutil.NewAEADCipher(sharedKey); err != nil {
		return fmt.Errorf("authorize: bad 'SHARED_SECRET': %w", err)
	}
	return nil
}

// newPolicyEvaluator returns an policy evaluator.
func newPolicyEvaluator(
	ctx context.Context,
	opts *config.Options, store *store.Store, previous *evaluator.Evaluator,
	evaluatorOpts ...evaluator.Option,
) (*evaluator.Evaluator, error) {
	metrics.AddPolicyCountCallback("pomerium-authorize", func() int64 {
		return int64(opts.NumPolicies())
	})
	ctx = log.WithContext(ctx, func(c zerolog.Context) zerolog.Context {
		return c.Str("service", "authorize")
	})
	ctx, span := trace.Continue(ctx, "authorize.newPolicyEvaluator")
	defer span.End()

	clientCA, err := opts.DownstreamMTLS.GetCA()
	if err != nil {
		return nil, fmt.Errorf("authorize: invalid client CA: %w", err)
	}

	clientCRL, err := opts.DownstreamMTLS.GetCRL()
	if err != nil {
		return nil, fmt.Errorf("authorize: invalid client CRL: %w", err)
	}

	authenticateURL, err := opts.GetInternalAuthenticateURL()
	if err != nil {
		return nil, fmt.Errorf("authorize: invalid authenticate url: %w", err)
	}

	signingKey, err := opts.GetSigningKey()
	if err != nil {
		return nil, fmt.Errorf("authorize: invalid signing key: %w", err)
	}

	// It is important to add an invalid_client_certificate rule even when the
	// mTLS enforcement behavior is set to reject connections at the listener
	// level, because of the per-route TLSDownstreamClientCA setting.
	addDefaultClientCertificateRule := opts.HasAnyDownstreamMTLSClientCA() &&
		opts.DownstreamMTLS.GetEnforcement() != configpb.MtlsEnforcementMode_POLICY

	clientCertConstraints, err := evaluator.ClientCertConstraintsFromConfig(&opts.DownstreamMTLS)
	if err != nil {
		return nil, fmt.Errorf(
			"authorize: internal error: couldn't build client cert constraints: %w", err,
		)
	}

	allPolicies := slices.Collect(opts.GetAllPolicies())
	evaluatorOpts = append([]evaluator.Option{
		evaluator.WithPolicies(allPolicies),
		evaluator.WithClientCA(clientCA),
		evaluator.WithAddDefaultClientCertificateRule(addDefaultClientCertificateRule),
		evaluator.WithClientCRL(clientCRL),
		evaluator.WithClientCertConstraints(clientCertConstraints),
		evaluator.WithSigningKey(signingKey),
		evaluator.WithAuthenticateURL(authenticateURL.String()),
		evaluator.WithGoogleCloudServerlessAuthenticationServiceAccount(opts.GetGoogleCloudServerlessAuthenticationServiceAccount()),
		evaluator.WithJWTClaimsHeaders(opts.JWTClaimsHeaders),
		evaluator.WithJWTGroupsFilter(opts.JWTGroupsFilter),
		evaluator.WithDefaultJWTIssuerFormat(opts.JWTIssuerFormat),
		evaluator.WithPassIdentityHeaders(opts.PassIdentityHeaders),
	}, evaluatorOpts...)
	return evaluator.New(ctx, store, previous, evaluatorOpts...)
}

// OnConfigChange updates internal structures based on config.Options
func (a *Authorize) OnConfigChange(ctx context.Context, cfg *config.Config) {
	a.reloadMu.Lock()
	defer a.reloadMu.Unlock()
	currentState := a.state.Load()
	a.updateExtAuthzToken(cfg)
	newState, err := newAuthorizeStateFromConfig(ctx, currentState, a.tracerProvider, cfg, store.New(), &a.outboundGrpcConn, a.stateStore, a.replicaID, a.revocations, a.sessions)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("authorize: error updating state")
		return
	}
	a.publish(newState)
	if a.ssh != nil {
		a.ssh.OnConfigChange(cfg)
	}
}
