// Package pomerium houses the main pomerium CLI command.
package pomerium

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sync"
	"time"

	oteltrace "go.opentelemetry.io/otel/trace"
	"go.uber.org/automaxprocs/maxprocs"
	"golang.org/x/sync/errgroup"

	"github.com/pomerium/pomerium/authenticate"
	"github.com/pomerium/pomerium/authorize"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/config/envoyconfig/filemgr"
	databroker_service "github.com/pomerium/pomerium/databroker"
	"github.com/pomerium/pomerium/internal/analytics"
	"github.com/pomerium/pomerium/internal/autocert"
	"github.com/pomerium/pomerium/internal/controlplane"
	"github.com/pomerium/pomerium/internal/databroker"
	"github.com/pomerium/pomerium/internal/events"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/registry"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/internal/version"
	"github.com/pomerium/pomerium/pkg/contextutil"
	derivecert_config "github.com/pomerium/pomerium/pkg/derivecert/config"
	"github.com/pomerium/pomerium/pkg/enterprise"
	"github.com/pomerium/pomerium/pkg/envoy"
	"github.com/pomerium/pomerium/pkg/envoy/files"
	"github.com/pomerium/pomerium/pkg/health"
	"github.com/pomerium/pomerium/pkg/telemetry/trace"
	"github.com/pomerium/pomerium/proxy"
)

type Options struct {
	fileMgr                    *filemgr.Manager
	envoyServerOptions         []envoy.ServerOption
	databrokerServerOptions    []databroker_service.Option
	authorizeServerOptions     []authorize.Option
	authenticateServiceOptions []authenticate.Option
	controlPlaneServerOptions  []controlplane.Option
}

type Option func(*Options)

func (o *Options) apply(opts ...Option) {
	for _, op := range opts {
		op(o)
	}
}

func WithOverrideFileManager(fileMgr *filemgr.Manager) Option {
	return func(o *Options) {
		o.fileMgr = fileMgr
	}
}

func WithEnvoyServerOptions(opts ...envoy.ServerOption) Option {
	return func(o *Options) {
		o.envoyServerOptions = append(o.envoyServerOptions, opts...)
	}
}

func WithDataBrokerServerOptions(opts ...databroker_service.Option) Option {
	return func(o *Options) {
		o.databrokerServerOptions = append(o.databrokerServerOptions, opts...)
	}
}

func WithAuthorizeServerOptions(opts ...authorize.Option) Option {
	return func(o *Options) {
		o.authorizeServerOptions = append(o.authorizeServerOptions, opts...)
	}
}

func WithAuthenticateServerOptions(opts ...authenticate.Option) Option {
	return func(o *Options) {
		o.authenticateServiceOptions = append(o.authenticateServiceOptions, opts...)
	}
}

func WithControlPlaneServerOptions(opts ...controlplane.Option) Option {
	return func(o *Options) {
		o.controlPlaneServerOptions = append(o.controlPlaneServerOptions, opts...)
	}
}

// Run runs the main pomerium application.
func Run(ctx context.Context, src config.Source, opts ...Option) error {
	p := New(opts...)
	tracerProvider := trace.NewTracerProvider(ctx, "Pomerium")

	if err := p.Start(ctx, tracerProvider, src); err != nil {
		return err
	}
	return p.Wait()
}

var ErrShutdown = errors.New("Shutdown() called")

type Pomerium struct {
	Options
	errGroup *errgroup.Group

	startMu       sync.Mutex
	cancel        context.CancelCauseFunc
	envoyServer   *envoy.Server
	envoyShutdown chan error
	traceClientMu sync.Mutex
}

func New(opts ...Option) *Pomerium {
	options := Options{}
	options.apply(opts...)

	return &Pomerium{
		Options:       options,
		envoyShutdown: make(chan error, 1),
	}
}

func (p *Pomerium) Start(ctx context.Context, tracerProvider oteltrace.TracerProvider, src config.Source) error {
	p.startMu.Lock()
	defer p.startMu.Unlock()
	startTime := time.Now()
	p.updateTraceClient(ctx, src.GetConfig())
	ctx, p.cancel = context.WithCancelCause(ctx)
	_, _ = maxprocs.Set(maxprocs.Logger(func(s string, i ...any) { log.Ctx(ctx).Debug().Msgf(s, i...) }))

	license, licenseURL := version.License()
	evt := log.Ctx(ctx).Info().
		Str("envoy-version", files.Lockfile().Version).
		Str("envoy-license", files.EmbeddedEnvoyLicenseIdentifierOrError()).
		Str("version", version.FullVersion()).
		Str("license", license).
		Str("license-url", licenseURL)
	if buildTime := version.BuildTime(); buildTime != "" {
		evt = evt.Str("built", buildTime)
	}
	evt.Msg("cmd/pomerium")

	src, err := config.NewLayeredSource(ctx, src, derivecert_config.NewBuilder())
	if err != nil {
		return err
	}

	noLegacyDB := src.GetConfig().Options.LegacyDataBrokerDisabled()
	if !noLegacyDB {
		src = databroker.NewConfigSource(ctx, tracerProvider, src, databroker.EnableConfigValidation(true))
	}
	_ = config.NewLogManager(ctx, src)

	// trigger changes when underlying files are changed
	src = config.NewFileWatcherSource(ctx, src)

	if !noLegacyDB {
		// possibly run the embedded enterprise console
		enterpriseManager := enterprise.New(ctx, src)
		context.AfterFunc(ctx, func() {
			enterpriseManager.Close()
		})
		src = enterpriseManager
	}

	src, err = autocert.New(ctx, src)
	if err != nil {
		return err
	}

	// override the default http transport so we can use the custom CA in the TLS client config (#1570)
	globalConfigSource.Swap(ctx, src)

	metricsMgr := config.NewMetricsManager(ctx, src)

	eventsMgr := events.New()

	fileMgr := p.fileMgr
	if fileMgr == nil {
		fileMgr = filemgr.NewManager()
	}

	cfg := src.GetConfig()
	src.OnConfigChange(ctx, p.updateTraceClient)

	// Open the optional CAS state store, revocation list, and disposable SQLite
	// session projection when state_storage_dsn is configured.
	var (
		sessions    *statecas.SessionCache
		stateStore  statecas.Store
		revocations *statecas.RevocationList
		replicaID   string
	)
	if cfg.Options.StateStorageDSN != "" {
		sharedKey, keyErr := cfg.Options.GetSharedKey()
		if keyErr != nil {
			return fmt.Errorf("statecas: shared key required: %w", keyErr)
		}
		fallbackKeys, fbErr := cfg.Options.GetStateFallbackKeys()
		if fbErr != nil {
			return fmt.Errorf("statecas: fallback keys: %w", fbErr)
		}
		stateStore, err = statecas.Open(ctx, cfg.Options.StateStorageDSN, statecas.OpenOptions{
			Prefix:          cfg.Options.StateStoragePrefix,
			EncryptionKey:   sharedKey,
			EncryptionKeyID: cfg.Options.StateEncryptionKeyID,
			FallbackKeys:    fallbackKeys,
		})
		if err != nil {
			return fmt.Errorf("opening state storage %s: %w", redactDSN(cfg.Options.StateStorageDSN), err)
		}
		context.AfterFunc(ctx, func() {
			_ = stateStore.Close()
		})
		syncInterval := cfg.Options.StateRevocationSyncInterval
		if syncInterval <= 0 {
			syncInterval = 5 * time.Second
		}
		maxStaleness := cfg.Options.StateRevocationMaxStaleness
		if maxStaleness <= 0 {
			maxStaleness = 30 * time.Second
		}
		revocations = statecas.NewShardedRevocationList(stateStore, cfg.Options.StateRevocationShards, syncInterval, maxStaleness, true)
		if _, serr := revocations.SyncOnce(ctx); serr != nil {
			return fmt.Errorf("statecas: initial revocation list sync failed: %w", serr)
		}
		if _, derr := statecas.VerifyDeploymentReadyWithRevocations(ctx, stateStore, revocations); derr != nil {
			return fmt.Errorf("statecas: deployment verification failed: %w", derr)
		}
		revocations.StartBackgroundSync(ctx)
		if cfg.Options.DataBroker.StorageType != config.StoragePostgresName {
			sessions, err = statecas.NewSessionCache(ctx, revocations)
			if err != nil {
				return err
			}
			sessions.ConfigureRetention(cfg.Options.StateStrictIdleTimeout, cfg.Options.CookieExpire)
			src.OnConfigChange(ctx, func(_ context.Context, cfg *config.Config) {
				sessions.ConfigureRetention(cfg.Options.StateStrictIdleTimeout, cfg.Options.CookieExpire)
			})
		}
		host, _ := os.Hostname()
		replicaID = fmt.Sprintf("%s-%d", host, os.Getpid())
	}

	analyticsReporter := analytics.New()
	src.OnConfigChange(ctx, func(_ context.Context, cfg *config.Config) {
		analyticsReporter.UpdateConfig(cfg)
	})
	analyticsReporter.UpdateConfig(cfg)

	// setup the control plane
	cpOpts := append([]controlplane.Option{controlplane.WithStartTime(startTime)}, p.controlPlaneServerOptions...)
	if stateStore != nil {
		cpOpts = append(cpOpts, controlplane.WithStateStore(stateStore, revocations, replicaID))
	}
	controlPlane, err := controlplane.NewServer(
		ctx,
		cfg,
		metricsMgr,
		eventsMgr,
		fileMgr,
		cpOpts...,
	)
	if err != nil {
		return fmt.Errorf("error creating control plane: %w", err)
	}
	src.OnConfigChange(ctx,
		func(ctx context.Context, cfg *config.Config) {
			if err := controlPlane.OnConfigChange(ctx, cfg); err != nil {
				log.Ctx(ctx).Error().Err(err).Msg("config change")
			}
		})

	if err = controlPlane.OnConfigChange(ctx, src.GetConfig()); err != nil {
		return fmt.Errorf("applying config: %w", err)
	}

	log.Ctx(ctx).Info().
		Str("grpc-port", src.GetConfig().GRPCPort).
		Str("http-port", src.GetConfig().HTTPPort).
		Str("outbound-port", src.GetConfig().OutboundPort).
		Str("metrics-port", src.GetConfig().MetricsPort).
		Str("debug-port", src.GetConfig().DebugPort).
		Str("health-addr", src.GetConfig().Options.HealthCheckAddr).
		Str("acme-tls-alpn-port", src.GetConfig().ACMETLSALPNPort).
		Msg("server started")

	// create envoy server
	p.envoyServer, err = envoy.NewServer(ctx, p.envoyShutdown, src, controlPlane.Builder, p.envoyServerOptions...)
	if err != nil {
		return fmt.Errorf("error creating envoy server: %w", err)
	}
	context.AfterFunc(ctx, func() {
		p.envoyServer.Close()
	})

	// add services
	controlPlaneChecks := []health.Check{}
	if config.IsAuthenticate(src.GetConfig().Options.Services) {
		controlPlaneChecks = append(controlPlaneChecks, health.AuthenticateService)
		authOpts := append([]authenticate.Option(nil), p.authenticateServiceOptions...)
		if revocations != nil {
			authOpts = append(authOpts, authenticate.WithRevocations(revocations), authenticate.WithSessionCache(sessions))
		}
		if stateStore != nil {
			authOpts = append(authOpts, authenticate.WithStateStore(stateStore))
		}
		if err := setupAuthenticate(ctx, src, controlPlane, authOpts...); err != nil {
			return err
		}
	}
	var authorizeServer *authorize.Authorize
	if config.IsAuthorize(src.GetConfig().Options.Services) {
		authzOpts := append([]authorize.Option(nil), p.authorizeServerOptions...)
		if revocations != nil {
			authzOpts = append(authzOpts, authorize.WithRevocations(revocations), authorize.WithSessionCache(sessions))
		}
		if stateStore != nil {
			authzOpts = append(authzOpts, authorize.WithStateStore(stateStore, replicaID))
		}
		authorizeServer, err = setupAuthorize(ctx, src, controlPlane, authzOpts...)
		if err != nil {
			return err
		}
		if cfg.Options.InspectSocketPath != "" {
			if err := ServeInspectSocket(ctx, cfg.Options.InspectSocketPath, authorizeServer, controlPlane); err != nil {
				return fmt.Errorf("starting inspect socket: %w", err)
			}
		}
	}
	var dataBrokerServer *databroker_service.DataBroker
	if config.IsDataBroker(src.GetConfig().Options.Services) && !noLegacyDB {
		dataBrokerServer, err = setupDataBroker(ctx, src, controlPlane, eventsMgr, analyticsReporter, p.databrokerServerOptions...)
		if err != nil {
			return fmt.Errorf("setting up databroker: %w", err)
		}
	}

	if !noLegacyDB {
		if err = setupRegistryReporter(ctx, tracerProvider, src); err != nil {
			return fmt.Errorf("setting up registry reporter: %w", err)
		}
	}

	var proxyServer *proxy.Proxy
	if config.IsProxy(src.GetConfig().Options.Services) {
		controlPlaneChecks = append(controlPlaneChecks, health.ProxyService)
		var proxyOpts []proxy.Option
		if stateStore != nil {
			proxyOpts = append(proxyOpts, proxy.WithStateStore(stateStore, revocations, replicaID, sessions))
		}
		proxyServer, err = setupProxy(ctx, src, controlPlane, proxyOpts...)
		if err != nil {
			return fmt.Errorf("error setting up proxy: %w", err)
		}
	}

	controlPlane.RegisterAdditionalExpectedChecks(ctx, cfg, p.envoyServer)

	// run everything
	p.errGroup, ctx = errgroup.WithContext(ctx)
	p.errGroup.Go(func() error {
		analyticsReporter.Run(ctx)
		return nil
	})
	if authorizeServer != nil {
		p.errGroup.Go(func() error {
			health.ReportRunning(health.AuthorizationService)
			defer health.ReportTerminating(health.AuthorizationService)
			return authorizeServer.Run(ctx)
		})
	}
	p.errGroup.Go(func() error {
		for _, check := range controlPlaneChecks {
			health.ReportRunning(check)
		}
		defer func() {
			for _, check := range controlPlaneChecks {
				health.ReportTerminating(check)
			}
		}()
		return controlPlane.Run(ctx)
	})
	if dataBrokerServer != nil {
		p.errGroup.Go(func() error {
			defer func() {
				checks := []health.Check{
					health.StorageBackend,
					health.DatabrokerInitialSync,
					health.DatabrokerBuildConfig,
				}

				for _, check := range checks {
					health.ReportTerminating(check)
				}
			}()
			return dataBrokerServer.Run(ctx)
		})
	}
	if proxyServer != nil {
		p.errGroup.Go(func() error {
			return proxyServer.Run(ctx)
		})
	}
	return nil
}

func (p *Pomerium) Shutdown(ctx context.Context) error {
	p.startMu.Lock()
	envoyServer := p.envoyServer
	p.startMu.Unlock()
	var errs []error
	if envoyServer != nil {
		_ = trace.WaitForSpans(ctx, p.envoyServer.ExitGracePeriod())
		errs = append(errs, p.envoyServer.Close()) // this only errors if signaling envoy fails
	}
	p.cancel(fmt.Errorf("requested manual Shutdown() : %w", contextutil.ErrShutdown))
	errs = append(errs, p.Wait())
	return errors.Join(errs...)
}

func (p *Pomerium) Wait() error {
	errW := p.errGroup.Wait()
	if errors.Is(errW, contextutil.ErrShutdown) {
		errW = nil
	}
	errS := <-p.envoyShutdown
	return errors.Join(errW, errS)
}

func setupAuthenticate(ctx context.Context, src config.Source, controlPlane *controlplane.Server, opts ...authenticate.Option) error {
	svc, err := authenticate.New(ctx, src.GetConfig(), opts...)
	if err != nil {
		return fmt.Errorf("error creating authenticate service: %w", err)
	}
	err = controlPlane.EnableAuthenticate(ctx, svc)
	if err != nil {
		return fmt.Errorf("error adding authenticate service to control plane: %w", err)
	}

	src.OnConfigChange(ctx, svc.OnConfigChange)
	svc.OnConfigChange(ctx, src.GetConfig())
	log.Ctx(ctx).Info().Msg("enabled authenticate service")

	return nil
}

func setupAuthorize(ctx context.Context, src config.Source, controlPlane *controlplane.Server, opts ...authorize.Option) (*authorize.Authorize, error) {
	svc, err := authorize.New(ctx, src.GetConfig(), opts...)
	if err != nil {
		return nil, fmt.Errorf("error creating authorize service: %w", err)
	}
	svc.RegisterGRPCServices(controlPlane.GRPCServer, src.GetConfig())
	log.Ctx(ctx).Info().Msg("enabled authorize service")
	src.OnConfigChange(ctx, svc.OnConfigChange)
	svc.OnConfigChange(ctx, src.GetConfig())
	return svc, nil
}

func setupDataBroker(ctx context.Context,
	src config.Source,
	controlPlane *controlplane.Server,
	eventsMgr *events.Manager,
	analyticsReporter analytics.Reporter,
	opts ...databroker_service.Option,
) (*databroker_service.DataBroker, error) {
	svc, err := databroker_service.New(ctx, src.GetConfig(), eventsMgr, analyticsReporter, opts...)
	if err != nil {
		return nil, fmt.Errorf("error creating databroker service: %w", err)
	}
	svc.RegisterConnectServices(controlPlane.ConnectMux)
	svc.RegisterGRPCServices(controlPlane.GRPCServer)
	controlPlane.EnableDataBrokerDebug(svc)
	log.Ctx(ctx).Info().Msg("enabled databroker service")
	src.OnConfigChange(ctx, svc.OnConfigChange)
	svc.OnConfigChange(ctx, src.GetConfig())
	return svc, nil
}

func setupRegistryReporter(ctx context.Context, tracerProvider oteltrace.TracerProvider, src config.Source) error {
	reporter := registry.NewReporter(tracerProvider)
	src.OnConfigChange(ctx, reporter.OnConfigChange)
	reporter.OnConfigChange(ctx, src.GetConfig())
	return nil
}

func setupProxy(ctx context.Context, src config.Source, controlPlane *controlplane.Server, opts ...proxy.Option) (*proxy.Proxy, error) {
	svc, err := proxy.New(ctx, src.GetConfig(), opts...)
	if err != nil {
		return nil, fmt.Errorf("error creating proxy service: %w", err)
	}
	err = controlPlane.EnableProxy(ctx, svc)
	if err != nil {
		return nil, fmt.Errorf("error adding proxy service to control plane: %w", err)
	}

	log.Ctx(ctx).Info().Msg("enabled proxy service")
	src.OnConfigChange(ctx, svc.OnConfigChange)
	svc.OnConfigChange(ctx, src.GetConfig())

	return svc, nil
}

func redactDSN(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "<invalid-dsn>"
	}
	u.User = nil
	u.RawQuery = ""
	u.Fragment = ""
	if u.Scheme == "" {
		return raw
	}
	return u.String()
}

func (p *Pomerium) updateTraceClient(ctx context.Context, cfg *config.Config) {
	sc, ok := trace.RemoteClientFromContext(ctx).(trace.SyncClient)
	if !ok {
		return
	}
	newClient, err := trace.NewTraceClientFromConfig(cfg.Options.Tracing)
	if err != nil {
		log.Ctx(ctx).Warn().Err(err).Msg("error configuring trace client")
	} else {
		go func() {
			if !p.traceClientMu.TryLock() {
				log.Ctx(ctx).
					Debug().
					Msg("waiting for a previous trace client update to complete")
				p.traceClientMu.Lock()
			}
			defer p.traceClientMu.Unlock()

			if err := sc.Update(ctx, newClient); err != nil {
				log.Ctx(ctx).
					Warn().
					Err(err).
					Msg("error updating trace client")
			}
			provider := "none"
			if cfg.Options.Tracing.OtelTracesExporter != nil {
				provider = *cfg.Options.Tracing.OtelTracesExporter
			}
			log.Ctx(ctx).
				Debug().
				Str("provider", provider).
				Msg("trace client updated")
		}()
	}
}
