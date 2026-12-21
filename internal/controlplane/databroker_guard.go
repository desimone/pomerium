package controlplane

import (
	"context"
	"slices"
	"strings"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/pomerium/pomerium/internal/log"
)

// LegacyDataBrokerGuardStatus reports whether the legacy DataBroker is disabled,
// whether any DataBroker/Registry gRPC service was registered, and any forbidden
// DataBroker/Registry RPCs attempted while the guard was active.
type LegacyDataBrokerGuardStatus struct {
	Disabled          bool     `json:"disabled"`
	ServiceRegistered bool     `json:"service_registered"`
	ForbiddenRPCCount uint64   `json:"forbidden_rpc_count"`
	ForbiddenMethods  []string `json:"forbidden_methods,omitempty"`
}

type legacyDataBrokerGuard struct {
	disabled bool

	mu      sync.Mutex
	count   uint64
	methods map[string]struct{}
}

func newLegacyDataBrokerGuard(disabled bool) *legacyDataBrokerGuard {
	return &legacyDataBrokerGuard{
		disabled: disabled,
		methods:  make(map[string]struct{}),
	}
}

func isLegacyDataBrokerMethod(fullMethod string) bool {
	return strings.HasPrefix(fullMethod, "/databroker.") ||
		strings.HasPrefix(fullMethod, "/registry.")
}

func isLegacyDataBrokerService(serviceName string) bool {
	return strings.HasPrefix(serviceName, "databroker.") ||
		strings.HasPrefix(serviceName, "registry.")
}

func (g *legacyDataBrokerGuard) record(ctx context.Context, fullMethod string) error {
	g.mu.Lock()
	g.count++
	g.methods[fullMethod] = struct{}{}
	g.mu.Unlock()
	log.Ctx(ctx).Error().
		Str("method", fullMethod).
		Msg("FORBIDDEN legacy databroker RPC attempted while legacy databroker is disabled")
	return status.Errorf(codes.FailedPrecondition, "legacy databroker RPC %s is forbidden when databroker_storage_type=none", fullMethod)
}

func (g *legacyDataBrokerGuard) unaryInterceptor() grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if g.disabled && isLegacyDataBrokerMethod(info.FullMethod) {
			return nil, g.record(ctx, info.FullMethod)
		}
		return handler(ctx, req)
	}
}

func (g *legacyDataBrokerGuard) streamInterceptor() grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if g.disabled && isLegacyDataBrokerMethod(info.FullMethod) {
			return g.record(ss.Context(), info.FullMethod)
		}
		return handler(srv, ss)
	}
}

func (g *legacyDataBrokerGuard) unknownServiceHandler() grpc.StreamHandler {
	return func(_ any, ss grpc.ServerStream) error {
		method, _ := grpc.MethodFromServerStream(ss)
		if g.disabled && isLegacyDataBrokerMethod(method) {
			return g.record(ss.Context(), method)
		}
		return status.Errorf(codes.Unimplemented, "unknown service %s", method)
	}
}

func (g *legacyDataBrokerGuard) snapshot(grpcServer *grpc.Server) LegacyDataBrokerGuardStatus {
	out := LegacyDataBrokerGuardStatus{Disabled: g.disabled}
	if grpcServer != nil {
		for svc := range grpcServer.GetServiceInfo() {
			if isLegacyDataBrokerService(svc) {
				out.ServiceRegistered = true
				break
			}
		}
	}
	g.mu.Lock()
	out.ForbiddenRPCCount = g.count
	if len(g.methods) > 0 {
		out.ForbiddenMethods = make([]string, 0, len(g.methods))
		for m := range g.methods {
			out.ForbiddenMethods = append(out.ForbiddenMethods, m)
		}
		slices.Sort(out.ForbiddenMethods)
	}
	g.mu.Unlock()
	return out
}
