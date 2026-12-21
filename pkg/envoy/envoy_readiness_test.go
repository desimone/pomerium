package envoy

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/pkg/health"
	"github.com/pomerium/pomerium/pkg/netutil"
)

func TestServer_readinessProbeSchedule(t *testing.T) {
	var (
		readyCode atomic.Int32
		probes    atomic.Int32
	)
	readyCode.Store(http.StatusServiceUnavailable)

	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		if r.URL.Path != "/ready" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		probes.Add(1)
		w.WriteHeader(int(readyCode.Load()))
	}))
	defer admin.Close()

	addr := netip.MustParseAddrPort(admin.Listener.Addr().String())
	s := &Server{
		ServerOptions: ServerOptions{
			adminAddress: *netutil.NewInternalAddressForTCP(addr),
		},
	}

	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		exited := make(chan struct{})
		done := make(chan struct{})
		defer func() {
			close(exited)
			<-done
		}()

		h := health.NewHTTPProvider(health.GetProviderManager(), health.WithExpectedChecks(health.EnvoyServer))
		status := func() int {
			w := httptest.NewRecorder()
			h.ReadyProbe(w, httptest.NewRequest(http.MethodGet, "/readyz", nil))
			return w.Code
		}

		go func() {
			defer close(done)
			s.readiness(ctx, exited)
		}()
		synctest.Wait()

		// t=1s: first probe fails with 503 -> Core stays 503.
		time.Sleep(time.Second)
		synctest.Wait()
		require.Equal(t, int32(1), probes.Load(), "expected initial probe at 1s")
		require.Equal(t, http.StatusServiceUnavailable, status(), "Core must be 503 after initial miss")

		// Envoy becomes ready before t=2s; Core must recover to 200 by t=3s.
		readyCode.Store(http.StatusOK)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		require.Equal(t, http.StatusOK, status(), "Core must be 200 by 3s after Envoy becomes ready at 2s")
		require.Equal(t, int32(2), probes.Load(), "expected recovery probe at 2s and no extra probe at 3s")

		// After success, probing keeps the 30s period (no probe before t=32s).
		time.Sleep(28 * time.Second)
		synctest.Wait()
		require.Equal(t, int32(2), probes.Load(), "must keep 30s period while Envoy stays ready")
		require.Equal(t, http.StatusOK, status())

		// Periodic probe at t=32s fails -> Core reports 503 and returns to 1s probing.
		readyCode.Store(http.StatusServiceUnavailable)
		time.Sleep(time.Second)
		synctest.Wait()
		require.Equal(t, int32(3), probes.Load(), "expected periodic probe 30s after ready")
		require.Equal(t, http.StatusServiceUnavailable, status(), "Core must report 503 after periodic probe failure")

		// Envoy recovers -> Core must report 200 within 2s and return to 30s period.
		readyCode.Store(http.StatusOK)
		time.Sleep(2 * time.Second)
		synctest.Wait()
		require.Equal(t, http.StatusOK, status(), "Core must recover to 200 within 2s after periodic failure")
		require.Equal(t, int32(4), probes.Load(), "expected 1s retry probe after periodic failure")

		time.Sleep(28 * time.Second)
		synctest.Wait()
		require.Equal(t, int32(4), probes.Load(), "must return to 30s period after recovery")
	})
}
