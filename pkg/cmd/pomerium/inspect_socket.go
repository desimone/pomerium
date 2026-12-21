package pomerium

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/pomerium/pomerium/authorize"
	"github.com/pomerium/pomerium/internal/controlplane"
)

// ServeInspectSocket serves non-secret diagnostics (`authorize.InspectStatus`
// plus live legacy DataBroker guard telemetry) over a local 0600 Unix domain
// socket for `pomerium inspect -o json`.
func ServeInspectSocket(ctx context.Context, socketPath string, authz *authorize.Authorize, cp *controlplane.Server) error {
	if socketPath == "" || authz == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o700); err != nil {
		return fmt.Errorf("inspect socket mkdir: %w", err)
	}
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return fmt.Errorf("inspect socket listen %q: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return fmt.Errorf("inspect socket chmod 0600: %w", err)
	}
	type inspectPayload struct {
		authorize.InspectStatus
		LegacyDataBroker *controlplane.LegacyDataBrokerGuardStatus `json:"legacy_databroker,omitempty"`
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/inspect", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		payload := inspectPayload{InspectStatus: authz.Inspect()}
		if cp != nil {
			st := cp.LegacyDataBrokerGuardStatus()
			payload.LegacyDataBroker = &st
		}
		_ = json.NewEncoder(w).Encode(payload)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		_ = os.Remove(socketPath)
	}()
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = ln.Close()
		}
	}()
	return nil
}

// FetchInspect queries the local 0600 inspect Unix socket and returns raw JSON.
func FetchInspect(ctx context.Context, socketPath string) ([]byte, error) {
	if socketPath == "" {
		return nil, errors.New("inspect socket path is required (--socket or inspect_socket_path)")
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(dctx, "unix", socketPath)
			},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/inspect", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("inspect socket returned HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
}
