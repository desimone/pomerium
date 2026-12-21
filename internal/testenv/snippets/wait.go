package snippets

import (
	"fmt"
	"net/http"
	"time"

	"github.com/pomerium/pomerium/internal/testenv"
	"github.com/pomerium/pomerium/pkg/telemetry/trace"
)

func WaitStartupComplete(env testenv.Environment, timeout ...time.Duration) time.Duration {
	if env.GetState() == testenv.NotRunning {
		panic("test bug: WaitStartupComplete called before starting the test environment")
	}
	_, span := trace.Continue(env.Context(), "snippets.WaitStartupComplete")
	defer span.End()
	start := time.Now()
	if len(timeout) == 0 {
		timeout = append(timeout, 1*time.Minute)
	}
	if env.StateStorageDSN() != "" {
		deadline := start.Add(timeout[0])
		url := fmt.Sprintf("http://127.0.0.1:%d/readyz", env.Ports().Health.Value())
		for time.Now().Before(deadline) {
			resp, err := http.Get(url)
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					return time.Since(start)
				}
			}
			time.Sleep(50 * time.Millisecond)
		}
		return time.Since(start)
	}
	recorder := env.NewLogRecorder()
	recorder.WaitForMatch(map[string]any{
		"syncer-id":   "databroker",
		"syncer-type": "type.googleapis.com/pomerium.config.Config",
		"message":     "databroker/syncer: listening for updates",
	}, timeout...)
	return time.Since(start)
}
