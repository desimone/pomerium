package statecas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// httpTokenExchanger calls a real HTTP token endpoint (used by child OS
// processes in the 2-process rolling-update test).
type httpTokenExchanger struct {
	endpoint string
	client   *http.Client
}

func (h *httpTokenExchanger) Exchange(ctx context.Context, _ GrantKey, refreshToken string) (*TokenExchangeResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.endpoint+"?rt="+refreshToken, nil)
	if err != nil {
		return nil, err
	}
	resp, err := h.client.Do(req)
	if err != nil {
		return nil, &ExchangeError{Outcome: OutcomeUnknown, Err: err}
	}
	defer resp.Body.Close()
	var body struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		Error        string `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if resp.StatusCode != http.StatusOK {
		return nil, ClassifyTokenExchangeError(resp.StatusCode, nil, 0, errors.New(body.Error))
	}
	return &TokenExchangeResult{
		AccessToken:  body.AccessToken,
		RefreshToken: body.RefreshToken,
		ExpiresIn:    time.Hour,
	}, nil
}

// TestSQLite_TwoProcessRollingUpdateOverlap proves that two separate OS
// processes (modeling Old Pod + New Pod overlapping on one local PVC during a
// single-node rolling update) can share ONE SQLite WAL file:// store safely:
//  1. 200 concurrent CAS increments across 2 OS processes -> 0 lost writes.
//  2. 40 concurrent token refresh requests across 2 OS processes against a
//     strict revoke-on-reuse HTTP IdP -> exactly 1 wire call, 0 reuse alarms.
//
// (Pebble refuses the second OS process with EAGAIN on its exclusive LOCK file.)
func TestSQLite_TwoProcessRollingUpdateOverlap(t *testing.T) {
	t.Run("two_os_processes_cas_counter_zero_lost_writes", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "rolling-counter")
		ss, err := OpenSQLite("file://" + dir)
		require.NoError(t, err)
		_, err = ss.PutIfNoneMatch(t.Context(), "counter", []byte("0"))
		require.NoError(t, err)
		require.NoError(t, ss.Close())

		exe, err := os.Executable()
		require.NoError(t, err)

		const procs = 2
		const perProc = 100
		startAt := time.Now().Add(200 * time.Millisecond).UnixNano()

		cmds := make([]*exec.Cmd, procs)
		outCh := make(chan struct {
			idx int
			out []byte
			err error
		}, procs)
		for i := range procs {
			cmd := exec.Command(exe, "-test.run=^TestSQLiteHelper_CounterChild$")
			cmd.Env = append(os.Environ(),
				"SPIKE_SQLITE_HELPER=counter",
				"SPIKE_SQLITE_DIR="+dir,
				fmt.Sprintf("SPIKE_SQLITE_ITERS=%d", perProc),
				fmt.Sprintf("SPIKE_SQLITE_START=%d", startAt),
			)
			cmds[i] = cmd
			go func(idx int, c *exec.Cmd) {
				out, err := c.CombinedOutput()
				outCh <- struct {
					idx int
					out []byte
					err error
				}{idx, out, err}
			}(i, cmd)
		}

		for range procs {
			res := <-outCh
			require.NoError(t, res.err, "child %d failed:\n%s", res.idx, string(res.out))
		}

		ss2, err := OpenSQLite("file://" + dir)
		require.NoError(t, err)
		defer ss2.Close()
		obj, err := ss2.Get(t.Context(), "counter")
		require.NoError(t, err)
		assert.Equal(t, strconv.Itoa(procs*perProc), string(obj.Data), "exact counter across 2 OS processes")
		assert.True(t, len(obj.Version) > 10 && obj.Version[:2] == "v-", "version must be a unique 128-bit token, got %q", obj.Version)
		t.Logf("SQLite WAL 2-OS-process rolling overlap counter: expected=%d got=%s version=%s (0 lost writes)",
			procs*perProc, string(obj.Data), obj.Version)
	})

	t.Run("two_os_processes_rotating_refresh_exactly_one_idp_call", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "rolling-grant")
		idp := newStrictFakeIDP()
		key := GrantKey{ViewerID: "alice", Upstream: "https://okta.example.com", AuthzContext: "rolling-mcp"}
		idp.Register(key, "rt-init")
		idp.exchangeHook = func(_ context.Context, _ GrantKey, _ string) (*TokenExchangeResult, error) {
			time.Sleep(40 * time.Millisecond)
			return nil, nil
		}

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rt := r.URL.Query().Get("rt")
			res, err := idp.Exchange(r.Context(), key, rt)
			w.Header().Set("Content-Type", "application/json")
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"access_token":  res.AccessToken,
				"refresh_token": res.RefreshToken,
			})
		}))
		t.Cleanup(srv.Close)

		// Seed expired grant before spawning Old Pod and New Pod OS processes.
		ss, err := OpenSQLite("file://" + dir)
		require.NoError(t, err)
		seeder := NewGrantOwner("seeder", ss, &httpTokenExchanger{endpoint: srv.URL, client: srv.Client()})
		require.NoError(t, seeder.Seed(t.Context(), key, "at-expired", "rt-init", time.Now().Add(-time.Minute)))
		require.NoError(t, ss.Close())

		exe, err := os.Executable()
		require.NoError(t, err)

		const procs = 2
		startAt := time.Now().Add(200 * time.Millisecond).UnixNano()
		outCh := make(chan struct {
			idx int
			out []byte
			err error
		}, procs)
		for i := range procs {
			cmd := exec.Command(exe, "-test.run=^TestSQLiteHelper_GrantChild$")
			cmd.Env = append(os.Environ(),
				"SPIKE_SQLITE_HELPER=grant",
				"SPIKE_SQLITE_DIR="+dir,
				"SPIKE_SQLITE_IDP="+srv.URL,
				fmt.Sprintf("SPIKE_SQLITE_REPLICA=pod-proc-%d", i),
				fmt.Sprintf("SPIKE_SQLITE_START=%d", startAt),
			)
			go func(idx int, c *exec.Cmd) {
				out, err := c.CombinedOutput()
				outCh <- struct {
					idx int
					out []byte
					err error
				}{idx, out, err}
			}(i, cmd)
		}

		for range procs {
			res := <-outCh
			require.NoError(t, res.err, "grant child %d failed:\n%s", res.idx, string(res.out))
		}

		assert.Equal(t, int64(1), idp.wireCalls.Load(), "2 overlapping OS processes must send exactly 1 IdP call")
		assert.Equal(t, int64(0), idp.reuseEvents.Load(), "0 reuse revocations across 2 OS processes")
		assert.False(t, idp.IsRevoked(key))
		t.Logf("SQLite WAL 2-OS-process rolling overlap grant refresh: 40 total reqs across 2 OS procs -> wire_calls=%d reuse_events=%d",
			idp.wireCalls.Load(), idp.reuseEvents.Load())
	})

	t.Run("kill9_mid_commit_preserves_every_acknowledged_write_and_online_backup", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "sqlite-kill9")
		ackFile := filepath.Join(t.TempDir(), "acks.log")

		ss, err := OpenSQLite("file://" + dir)
		require.NoError(t, err)
		verStr, err := ss.Version(t.Context())
		require.NoError(t, err)
		_, err = ss.PutIfNoneMatch(t.Context(), "durable-counter", []byte("0"))
		require.NoError(t, err)
		require.NoError(t, ss.Close())

		exe, err := os.Executable()
		require.NoError(t, err)

		// Run 10 SIGKILL cycles while child continuously runs synced CAS writes
		// and logs each acknowledged counter value to a separate file.
		var lastAcked int
		readAck := func() int {
			rawAck, rerr := os.ReadFile(ackFile)
			if rerr != nil || len(rawAck) == 0 {
				return lastAcked
			}
			var parsed int
			_, _ = fmt.Sscanf(string(rawAck), "%d", &parsed)
			if parsed > lastAcked {
				return parsed
			}
			return lastAcked
		}

		for cycle := range 10 {
			prevAck := lastAcked
			cmd := exec.Command(exe, "-test.run=^TestSQLiteHelper_Kill9Child$")
			cmd.Env = append(os.Environ(),
				"SPIKE_SQLITE_HELPER=kill9",
				"SPIKE_SQLITE_DIR="+dir,
				"SPIKE_SQLITE_ACK="+ackFile,
			)
			require.NoError(t, cmd.Start())
			// Wait until child has started committing under load, then SIGKILL mid-stream.
			waitDeadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(waitDeadline) && readAck() < prevAck+2 {
				time.Sleep(10 * time.Millisecond)
			}
			time.Sleep(time.Duration(5+cycle*2) * time.Millisecond)
			_ = cmd.Process.Kill()
			_ = cmd.Wait()

			lastAcked = readAck()

			// Reopen SQLite WAL after SIGKILL: must open cleanly with value >= lastAcked!
			check, err := OpenSQLite("file://" + dir)
			require.NoError(t, err, "cycle %d: reopen after SIGKILL must succeed", cycle)
			obj, err := check.Get(t.Context(), "durable-counter")
			require.NoError(t, err)
			got, err := strconv.Atoi(string(obj.Data))
			require.NoError(t, err)
			assert.GreaterOrEqual(t, got, lastAcked,
				"cycle %d: acknowledged write lost after SIGKILL! got=%d lastAcked=%d", cycle, got, lastAcked)

			// Exercise online consistent backup via VACUUM INTO.
			if cycle == 9 {
				backupPath := filepath.Join(t.TempDir(), "backup.db")
				require.NoError(t, check.Backup(t.Context(), backupPath))
				bk, err := OpenSQLite("file://" + backupPath)
				require.NoError(t, err)
				bkObj, err := bk.Get(t.Context(), "durable-counter")
				require.NoError(t, err)
				assert.Equal(t, string(obj.Data), string(bkObj.Data))
				require.NoError(t, bk.Close())
			}
			require.NoError(t, check.Close())
		}
		assert.Greater(t, lastAcked, 10, "child must have committed real synced writes across SIGKILL cycles")
		t.Logf("SQLite %s SIGKILL durability: 10 kill -9 cycles, %d acknowledged commits preserved (0 lost), VACUUM INTO backup verified",
			verStr, lastAcked)
	})
}

func TestSQLiteHelper_Kill9Child(t *testing.T) {
	if os.Getenv("SPIKE_SQLITE_HELPER") != "kill9" {
		t.Skip("helper subprocess")
	}
	dir := os.Getenv("SPIKE_SQLITE_DIR")
	ackFile := os.Getenv("SPIKE_SQLITE_ACK")

	ss, err := OpenSQLite("file://" + dir)
	require.NoError(t, err)
	defer ss.Close()

	for {
		obj, err := ss.Get(t.Context(), "durable-counter")
		if err != nil {
			t.Fatal(err)
		}
		v, _ := strconv.Atoi(string(obj.Data))
		next := v + 1
		if _, err := ss.PutIfMatch(t.Context(), "durable-counter", obj.Version, []byte(strconv.Itoa(next))); err != nil {
			continue
		}
		// Only record to ackFile AFTER SQLite WAL synced commit returned nil.
		_ = os.WriteFile(ackFile, []byte(strconv.Itoa(next)), 0o600)
	}
}

func TestSQLiteHelper_CounterChild(t *testing.T) {
	if os.Getenv("SPIKE_SQLITE_HELPER") != "counter" {
		t.Skip("helper subprocess")
	}
	dir := os.Getenv("SPIKE_SQLITE_DIR")
	iters, _ := strconv.Atoi(os.Getenv("SPIKE_SQLITE_ITERS"))
	startNs, _ := strconv.ParseInt(os.Getenv("SPIKE_SQLITE_START"), 10, 64)

	ss, err := OpenSQLite("file://" + dir)
	require.NoError(t, err)
	defer ss.Close()

	if d := time.Until(time.Unix(0, startNs)); d > 0 {
		time.Sleep(d)
	}
	for done := 0; done < iters; {
		obj, err := ss.Get(t.Context(), "counter")
		require.NoError(t, err)
		v, err := strconv.Atoi(string(obj.Data))
		require.NoError(t, err)
		_, err = ss.PutIfMatch(t.Context(), "counter", obj.Version, []byte(strconv.Itoa(v+1)))
		if errors.Is(err, ErrConflict) {
			continue
		}
		require.NoError(t, err)
		done++
	}
}

func TestSQLiteHelper_GrantChild(t *testing.T) {
	if os.Getenv("SPIKE_SQLITE_HELPER") != "grant" {
		t.Skip("helper subprocess")
	}
	dir := os.Getenv("SPIKE_SQLITE_DIR")
	idpURL := os.Getenv("SPIKE_SQLITE_IDP")
	replicaID := os.Getenv("SPIKE_SQLITE_REPLICA")
	startNs, _ := strconv.ParseInt(os.Getenv("SPIKE_SQLITE_START"), 10, 64)

	ss, err := OpenSQLite("file://" + dir)
	require.NoError(t, err)
	defer ss.Close()

	key := GrantKey{ViewerID: "alice", Upstream: "https://okta.example.com", AuthzContext: "rolling-mcp"}
	owner := NewGrantOwner(replicaID, ss, &httpTokenExchanger{
		endpoint: idpURL,
		client:   &http.Client{Timeout: 5 * time.Second},
	})

	if d := time.Until(time.Unix(0, startNs)); d > 0 {
		time.Sleep(d)
	}

	const reqs = 20
	var wg sync.WaitGroup
	wg.Add(reqs)
	errs := make([]error, reqs)
	gens := make([]uint64, reqs)
	for i := range reqs {
		go func(idx int) {
			defer wg.Done()
			rec, err := owner.GetFreshToken(t.Context(), key)
			errs[idx] = err
			gens[idx] = rec.Generation
		}(i)
	}
	wg.Wait()
	for i := range reqs {
		require.NoError(t, errs[i], "req %d failed", i)
		require.Equal(t, uint64(2), gens[i])
	}
}
