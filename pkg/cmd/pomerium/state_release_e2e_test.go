package pomerium_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"github.com/pomerium/pomerium/authorize"
	"github.com/pomerium/pomerium/internal/controlplane"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
)

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func buildOrFindPomeriumBinary(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("POMERIUM_TEST_BINARY"); p != "" {
		return p
	}
	bin := filepath.Join(t.TempDir(), "pomerium")
	cmd := exec.Command("go", "build", "-o", bin, "../../../cmd/pomerium")
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "build pomerium binary: %s", string(out))
	return bin
}

// startTestPomeriumProcess starts a built Pomerium binary with an isolated
// TMPDIR and socket directory, and registers a leak-free stop function that
// always reaps its child Envoy process (even if Pomerium crashed or exited
// before t.Cleanup runs).
func startTestPomeriumProcess(t *testing.T, binPath, cfgPath string, extraEnv []string, logs *syncBuffer) func() {
	t.Helper()
	// Do NOT derive from t.Context(): t.Context() cancels before t.Cleanup,
	// which would terminate pomerium and reparent its Envoy child to PID 1
	// before t.Cleanup can capture child PIDs.
	rctx, rcancel := context.WithCancel(context.Background())
	sockDir, err := os.MkdirTemp("/tmp", "pom-sock-*") //nolint:usetesting
	require.NoError(t, err)
	envoyTmpDir := t.TempDir()

	cmd := exec.CommandContext(rctx, binPath, "--config", cfgPath)
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return cmd.Process.Signal(syscall.SIGTERM)
		}
		return nil
	}
	cmd.WaitDelay = 5 * time.Second
	env := append(os.Environ(),
		"POMERIUM_SOCKET_DIRECTORY="+sockDir,
		"TMPDIR="+envoyTmpDir,
	)
	env = append(env, extraEnv...)
	cmd.Env = env
	cmd.Stdout = logs
	cmd.Stderr = logs
	require.NoError(t, cmd.Start())

	var once sync.Once
	stop := func() {
		once.Do(func() {
			findChildren := func() []int {
				seen := map[int]bool{}
				var pids []int
				out, perr := exec.Command("ps", "-axo", "pid=,ppid=,command=").Output()
				if perr != nil {
					return nil
				}
				parentStr := ""
				if cmd.Process != nil {
					parentStr = strconv.Itoa(cmd.Process.Pid)
				}
				for _, line := range strings.Split(string(out), "\n") {
					fields := strings.Fields(line)
					if len(fields) < 3 {
						continue
					}
					pid, convErr := strconv.Atoi(fields[0])
					if convErr != nil || pid <= 1 || seen[pid] {
						continue
					}
					if (parentStr != "" && fields[1] == parentStr) ||
						(envoyTmpDir != "" && strings.Contains(line, envoyTmpDir)) {
						seen[pid] = true
						pids = append(pids, pid)
					}
				}
				return pids
			}
			childPIDs := findChildren()
			rcancel()
			_ = cmd.Wait()
			seen := map[int]bool{}
			for _, pid := range childPIDs {
				seen[pid] = true
			}
			for _, pid := range findChildren() {
				if !seen[pid] {
					seen[pid] = true
					childPIDs = append(childPIDs, pid)
				}
			}
			for _, pid := range childPIDs {
				deadline := time.Now().Add(3 * time.Second)
				for time.Now().Before(deadline) {
					if err := syscall.Kill(pid, 0); err != nil {
						break
					}
					time.Sleep(50 * time.Millisecond)
				}
				_ = syscall.Kill(pid, syscall.SIGKILL)
				for range 20 {
					if err := syscall.Kill(pid, 0); err != nil {
						break
					}
					time.Sleep(25 * time.Millisecond)
				}
			}
			_ = os.RemoveAll(sockDir)
		})
	}
	t.Cleanup(stop)
	return stop
}

func waitReplicaReady(t *testing.T, label string, healthPort int, timeout time.Duration, logs *syncBuffer) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/readyz", healthPort))
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("%s not ready:\n%s", label, logs.String())
}

func assertDataBrokerGuardClean(t *testing.T, binPath, label, sockPath string) {
	t.Helper()
	inspOut, err := exec.Command(binPath, "inspect", "--socket", sockPath, "-o", "json").CombinedOutput()
	require.NoError(t, err, "%s inspect failed: %s", label, string(inspOut))
	var payload struct {
		LegacyDataBroker *controlplane.LegacyDataBrokerGuardStatus `json:"legacy_databroker"`
	}
	require.NoError(t, json.Unmarshal(inspOut, &payload))
	require.NotNil(t, payload.LegacyDataBroker)
	assert.True(t, payload.LegacyDataBroker.Disabled)
	assert.False(t, payload.LegacyDataBroker.ServiceRegistered)
	assert.Zero(t, payload.LegacyDataBroker.ForbiddenRPCCount)
}

type e2eReplica struct {
	httpPort   int
	grpcPort   int
	healthPort int
	sshPort    int
	sockPath   string
	logs       syncBuffer
}

type stateE2EEnv struct {
	t               *testing.T
	binPath         string
	migrateBin      string
	mode            string
	sharedKey       []byte
	sharedKeyB64    string
	cookieSecretB64 string
	gcs             *testGCSServer
	dsn             string
	prefix          string
	replicaCount    int
	migrateEnv      []string
	extraEnv        []string
}

func newStateE2EEnv(t *testing.T, binPath, migrateBin, mode, bucketName, prefix string) *stateE2EEnv {
	t.Helper()
	sharedKey := make([]byte, 32)
	_, err := rand.Read(sharedKey)
	require.NoError(t, err)
	cookieSecret := make([]byte, 32)
	_, err = rand.Read(cookieSecret)
	require.NoError(t, err)

	env := &stateE2EEnv{
		t:               t,
		binPath:         binPath,
		migrateBin:      migrateBin,
		mode:            mode,
		sharedKey:       sharedKey,
		sharedKeyB64:    base64.StdEncoding.EncodeToString(sharedKey),
		cookieSecretB64: base64.StdEncoding.EncodeToString(cookieSecret),
		replicaCount:    1,
	}
	if mode == "wal" {
		env.dsn = "file://" + filepath.Join(t.TempDir(), "state.sqlite")
	} else {
		env.gcs = newTestGCSServer(t)
		t.Setenv("STORAGE_EMULATOR_HOST", env.gcs.host())
		env.dsn = "gs://" + bucketName + "?access_id=-"
		env.prefix = prefix
		env.replicaCount = 3
		env.extraEnv = []string{"STORAGE_EMULATOR_HOST=" + env.gcs.host()}
	}
	env.migrateEnv = append(os.Environ(),
		"SHARED_SECRET="+env.sharedKeyB64,
		"STATE_STORAGE_DSN="+env.dsn,
		"STATE_STORAGE_PREFIX="+env.prefix,
	)
	env.migrateEnv = append(env.migrateEnv, env.extraEnv...)
	env.runMigrate("init-state")
	return env
}

func (e *stateE2EEnv) runMigrate(args ...string) string {
	e.t.Helper()
	cmd := exec.CommandContext(e.t.Context(), e.migrateBin, args...)
	cmd.Env = e.migrateEnv
	out, err := cmd.CombinedOutput()
	require.NoError(e.t, err, "pomerium-migrate %v failed: %s", args, string(out))
	return string(out)
}

func (e *stateE2EEnv) startReplicas(tag string, withSSH bool, buildYAML func(r *e2eReplica) string) []*e2eReplica {
	e.t.Helper()
	replicas := make([]*e2eReplica, e.replicaCount)
	for i := range replicas {
		r := &e2eReplica{
			httpPort:   freePort(e.t),
			grpcPort:   freePort(e.t),
			healthPort: freePort(e.t),
			sockPath:   filepath.Join("/tmp", fmt.Sprintf("pomerium-%s-%s-r%d-%d.sock", tag, e.mode, i, time.Now().UnixNano())),
		}
		if withSSH {
			r.sshPort = freePort(e.t)
		}
		e.t.Cleanup(func() { _ = os.Remove(r.sockPath) })
		cfgPath := filepath.Join(e.t.TempDir(), fmt.Sprintf("%s-replica-%d.yaml", tag, i))
		require.NoError(e.t, os.WriteFile(cfgPath, []byte(buildYAML(r)), 0o600))
		startTestPomeriumProcess(e.t, e.binPath, cfgPath, e.extraEnv, &r.logs)
		replicas[i] = r
	}
	for i, r := range replicas {
		waitReplicaReady(e.t, fmt.Sprintf("replica %d", i), r.healthPort, 15*time.Second, &r.logs)
	}
	return replicas
}

func (e *stateE2EEnv) assertGuardsClean(replicas []*e2eReplica) {
	e.t.Helper()
	for i, r := range replicas {
		assertDataBrokerGuardClean(e.t, e.binPath, fmt.Sprintf("replica %d", i), r.sockPath)
	}
}

func TestPomeriumValidateOffline_StateOptions(t *testing.T) {
	binPath := buildOrFindPomeriumBinary(t)
	sharedKey := make([]byte, 32)
	_, err := rand.Read(sharedKey)
	require.NoError(t, err)
	cookieSecret := make([]byte, 32)
	_, err = rand.Read(cookieSecret)
	require.NoError(t, err)

	validPath := filepath.Join(t.TempDir(), "valid.yaml")
	require.NoError(t, os.WriteFile(validPath, []byte(fmt.Sprintf(`authenticate_service_url: "https://authenticate.localhost.pomerium.io"
idp_provider: oidc
idp_provider_url: "https://accounts.google.com"
idp_client_id: "test-client"
idp_client_secret: "test-secret"
shared_secret: %q
cookie_secret: %q
databroker_storage_type: none
state_storage_dsn: "gs://nonexistent-offline-bucket?access_id=-"
`, base64.StdEncoding.EncodeToString(sharedKey), base64.StdEncoding.EncodeToString(cookieSecret))), 0o600))

	out, err := exec.Command(binPath, "validate", "--config", validPath).CombinedOutput()
	require.NoError(t, err, "offline validate failed: %s", string(out))
	assert.Contains(t, string(out), "configuration valid")

	invalidPath := filepath.Join(t.TempDir(), "invalid.yaml")
	require.NoError(t, os.WriteFile(invalidPath, []byte(fmt.Sprintf(`authenticate_service_url: "https://authenticate.localhost.pomerium.io"
shared_secret: %q
cookie_secret: %q
databroker_storage_type: none
`, base64.StdEncoding.EncodeToString(sharedKey), base64.StdEncoding.EncodeToString(cookieSecret))), 0o600))

	out, err = exec.Command(binPath, "validate", "--config", invalidPath).CombinedOutput()
	require.Error(t, err)
	assert.Contains(t, string(out), "state_storage_dsn")

	// S5: compiled production binary must reject memory://, azblob://, staleness > 30s,
	// omitted authenticate_service_url, missing shared_secret, and mixed legacy + state DSN.
	s5Cases := []struct {
		name    string
		yaml    string
		wantSub string
	}{
		{
			name: "memory_dsn_rejected_in_binary",
			yaml: fmt.Sprintf(`authenticate_service_url: "https://authenticate.localhost.pomerium.io"
shared_secret: %q
databroker_storage_type: none
state_storage_dsn: "memory://"
`, base64.StdEncoding.EncodeToString(sharedKey)),
			wantSub: "memory://",
		},
		{
			name: "azblob_rejected",
			yaml: fmt.Sprintf(`authenticate_service_url: "https://authenticate.localhost.pomerium.io"
shared_secret: %q
databroker_storage_type: none
state_storage_dsn: "azblob://container"
`, base64.StdEncoding.EncodeToString(sharedKey)),
			wantSub: "unsupported state_storage_dsn",
		},
		{
			name: "staleness_over_30s_rejected",
			yaml: fmt.Sprintf(`authenticate_service_url: "https://authenticate.localhost.pomerium.io"
shared_secret: %q
databroker_storage_type: none
state_storage_dsn: "gs://bucket"
state_revocation_max_staleness: 31s
`, base64.StdEncoding.EncodeToString(sharedKey)),
			wantSub: "state_revocation_max_staleness",
		},
		{
			name: "implicit_hosted_signin_rejected",
			yaml: fmt.Sprintf(`shared_secret: %q
databroker_storage_type: none
state_storage_dsn: "gs://bucket"
`, base64.StdEncoding.EncodeToString(sharedKey)),
			wantSub: "authenticate_service_url",
		},
		{
			name: "missing_shared_secret_rejected",
			yaml: `authenticate_service_url: "https://authenticate.localhost.pomerium.io"
databroker_storage_type: none
state_storage_dsn: "gs://bucket"
`,
			wantSub: "shared_secret",
		},
		{
			name: "mixed_postgres_and_state_dsn_rejected",
			yaml: fmt.Sprintf(`authenticate_service_url: "https://authenticate.localhost.pomerium.io"
shared_secret: %q
databroker_storage_type: postgres
databroker_storage_connection_string: "postgres://user:pass@localhost:5432/pomerium"
state_storage_dsn: "gs://bucket"
`, base64.StdEncoding.EncodeToString(sharedKey)),
			wantSub: "databroker_storage_type=none",
		},
	}
	for _, tc := range s5Cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), tc.name+".yaml")
			require.NoError(t, os.WriteFile(p, []byte(tc.yaml), 0o600))
			cmdOut, cmdErr := exec.Command(binPath, "validate", "--config", p).CombinedOutput()
			require.Error(t, cmdErr, "expected validate failure for %s, got: %s", tc.name, string(cmdOut))
			assert.Contains(t, string(cmdOut), tc.wantSub)
		})
	}
}

func TestStateful_LegacyDataBrokerOff_FailsOnStartupOrRPC(t *testing.T) {
	binPath := buildOrFindPomeriumBinary(t)

	sharedKey := make([]byte, 32)
	_, err := rand.Read(sharedKey)
	require.NoError(t, err)
	cookieSecret := make([]byte, 32)
	_, err = rand.Read(cookieSecret)
	require.NoError(t, err)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	httpPort := freePort(t)
	grpcPort := freePort(t)
	healthPort := freePort(t)
	sockPath := filepath.Join("/tmp", fmt.Sprintf("pomerium-nodbg-%d.sock", time.Now().UnixNano()))
	t.Cleanup(func() { _ = os.Remove(sockPath) })

	walDSN := "file://" + filepath.Join(t.TempDir(), "state.sqlite")
	bootStore, err := statecas.Open(t.Context(), walDSN, statecas.OpenOptions{EncryptionKey: sharedKey})
	require.NoError(t, err)
	bootRev := statecas.NewRevocationList(bootStore, 500*time.Millisecond, 5*time.Second, true)
	require.NoError(t, bootRev.Bootstrap(t.Context()))
	require.NoError(t, statecas.WriteDeploymentComplete(t.Context(), bootStore, statecas.DeploymentState{
		Epoch:            bootRev.Epoch(),
		RevocationShards: bootRev.ShardCount(),
		PrimaryKeyID:     statecas.DeriveKeyID(sharedKey),
		SourceIdentity:   "test-init",
		Completed:        true,
	}))
	require.NoError(t, bootStore.Close())

	cfgPath := filepath.Join(t.TempDir(), "stateful-no-databroker.yaml")
	cfgYAML := fmt.Sprintf(`address: "127.0.0.1:%d"
grpc_address: "127.0.0.1:%d"
health_check_addr: "127.0.0.1:%d"
insecure_server: true
authenticate_service_url: "https://authenticate.localhost.pomerium.io:%d"
authenticate_internal_service_url: "http://127.0.0.1:%d"
idp_provider: oidc
idp_provider_url: "https://accounts.google.com"
idp_client_id: "test-client"
idp_client_secret: "test-secret"
shared_secret: %q
cookie_secret: %q
databroker_storage_type: none
state_storage_dsn: %q
state_revocation_sync_interval: 500ms
state_revocation_max_staleness: 5s
inspect_socket_path: %q
runtime_flags:
  product_analytics: false
  mcp: true
  mcp_dynamic_client_registration: true
routes:
  - from: "https://app.localhost.pomerium.io:%d"
    to: %q
    policy:
      - allow:
          and:
            - authenticated_user: true
  - from: "https://mcp.localhost.pomerium.io:%d"
    to: %q
    mcp:
      server: {}
    policy:
      - allow:
          and:
            - authenticated_user: true
`, httpPort, grpcPort, healthPort, httpPort, httpPort,
		base64.StdEncoding.EncodeToString(sharedKey),
		base64.StdEncoding.EncodeToString(cookieSecret),
		walDSN,
		sockPath, httpPort, upstream.URL, httpPort, upstream.URL,
	)
	require.NoError(t, os.WriteFile(cfgPath, []byte(cfgYAML), 0o600))

	ctx := t.Context()
	var logs syncBuffer
	startTestPomeriumProcess(t, binPath, cfgPath, nil, &logs)
	waitReplicaReady(t, "pomerium with databroker_storage_type=none", healthPort, 15*time.Second, &logs)

	noRedirectClient := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	appReq, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/private", httpPort), nil)
	require.NoError(t, err)
	appReq.Host = fmt.Sprintf("app.localhost.pomerium.io:%d", httpPort)
	appReq.Header.Set("X-Forwarded-Proto", "https")
	appResp, err := noRedirectClient.Do(appReq)
	require.NoError(t, err)
	_ = appResp.Body.Close()
	assert.Equal(t, http.StatusFound, appResp.StatusCode, "unauthenticated browser route should redirect to sign-in")

	dcrReq, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d/.pomerium/mcp/register", httpPort),
		strings.NewReader(`{"client_name":"nodbg-test","redirect_uris":["http://127.0.0.1:18765/cb"],"grant_types":["authorization_code","refresh_token"],"response_types":["code"],"token_endpoint_auth_method":"none"}`))
	require.NoError(t, err)
	dcrReq.Host = fmt.Sprintf("mcp.localhost.pomerium.io:%d", httpPort)
	dcrReq.Header.Set("X-Forwarded-Proto", "https")
	dcrReq.Header.Set("Content-Type", "application/json")
	dcrResp, err := noRedirectClient.Do(dcrReq)
	require.NoError(t, err)
	dcrBody, _ := io.ReadAll(dcrResp.Body)
	_ = dcrResp.Body.Close()
	assert.Contains(t, []int{http.StatusOK, http.StatusCreated}, dcrResp.StatusCode, "MCP DCR failed: %s", string(dcrBody))
	assert.Contains(t, string(dcrBody), `"client_id"`)

	// Query inspect socket and assert ZERO DataBroker startup and ZERO DataBroker RPCs.
	inspOut, err := exec.Command(binPath, "inspect", "--socket", sockPath, "-o", "json").CombinedOutput()
	require.NoError(t, err, "inspect failed: %s\nlogs:\n%s", string(inspOut), logs.String())
	var payload struct {
		authorize.InspectStatus
		LegacyDataBroker *controlplane.LegacyDataBrokerGuardStatus `json:"legacy_databroker"`
	}
	require.NoError(t, json.Unmarshal(inspOut, &payload))
	require.NotNil(t, payload.LegacyDataBroker)
	assert.True(t, payload.LegacyDataBroker.Disabled, "legacy databroker guard must be active")
	assert.False(t, payload.LegacyDataBroker.ServiceRegistered, "legacy DataBroker gRPC service MUST NOT be registered")
	assert.Zero(t, payload.LegacyDataBroker.ForbiddenRPCCount, "forbidden legacy DataBroker RPCs were attempted: %v", payload.LegacyDataBroker.ForbiddenMethods)

	logText := logs.String()
	for _, forbidden := range []string{
		"enabled databroker service",
		"FORBIDDEN legacy databroker RPC",
		"databroker-config",
		"service registry reporter",
		"databroker.cluster",
		"databroker.sync.initial",
		"storage.backend",
	} {
		assert.NotContains(t, logText, forbidden, "log must not contain legacy DataBroker activity %q", forbidden)
	}

	// Prove the guard itself is live and catches attempted DataBroker RPCs on grpc_address.
	conn, err := grpc.NewClient(fmt.Sprintf("127.0.0.1:%d", grpcPort), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	defer conn.Close()
	_, probeErr := databroker.NewDataBrokerServiceClient(conn).Get(ctx, &databroker.GetRequest{Type: "type.googleapis.com/session.Session", Id: "probe"})
	require.Error(t, probeErr)
	assert.Equal(t, codes.FailedPrecondition, status.Code(probeErr), "unexpected probe error: %v", probeErr)

	inspAfterOut, err := exec.Command(binPath, "inspect", "--socket", sockPath, "-o", "json").CombinedOutput()
	require.NoError(t, err)
	var payloadAfter struct {
		LegacyDataBroker *controlplane.LegacyDataBrokerGuardStatus `json:"legacy_databroker"`
	}
	require.NoError(t, json.Unmarshal(inspAfterOut, &payloadAfter))
	require.NotNil(t, payloadAfter.LegacyDataBroker)
	assert.Equal(t, uint64(1), payloadAfter.LegacyDataBroker.ForbiddenRPCCount)
	assert.Contains(t, payloadAfter.LegacyDataBroker.ForbiddenMethods, "/databroker.DataBrokerService/Get")
}
