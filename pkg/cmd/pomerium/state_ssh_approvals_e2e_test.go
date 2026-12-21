package pomerium_test

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/volatiletech/null/v9"
	gossh "golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
)

func TestStateful_SSH_FourEyesApprovals_WALAndHA_DataBrokerOff(t *testing.T) {
	binPath := buildOrFindPomeriumBinary(t)
	migrateBin := buildMigrateBinary(t)

	for _, mode := range []string{"wal", "ha"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			env := newStateE2EEnv(t, binPath, migrateBin, mode, "ssh-appr-test", "ssh-appr")

			store, err := statecas.Open(ctx, env.dsn, statecas.OpenOptions{Prefix: env.prefix, EncryptionKey: env.sharedKey})
			require.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })
			revList := statecas.NewRevocationList(store, 200*time.Millisecond, 5*time.Second, true)
			require.NoError(t, revList.Bootstrap(ctx))
			sc, err := statecas.NewSessionCache(ctx, revList)
			require.NoError(t, err)

			// Seed requester Alice's session + SSH key binding.
			_, clientSigner := generateED25519KeyFiles(t)
			pubFP := sha256.Sum256(clientSigner.PublicKey().Marshal())
			sbID := "sshkey-SHA256:" + base64.RawStdEncoding.EncodeToString(pubFP[:])
			now := time.Now().UTC()
			aliceH := session.NewHandle("idp-appr")
			aliceH.UserId = "alice-uid"
			aliceSess := session.Create("idp-appr", aliceH.Id, "alice-uid", now, time.Hour)
			aliceUser := &user.User{Id: "alice-uid", Email: "alice@example.com"}
			require.NoError(t, sc.Save(ctx, aliceH, &statecas.SessionView{Session: aliceSess, User: aliceUser}))
			bindings := &statecas.SSHBindingStore{Store: store}
			require.NoError(t, bindings.PutSessionBinding(ctx, sbID, &session.SessionBinding{
				SessionId: aliceSess.Id,
				UserId:    "alice-uid",
				Protocol:  session.ProtocolSSH,
				ExpiresAt: timestamppb.New(now.Add(time.Hour)),
			}))

			// Seed service accounts for operator testing:
			// 1. aliceSA: belongs to requester alice-uid (in state_approval_operators, must STILL be rejected 403 as self-approval!)
			// 2. bobSA: belongs to distinct operator bob-uid (in state_approval_operators, allowed to approve!)
			// 3. carolSA: belongs to non-operator carol-uid (NOT in state_approval_operators, rejected 403!)
			saStore := &statecas.ServiceAccountStore{Store: store}
			issueSA := func(id, uid string) string {
				sa := &user.ServiceAccount{Id: id, UserId: uid, IssuedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(now.Add(time.Hour))}
				require.NoError(t, saStore.Issue(ctx, sa))
				jwt, jerr := cryptutil.SignServiceAccount(env.sharedKey, id, uid, now, null.TimeFrom(now.Add(time.Hour)))
				require.NoError(t, jerr)
				return jwt
			}
			aliceSAJWT := issueSA("sa-alice", "alice-uid")
			bobSAJWT := issueSA("sa-bob", "bob-uid")
			carolSAJWT := issueSA("sa-carol", "carol-uid")

			hostKeyPEM, _ := generateED25519KeyFiles(t)
			userCAKeyPEM, userCASigner := generateED25519KeyFiles(t)
			upSSHPort := startTestUpstreamSSHServer(t, userCASigner.PublicKey())

			keyDir := t.TempDir()
			hostKeyFile := filepath.Join(keyDir, "host_ed25519")
			userCAFile := filepath.Join(keyDir, "user_ca_ed25519")
			require.NoError(t, os.WriteFile(hostKeyFile, hostKeyPEM, 0o600))
			require.NoError(t, os.WriteFile(userCAFile, userCAKeyPEM, 0o600))

			replicas := env.startReplicas("appr", true, func(r *e2eReplica) string {
				return fmt.Sprintf(`address: "127.0.0.1:%d"
grpc_address: "127.0.0.1:%d"
health_check_addr: "127.0.0.1:%d"
ssh_address: "127.0.0.1:%d"
ssh_host_key_files:
  - %q
ssh_user_ca_key_file: %q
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
state_storage_prefix: %q
state_revocation_sync_interval: 200ms
state_revocation_max_staleness: 5s
ssh_two_person_approval_request_timeout: 4s
state_approval_operators:
  - alice-uid
  - bob-uid
inspect_socket_path: %q
runtime_flags:
  product_analytics: false
  ssh_routes_portal: false
routes:
  - from: "https://ops.localhost.pomerium.io:%d"
    to: "http://127.0.0.1:%d"
    allow_any_authenticated_user: true
  - from: "ssh://bastion"
    to: "ssh://127.0.0.1:%d"
    policy:
      - allow:
          and:
            - email:
                is: alice@example.com
            - ssh_access_request_approved: {}
`, r.httpPort, r.grpcPort, r.healthPort, r.sshPort, hostKeyFile, userCAFile, r.httpPort, r.httpPort,
					env.sharedKeyB64, env.cookieSecretB64, env.dsn, env.prefix, r.sockPath,
					r.httpPort, r.healthPort,
					upSSHPort,
				)
			})

			httpClient := &http.Client{Timeout: 5 * time.Second}
			approverIdx := 0
			if env.replicaCount > 1 {
				approverIdx = 1 // Replica B in HA!
			}
			callApprovals := func(r *e2eReplica, method, path, saJWT string, body any) (int, []byte) {
				var bodyR io.Reader
				if body != nil {
					b, _ := json.Marshal(body)
					bodyR = bytes.NewReader(b)
				}
				req, rerr := http.NewRequestWithContext(ctx, method, fmt.Sprintf("http://127.0.0.1:%d%s", r.httpPort, path), bodyR)
				require.NoError(t, rerr)
				req.Host = fmt.Sprintf("ops.localhost.pomerium.io:%d", r.httpPort)
				req.Header.Set("X-Forwarded-Proto", "https")
				if saJWT != "" {
					req.Header.Set("Authorization", "Bearer Pomerium-"+saJWT)
				}
				if body != nil {
					req.Header.Set("Content-Type", "application/json")
				}
				resp, derr := httpClient.Do(req)
				require.NoError(t, derr)
				defer resp.Body.Close()
				raw, _ := io.ReadAll(resp.Body)
				return resp.StatusCode, raw
			}

			reqIDRe := regexp.MustCompile(`Request ID:\s*([0-9a-fA-F]+)`)
			startWaitingSSH := func(host string) (<-chan string, <-chan *gossh.Client, <-chan error) {
				idCh := make(chan string, 1)
				clientCh := make(chan *gossh.Client, 1)
				errCh := make(chan error, 1)
				go func() {
					cfg := &gossh.ClientConfig{
						User: "alice@" + host,
						Auth: []gossh.AuthMethod{
							gossh.PublicKeys(clientSigner),
							gossh.KeyboardInteractive(func(_, instruction string, questions []string, _ []bool) ([]string, error) {
								if m := reqIDRe.FindStringSubmatch(instruction); len(m) == 2 {
									select {
									case idCh <- m[1]:
									default:
									}
								}
								return make([]string, len(questions)), nil
							}),
						},
						HostKeyCallback: gossh.InsecureIgnoreHostKey(),
						Timeout:         20 * time.Second,
					}
					c, derr := gossh.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", replicas[0].sshPort), cfg)
					if derr != nil {
						errCh <- derr
						return
					}
					clientCh <- c
				}()
				return idCh, clientCh, errCh
			}

			// 1. Waiting SSH client on Replica A -> operator checks & approves on Replica B (in HA).
			idCh, clientCh, errCh := startWaitingSSH("bastion")
			var reqID string
			select {
			case reqID = <-idCh:
			case derr := <-errCh:
				t.Fatalf("SSH failed before waiting for approval: %v\nlogs:\n%s", derr, replicas[0].logs.String())
			case <-time.After(8 * time.Second):
				t.Fatalf("timed out waiting for approval prompt:\n%s", replicas[0].logs.String())
			}

			// Poll GET /.pomerium/api/v1/approvals on Replica B until pending record appears.
			var pending statecas.ApprovalRecord
			require.Eventually(t, func() bool {
				st, raw := callApprovals(replicas[approverIdx], http.MethodGet, "/.pomerium/api/v1/approvals/"+reqID, bobSAJWT, nil)
				if st != http.StatusOK {
					return false
				}
				return json.Unmarshal(raw, &pending) == nil && pending.ID == reqID && pending.State == statecas.ApprovalPending
			}, 5*time.Second, 100*time.Millisecond)

			// Unauthorized operator Carol -> 403
			st, _ := callApprovals(replicas[approverIdx], http.MethodPost, "/.pomerium/api/v1/approvals/"+reqID+"/decide", carolSAJWT, map[string]any{
				"decision": "approve", "requester": pending.Requester, "action": pending.Action,
			})
			assert.Equal(t, http.StatusForbidden, st, "unauthorized operator must be rejected with 403")

			// Self-approval by Alice (even though alice-uid is in state_approval_operators!) -> 403
			st, _ = callApprovals(replicas[approverIdx], http.MethodPost, "/.pomerium/api/v1/approvals/"+reqID+"/decide", aliceSAJWT, map[string]any{
				"decision": "approve", "requester": pending.Requester, "action": pending.Action,
			})
			assert.Equal(t, http.StatusForbidden, st, "self-approval must be rejected with 403")

			// Wrong action binding -> 400
			st, _ = callApprovals(replicas[approverIdx], http.MethodPost, "/.pomerium/api/v1/approvals/"+reqID+"/decide", bobSAJWT, map[string]any{
				"decision": "approve", "requester": pending.Requester, "action": "ssh:wrong-route",
			})
			assert.Equal(t, http.StatusBadRequest, st, "mismatched action must be rejected with 400")

			// Distinct authorized operator Bob approves on Replica B -> 200!
			st, raw := callApprovals(replicas[approverIdx], http.MethodPost, "/.pomerium/api/v1/approvals/"+reqID+"/decide", bobSAJWT, map[string]any{
				"decision": "approve", "requester": pending.Requester, "action": pending.Action, "reason": "ticket-123",
			})
			require.Equal(t, http.StatusOK, st, "operator approve failed: %s", string(raw))

			// Single-use replay of the same approval decision -> 409!
			st, _ = callApprovals(replicas[approverIdx], http.MethodPost, "/.pomerium/api/v1/approvals/"+reqID+"/decide", bobSAJWT, map[string]any{
				"decision": "approve", "requester": pending.Requester, "action": pending.Action,
			})
			assert.Equal(t, http.StatusConflict, st, "replaying decided approval must return 409")

			// Original waiting SSH client on Replica A immediately reaches upstream shell!
			var sshClient *gossh.Client
			select {
			case sshClient = <-clientCh:
			case derr := <-errCh:
				t.Fatalf("SSH failed after operator approval: %v\nlogs:\n%s", derr, replicas[0].logs.String())
			case <-time.After(8 * time.Second):
				t.Fatalf("SSH client did not connect after approval:\n%s", replicas[0].logs.String())
			}
			defer sshClient.Close()
			sshSess, err := sshClient.NewSession()
			require.NoError(t, err)
			stdout, err := sshSess.StdoutPipe()
			require.NoError(t, err)
			require.NoError(t, sshSess.Shell())
			line, err := bufio.NewReader(stdout).ReadString('\n')
			require.NoError(t, err)
			assert.Equal(t, "shell-ready\n", line)
			_ = sshClient.Close()

			// 2. Denial case: second waiting SSH client denied on Replica B fails immediately.
			idCh2, clientCh2, errCh2 := startWaitingSSH("bastion")
			var reqID2 string
			select {
			case reqID2 = <-idCh2:
			case derr := <-errCh2:
				t.Fatalf("second SSH failed before approval prompt: %v", derr)
			case <-time.After(8 * time.Second):
				t.Fatal("timed out waiting for second approval prompt")
			}
			var pending2 statecas.ApprovalRecord
			require.Eventually(t, func() bool {
				st, raw := callApprovals(replicas[approverIdx], http.MethodGet, "/.pomerium/api/v1/approvals/"+reqID2, bobSAJWT, nil)
				return st == http.StatusOK && json.Unmarshal(raw, &pending2) == nil && pending2.State == statecas.ApprovalPending
			}, 5*time.Second, 100*time.Millisecond)
			st, raw = callApprovals(replicas[approverIdx], http.MethodPost, "/.pomerium/api/v1/approvals/"+reqID2+"/decide", bobSAJWT, map[string]any{
				"decision": "deny", "requester": pending2.Requester, "action": pending2.Action, "reason": "denied-by-ops",
			})
			require.Equal(t, http.StatusOK, st, "operator deny failed: %s", string(raw))
			select {
			case c := <-clientCh2:
				_ = c.Close()
				t.Fatal("denied SSH client must NOT connect")
			case derr := <-errCh2:
				require.Error(t, derr)
			case <-time.After(8 * time.Second):
				t.Fatal("denied SSH client did not fail promptly")
			}

			// 3. Expiry case: waiting SSH client with 4s timeout expires cleanly and late approval returns 410 Gone.
			idCh3, clientCh3, errCh3 := startWaitingSSH("bastion")
			var reqID3 string
			select {
			case reqID3 = <-idCh3:
			case derr := <-errCh3:
				t.Fatalf("third SSH failed before approval prompt: %v", derr)
			case <-time.After(8 * time.Second):
				t.Fatal("timed out waiting for third approval prompt")
			}
			var pending3 statecas.ApprovalRecord
			require.Eventually(t, func() bool {
				st, raw := callApprovals(replicas[approverIdx], http.MethodGet, "/.pomerium/api/v1/approvals/"+reqID3, bobSAJWT, nil)
				return st == http.StatusOK && json.Unmarshal(raw, &pending3) == nil && pending3.State == statecas.ApprovalPending
			}, 3*time.Second, 100*time.Millisecond)
			select {
			case c := <-clientCh3:
				_ = c.Close()
				t.Fatal("unapproved expired SSH client must NOT connect")
			case derr := <-errCh3:
				require.Error(t, derr)
			case <-time.After(8 * time.Second):
				t.Fatal("expired SSH client did not fail promptly")
			}
			// Late approval after expiry returns 410 Gone.
			st, _ = callApprovals(replicas[approverIdx], http.MethodPost, "/.pomerium/api/v1/approvals/"+reqID3+"/decide", bobSAJWT, map[string]any{
				"decision": "approve", "requester": pending3.Requester, "action": pending3.Action,
			})
			assert.Equal(t, http.StatusGone, st, "approving an expired request must return 410 Gone")

			// 4. DataBroker guard active on every replica.
			env.assertGuardsClean(replicas)
		})
	}
}
