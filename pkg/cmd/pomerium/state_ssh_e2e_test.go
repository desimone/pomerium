package pomerium_test

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/grpc/session"
)

func generateED25519KeyFiles(t *testing.T) ([]byte, gossh.Signer) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	block, err := gossh.MarshalPrivateKey(priv, "")
	require.NoError(t, err)
	pemBytes := pem.EncodeToMemory(block)
	signer, err := gossh.NewSignerFromKey(priv)
	require.NoError(t, err)
	return pemBytes, signer
}

func generateSelfSignedTLSFiles(t *testing.T, dir string) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	certFile := filepath.Join(dir, "tls.crt")
	keyFile := filepath.Join(dir, "tls.key")
	require.NoError(t, os.WriteFile(certFile, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyFile, keyPEM, 0o600))
	return certFile, keyFile
}

func startTestUpstreamSSHServer(t *testing.T, userCAPub gossh.PublicKey) int {
	t.Helper()
	_, hostSigner := generateED25519KeyFiles(t)
	certChecker := &gossh.CertChecker{
		IsUserAuthority: func(auth gossh.PublicKey) bool {
			return string(auth.Marshal()) == string(userCAPub.Marshal())
		},
	}
	cfg := &gossh.ServerConfig{
		PublicKeyCallback: func(conn gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
			return certChecker.Authenticate(conn, key)
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })

	go func() {
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				sconn, chans, reqs, err := gossh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer sconn.Close()
				go gossh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(gossh.UnknownChannelType, "unknown channel type")
						continue
					}
					ch, chReqs, err := newChan.Accept()
					if err != nil {
						continue
					}
					go func(ch gossh.Channel, reqs <-chan *gossh.Request) {
						defer ch.Close()
						for req := range reqs {
							if req.Type == "shell" {
								_ = req.Reply(true, nil)
								_, _ = io.WriteString(ch, "shell-ready\n")
							} else if req.WantReply {
								_ = req.Reply(true, nil)
							}
						}
					}(ch, chReqs)
				}
			}(rawConn)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// startMinimalOIDCProvider runs a lightweight local OIDC provider for
// interactive browser SSH handoff tests without external Docker dependencies.
func startMinimalOIDCProvider(t *testing.T, sub, email string) string {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwk := jose.JSONWebKey{Key: &priv.PublicKey, KeyID: "test-oidc-key", Algorithm: string(jose.RS256), Use: "sig"}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: priv}, (&jose.SignerOptions{}).WithHeader("kid", jwk.KeyID))
	require.NoError(t, err)

	var (
		mu       sync.Mutex
		codesMap = map[string]string{}
	)
	var srvURL string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                srvURL,
			"authorization_endpoint":                srvURL + "/authorize",
			"token_endpoint":                        srvURL + "/token",
			"jwks_uri":                              srvURL + "/jwks",
			"userinfo_endpoint":                     srvURL + "/userinfo",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{jwk}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		redirectURI := r.URL.Query().Get("redirect_uri")
		state := r.URL.Query().Get("state")
		code := fmt.Sprintf("code-%d", time.Now().UnixNano())
		mu.Lock()
		codesMap[code] = r.URL.Query().Get("client_id")
		mu.Unlock()
		u, err := url.Parse(redirectURI)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		q := u.Query()
		q.Set("code", code)
		q.Set("state", state)
		u.RawQuery = q.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		code := r.FormValue("code")
		mu.Lock()
		aud := codesMap[code]
		mu.Unlock()
		if aud == "" {
			aud = "test-client"
		}
		now := time.Now().UTC()
		idTok, err := jwt.Signed(signer).Claims(map[string]any{
			"iss":            srvURL,
			"sub":            sub,
			"aud":            aud,
			"email":          email,
			"email_verified": true,
			"iat":            now.Unix(),
			"exp":            now.Add(time.Hour).Unix(),
		}).Serialize()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token":  "at-" + code,
			"token_type":    "Bearer",
			"expires_in":    3600,
			"refresh_token": "rt-" + code,
			"id_token":      idTok,
		})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"sub": sub, "email": email, "email_verified": true})
	})
	srv := httptest.NewServer(mux)
	srvURL = srv.URL
	t.Cleanup(srv.Close)
	return srvURL
}

func TestStateful_SSH_InteractiveHandoffAndOpenStreamRevocation_WALAndHA(t *testing.T) {
	binPath := buildOrFindPomeriumBinary(t)
	migrateBin := buildMigrateBinary(t)
	oidcURL := startMinimalOIDCProvider(t, "alice-uid", "alice@example.com")

	for _, mode := range []string{"wal", "ha"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			sharedKey := make([]byte, 32)
			_, err := rand.Read(sharedKey)
			require.NoError(t, err)
			cookieSecret := make([]byte, 32)
			_, err = rand.Read(cookieSecret)
			require.NoError(t, err)
			sharedKeyB64 := base64.StdEncoding.EncodeToString(sharedKey)

			var gcs *testGCSServer
			var dsn, prefix string
			replicaCount := 1
			if mode == "wal" {
				dsn = "file://" + filepath.Join(t.TempDir(), "state.sqlite")
			} else {
				gcs = newTestGCSServer(t)
				t.Setenv("STORAGE_EMULATOR_HOST", gcs.host())
				dsn = "gs://ssh-test?access_id=-"
				prefix = "ssh-e2e"
				replicaCount = 3
			}

			// Bootstrap state via pomerium-migrate init-state
			migrateEnv := append(os.Environ(),
				"SHARED_SECRET="+sharedKeyB64,
				"STATE_STORAGE_DSN="+dsn,
				"STATE_STORAGE_PREFIX="+prefix,
			)
			if gcs != nil {
				migrateEnv = append(migrateEnv, "STORAGE_EMULATOR_HOST="+gcs.host())
			}
			initCmd := exec.CommandContext(ctx, migrateBin, "init-state")
			initCmd.Env = migrateEnv
			initOut, err := initCmd.CombinedOutput()
			require.NoError(t, err, "init-state failed: %s", string(initOut))

			hostKeyPEM, _ := generateED25519KeyFiles(t)
			userCAKeyPEM, userCASigner := generateED25519KeyFiles(t)
			upSSHPort := startTestUpstreamSSHServer(t, userCASigner.PublicKey())

			keyDir := t.TempDir()
			hostKeyFile := filepath.Join(keyDir, "host_ed25519")
			userCAFile := filepath.Join(keyDir, "user_ca_ed25519")
			require.NoError(t, os.WriteFile(hostKeyFile, hostKeyPEM, 0o600))
			require.NoError(t, os.WriteFile(userCAFile, userCAKeyPEM, 0o600))
			tlsCertFile, tlsKeyFile := generateSelfSignedTLSFiles(t, keyDir)

			// Reserve a shared public HTTP port or distinct ports per replica;
			// in HA we route browser callback directly to Replica B (index 1)
			// while the SSH client stays connected to Replica A (index 0)!
			type replica struct {
				httpPort   int
				grpcPort   int
				healthPort int
				sshPort    int
				sockPath   string
				logs       syncBuffer
			}
			replicas := make([]*replica, replicaCount)
			for i := range replicas {
				replicas[i] = &replica{
					httpPort:   freePort(t),
					grpcPort:   freePort(t),
					healthPort: freePort(t),
					sshPort:    freePort(t),
					sockPath:   filepath.Join("/tmp", fmt.Sprintf("pomerium-ssh-%s-r%d-%d.sock", mode, i, time.Now().UnixNano())),
				}
			}
			// Authenticate URL points to Replica B in HA (index 1) and Replica A in WAL (index 0),
			// proving cross-replica interactive SSH browser handoff in HA!
			browserReplicaIdx := 0
			if replicaCount > 1 {
				browserReplicaIdx = 1
			}
			authPort := replicas[browserReplicaIdx].httpPort

			for i, r := range replicas {
				t.Cleanup(func() { _ = os.Remove(r.sockPath) })
				cfgPath := filepath.Join(t.TempDir(), fmt.Sprintf("ssh-replica-%d.yaml", i))
				cfgYAML := fmt.Sprintf(`address: "127.0.0.1:%d"
grpc_address: "127.0.0.1:%d"
health_check_addr: "127.0.0.1:%d"
ssh_address: "127.0.0.1:%d"
ssh_host_key_files:
  - %q
ssh_user_ca_key_file: %q
certificate_file: %q
certificate_key_file: %q
authenticate_service_url: "https://127.0.0.1:%d"
idp_provider: oidc
idp_provider_url: %q
idp_client_id: "test-client"
idp_client_secret: "test-secret"
shared_secret: %q
cookie_secret: %q
databroker_storage_type: none
state_storage_dsn: %q
state_storage_prefix: %q
state_revocation_sync_interval: 200ms
state_revocation_max_staleness: 5s
inspect_socket_path: %q
runtime_flags:
  product_analytics: false
  ssh_routes_portal: false
routes:
  - from: "ssh://bastion"
    to: "ssh://127.0.0.1:%d"
    policy:
      - allow:
          and:
            - email:
                is: alice@example.com
`, r.httpPort, r.grpcPort, r.healthPort, r.sshPort, hostKeyFile, userCAFile, tlsCertFile, tlsKeyFile, authPort, oidcURL,
					sharedKeyB64,
					base64.StdEncoding.EncodeToString(cookieSecret),
					dsn, prefix, r.sockPath, upSSHPort,
				)
				require.NoError(t, os.WriteFile(cfgPath, []byte(cfgYAML), 0o600))
				var extraEnv []string
				if gcs != nil {
					extraEnv = append(extraEnv, "STORAGE_EMULATOR_HOST="+gcs.host())
				}
				startTestPomeriumProcess(t, binPath, cfgPath, extraEnv, &r.logs)
			}

			for i, r := range replicas {
				waitReplicaReady(t, fmt.Sprintf("replica %d", i), r.healthPort, 15*time.Second, &r.logs)
			}

			// 1. Unbound local SSH key dials Replica A -> receives interactive browser URL
			// pointing at Replica B (in HA) -> browser completes OIDC login + confirms binding
			// -> original SSH client on Replica A lands directly in the upstream shell!
			_, clientSigner := generateED25519KeyFiles(t)
			pubFP := sha256.Sum256(clientSigner.PublicKey().Marshal())
			sbID := "sshkey-SHA256:" + base64.RawStdEncoding.EncodeToString(pubFP[:])

			urlRe := regexp.MustCompile(`https?://[^\s]+`)
			browserErrCh := make(chan error, 1)
			var once sync.Once
			sshClientCfg := &gossh.ClientConfig{
				User: "alice@bastion",
				Auth: []gossh.AuthMethod{
					gossh.PublicKeys(clientSigner),
					gossh.KeyboardInteractive(func(_, instruction string, questions []string, _ []bool) ([]string, error) {
						if match := urlRe.FindString(instruction); match != "" {
							once.Do(func() {
								go func(loginURL string) {
									jar, _ := cookiejar.New(nil)
									hc := &http.Client{
										Jar:     jar,
										Timeout: 10 * time.Second,
										Transport: &http.Transport{
											TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
										},
									}
									resp, err := hc.Get(loginURL)
									if err != nil {
										browserErrCh <- fmt.Errorf("browser GET login URL: %w", err)
										return
									}
									bodyBytes, _ := io.ReadAll(resp.Body)
									_ = resp.Body.Close()
									if resp.StatusCode != http.StatusOK {
										browserErrCh <- fmt.Errorf("unexpected login status %d: %s", resp.StatusCode, string(bodyBytes))
										return
									}
									// Pomerium renders the sign-in confirmation page on GET /.pomerium/sign_in?user_code=...;
									// POST confirm=true with same-origin headers to complete the interactive binding.
									if strings.Contains(resp.Request.URL.RawQuery, "user_code=") || strings.Contains(resp.Request.URL.RawQuery, "pomerium_bind_session=") {
										form := url.Values{}
										form.Set("confirm", "true")
										req, perr := http.NewRequestWithContext(ctx, http.MethodPost, resp.Request.URL.String(), strings.NewReader(form.Encode()))
										if perr != nil {
											browserErrCh <- fmt.Errorf("build confirm POST: %w", perr)
											return
										}
										req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
										req.Header.Set("Sec-Fetch-Site", "same-origin")
										req.Header.Set("Origin", fmt.Sprintf("https://127.0.0.1:%d", authPort))
										postResp, perr := hc.Do(req)
										if perr != nil {
											browserErrCh <- fmt.Errorf("browser POST confirm: %w", perr)
											return
										}
										pBody, _ := io.ReadAll(postResp.Body)
										_ = postResp.Body.Close()
										if postResp.StatusCode >= 400 {
											browserErrCh <- fmt.Errorf("confirm POST failed: %d: %s", postResp.StatusCode, string(pBody))
											return
										}
									} else {
										browserErrCh <- fmt.Errorf("unexpected final login URL %s (status %d)", resp.Request.URL.String(), resp.StatusCode)
										return
									}
									browserErrCh <- nil
								}(match)
							})
						}
						return make([]string, len(questions)), nil
					}),
				},
				HostKeyCallback: gossh.InsecureIgnoreHostKey(),
				Timeout:         15 * time.Second,
			}

			rawConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", replicas[0].sshPort), 5*time.Second)
			require.NoError(t, err)
			_ = rawConn.SetDeadline(time.Now().Add(20 * time.Second))
			cConn, chans, reqs, err := gossh.NewClientConn(rawConn, fmt.Sprintf("127.0.0.1:%d", replicas[0].sshPort), sshClientCfg)
			_ = rawConn.SetDeadline(time.Time{})
			if err != nil {
				_ = rawConn.Close()
				select {
				case berr := <-browserErrCh:
					require.NoError(t, berr, "browser handoff error")
				default:
				}
			}
			require.NoError(t, err, "interactive SSH handoff failed (%s):\nR0:\n%s\n", mode, replicas[0].logs.String())
			client := gossh.NewClient(cConn, chans, reqs)
			defer client.Close()
			select {
			case berr := <-browserErrCh:
				require.NoError(t, berr)
			case <-time.After(5 * time.Second):
				t.Fatal("interactive browser callback never completed")
			}

			sshSess, err := client.NewSession()
			require.NoError(t, err)
			stdout, err := sshSess.StdoutPipe()
			require.NoError(t, err)
			stdinR, stdinW := io.Pipe()
			sshSess.Stdin = stdinR
			t.Cleanup(func() { _ = stdinW.Close() })
			require.NoError(t, sshSess.Shell())
			line, err := bufio.NewReader(stdout).ReadString('\n')
			require.NoError(t, err)
			assert.Equal(t, "shell-ready\n", line)

			// 2. Open-stream remote binding revocation closes the ALREADY-OPEN stream on Replica A.
			store, err := statecas.Open(ctx, dsn, statecas.OpenOptions{Prefix: prefix, EncryptionKey: sharedKey})
			require.NoError(t, err)
			t.Cleanup(func() { _ = store.Close() })
			bindings := &statecas.SSHBindingStore{Store: store}
			revList := statecas.NewRevocationList(store, 200*time.Millisecond, 5*time.Second, true)
			require.NoError(t, revList.Bootstrap(ctx))

			waitCh1 := make(chan error, 1)
			go func() {
				_ = sshSess.Wait()
				waitCh1 <- client.Wait()
			}()
			// Save sessionID before revoking binding so we can re-bind for test 3.
			sbBefore, err := bindings.GetSessionBinding(ctx, sbID)
			require.NoError(t, err)
			require.NoError(t, bindings.RevokeSessionBinding(ctx, sbID))

			select {
			case waitErr := <-waitCh1:
				require.Error(t, waitErr, "open SSH stream must close after remote binding revocation")
			case <-time.After(6 * time.Second):
				t.Fatalf("open SSH stream was NOT closed within 6s after remote binding revocation:\n%s", replicas[0].logs.String())
			}

			// 3. Open a second live shell on Replica C (or Replica A in WAL) and verify
			// remote user cutoff closes the ALREADY-OPEN stream immediately.
			_, clientSigner2 := generateED25519KeyFiles(t)
			pubFP2 := sha256.Sum256(clientSigner2.PublicKey().Marshal())
			sbID2 := "sshkey-SHA256:" + base64.RawStdEncoding.EncodeToString(pubFP2[:])
			require.NoError(t, bindings.PutSessionBinding(ctx, sbID2, &session.SessionBinding{
				SessionId: sbBefore.GetSessionId(),
				UserId:    "alice-uid",
				Protocol:  session.ProtocolSSH,
				ExpiresAt: timestamppb.New(time.Now().UTC().Add(time.Hour)),
			}))
			targetIdx := replicaCount - 1
			client2, err := gossh.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", replicas[targetIdx].sshPort), &gossh.ClientConfig{
				User:            "alice@bastion",
				Auth:            []gossh.AuthMethod{gossh.PublicKeys(clientSigner2)},
				HostKeyCallback: gossh.InsecureIgnoreHostKey(),
				Timeout:         5 * time.Second,
			})
			require.NoError(t, err, "second live SSH login failed on replica %d", targetIdx)
			defer client2.Close()
			sshSess2, err := client2.NewSession()
			require.NoError(t, err)
			stdout2, err := sshSess2.StdoutPipe()
			require.NoError(t, err)
			stdinR2, stdinW2 := io.Pipe()
			sshSess2.Stdin = stdinR2
			t.Cleanup(func() { _ = stdinW2.Close() })
			require.NoError(t, sshSess2.Shell())
			line2, err := bufio.NewReader(stdout2).ReadString('\n')
			require.NoError(t, err)
			assert.Equal(t, "shell-ready\n", line2)

			waitCh2 := make(chan error, 1)
			go func() {
				_ = sshSess2.Wait()
				waitCh2 <- client2.Wait()
			}()
			require.NoError(t, revList.RevokeUserBefore(ctx, "alice-uid", time.Now().UTC().Add(time.Second), "remote-ssh-revoke", time.Hour))
			select {
			case waitErr := <-waitCh2:
				require.Error(t, waitErr, "open SSH stream must close after remote user cutoff")
			case <-time.After(6 * time.Second):
				t.Fatalf("open SSH stream was NOT closed within 6s after remote user cutoff:\n%s", replicas[targetIdx].logs.String())
			}

			// 4. Verify DataBroker guard on every replica.
			for i, r := range replicas {
				assertDataBrokerGuardClean(t, binPath, fmt.Sprintf("replica %d", i), r.sockPath)
			}
		})
	}
}
