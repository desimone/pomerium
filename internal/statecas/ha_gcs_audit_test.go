package statecas

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
)

// Test-only transport. Forward to the local storage-testbench, never a live bucket.
func TestAuditGSWire(t *testing.T) {
	addr := os.Getenv("AUDIT_EMU")
	if addr == "" {
		t.Skip()
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host != "127.0.0.1" {
		t.Fatal("local only")
	}
	target, _ := url.Parse("http://" + addr)
	proxy := httputil.NewSingleHostReverseProxy(target)
	var seq atomic.Int64
	var mu sync.Mutex
	type mutation struct {
		when time.Time
		gen  string
	}
	recent := map[string]mutation{}
	counts := map[string]int{}
	object := regexp.MustCompile(`"name"\s*:\s*"([^"]+)"`)
	type route struct {
		name, group string
		write       bool
	}
	type rkey struct{}
	proxy.ModifyResponse = func(r *http.Response) error {
		item := r.Request.Context().Value(rkey{}).(route)
		var gen string
		if item.write && r.StatusCode/100 == 2 && r.StatusCode != 204 {
			b, e := io.ReadAll(r.Body)
			r.Body.Close()
			if e != nil {
				return e
			}
			r.Body = io.NopCloser(bytes.NewReader(b))
			var x struct {
				Generation string `json:"generation"`
			}
			json.Unmarshal(b, &x)
			gen = x.Generation
		}
		mu.Lock()
		defer mu.Unlock()
		counts[fmt.Sprintf("%s:%d", item.group, r.StatusCode)]++
		if item.write && r.StatusCode/100 == 2 {
			if item.name == "" {
				counts["unknown_mutation"]++
			}
			if last, found := recent[item.name]; found && time.Since(last.when) < time.Second {
				counts[item.group+":rapid_commit"]++
			}
			recent[item.name] = mutation{time.Now(), gen}
		}
		return nil
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		name := q.Get("name")
		if _, s, ok := strings.Cut(r.URL.Path, "/o/"); ok {
			name = s
		}
		if name == "" && r.Method == "POST" {
			b, e := io.ReadAll(r.Body)
			if e != nil {
				http.Error(w, "read", 500)
				return
			}
			r.Body.Close()
			r.Body = io.NopCloser(bytes.NewReader(b))
			if m := object.FindSubmatch(b); m != nil {
				name = string(m[1])
			}
		}
		if name == "" {
			if idx := strings.Index(r.URL.Path, "/e2e/"); idx >= 0 {
				name = r.URL.Path[idx+1:]
			}
		}
		group := "other"
		for _, p := range []string{"_preflight", "sessions", "revocations", "grants", "state"} {
			if strings.Contains(name, "/"+p+"/") {
				group = p
				break
			}
		}
		item := route{name, group + "." + r.Method, r.Method == "POST" || r.Method == "PUT" || r.Method == "DELETE"}
		// Synthetic distribution informed by the preceding GCS run. No delay for the smoke test.
		if os.Getenv("AUDIT_LATENCY") == "yes" {
			z := (seq.Add(1) * 37) % 100
			d := 120
			switch {
			case z == 99:
				d = 800
			case z >= 97:
				d = 330
			case z >= 91:
				d = 200
			case z < 25:
				d = 80
			}
			time.Sleep(time.Duration(d) * time.Millisecond)
		}
		if item.write && os.Getenv("AUDIT_LATENCY") == "yes" {
			gen := q.Get("ifGenerationMatch")
			mu.Lock()
			old, found := recent[name]
			throttle := found && time.Since(old.when) < time.Second && (gen == "" || gen == old.gen && gen != "0")
			if throttle {
				counts[item.group+":synthetic429"]++
			}
			mu.Unlock()
			if throttle {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(429)
				io.WriteString(w, `{"error":{"code":429,"message":"emulated per-key throttle"}}`)
				return
			}
		}
		r.Host = target.Host
		proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), rkey{}, item)))
	}))
	defer srv.Close()
	fmt.Println("WIRE", strings.TrimPrefix(srv.URL, "http://"))
	var token string
	for {
		if _, e := fmt.Fscanln(os.Stdin, &token); e != nil {
			return
		}
		mu.Lock()
		b, _ := json.Marshal(counts)
		mu.Unlock()
		fmt.Println("COUNTS", string(b))
	}
}

type auditStore struct {
	Store
	blackout atomic.Bool
	failed   atomic.Int32
}

func (s *auditStore) Head(ctx context.Context, k string) (string, time.Time, error) {
	if s.blackout.Load() && k == DefaultCRLKey {
		s.failed.Add(1)
		return "", time.Time{}, errors.New("test: revocation reads unavailable")
	}
	return s.Store.Head(ctx, k)
}
func (s *auditStore) Get(ctx context.Context, k string) (*Object, error) {
	if s.blackout.Load() && k == DefaultCRLKey {
		s.failed.Add(1)
		return nil, errors.New("test: revocation reads unavailable")
	}
	return s.Store.Get(ctx, k)
}
func (s *auditStore) MinMutationInterval() time.Duration {
	return s.Store.(interface{ MinMutationInterval() time.Duration }).MinMutationInterval()
}

func TestAuditGSNode(t *testing.T) {
	label := os.Getenv("AUDIT_NODE")
	if label == "" {
		t.Skip()
	}
	node, _ := strconv.Atoi(label)
	if host, _, e := net.SplitHostPort(os.Getenv("STORAGE_EMULATOR_HOST")); e != nil || host != "127.0.0.1" {
		t.Fatal("local only")
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	bucket, err := Open(ctx, "gs://"+os.Getenv("AUDIT_BUCKET"), OpenOptions{Prefix: "e2e", EncryptionKey: bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		t.Fatal(err)
	}
	defer bucket.Close()
	s := &auditStore{Store: bucket}
	r := NewRevocationList(s, 5*time.Second, 30*time.Second, true)
	if label == "init" {
		if err = r.Bootstrap(ctx); err != nil {
			t.Fatal(err)
		}
		if err = WriteDeploymentComplete(ctx, s, DeploymentState{Epoch: r.Epoch(), Completed: true}); err != nil {
			t.Fatal(err)
		}
		fmt.Println("INIT_OK")
		return
	}
	if _, err = r.SyncOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = VerifyDeploymentReadyWithRevocations(ctx, s, r); err != nil {
		t.Fatal(err)
	}
	done := r.StartBackgroundSync(ctx)
	defer func() { cancel(); <-done }()
	c, err := NewSessionCache(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if c.IsLocal() {
		t.Fatal("not remote")
	}
	c.ConfigureRetention(0, 8*time.Hour)
	reader := NewGrantOwner(label, s, nil)
	reader.Revocations = r
	fmt.Println("READY", os.Getpid())
	for {
		var cmd string
		var n int
		if _, e := fmt.Fscanln(os.Stdin, &cmd, &n); e != nil {
			return
		}
		start := time.Now()
		before := c.Stats()
		var failures, successes, conflicts, revoked, stale atomic.Int32
		var once sync.Once
		var first string
		times := make([]int64, n)
		var warmTimes = make([]int64, n)
		parallel := 6
		var wg sync.WaitGroup
		var cursor atomic.Int32
		for range min(n, parallel) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					i := int(cursor.Add(1)) - 1
					if i >= n {
						return
					}
					k := i*10 + node
					switch cmd {
					case "cold":
						k = i*10 + (node+1)%10
					case "rotate":
						k = i*10 + (node+3)%10
					case "logoutCheck", "prime":
						k = i
					case "logout":
						k = node
					case "warmGrant", "checkGrant":
						k = (node+1)%10 + 20
					case "seedGrant", "grantLogout":
						k = node + 20
					case "floorWrite", "floorCheck":
						k = 14
					case "race", "bumpCheck":
						k = 15
					case "control", "stale", "repair", "isolate":
						k = 16
					}
					h := session.NewHandle("audit")
					h.Id = fmt.Sprintf("session-%05d", k)
					h.UserId = fmt.Sprintf("user-%05d", k)
					h.DatabrokerServerVersion = new(c.handleEpoch)
					h.DatabrokerRecordVersion = new(uint64(1))
					u := &user.User{Id: h.UserId, Name: "base", Email: strings.Repeat("d", 1024) + "@example.invalid"}
					now := time.Now()
					attempt := func() error {
						if cmd == "seedGrant" || cmd == "warmGrant" || cmd == "checkGrant" {
							gk := BrowserGrantKey(h.UserId, h.IdentityProviderId, h.Id)
							until := time.Now().Add(time.Hour)
							if cmd == "seedGrant" {
								return reader.SeedWithMetadata(ctx, gk, "test-at", "test-rt", until, until, GrantMetadata{SessionID: h.Id})
							}
							if cmd == "warmGrant" {
								rec, e := reader.GetFreshToken(ctx, gk)
								if e != nil || rec.Status != GrantActive || rec.AccessToken != "test-at" {
									return errors.New("peer failed grant control")
								}
								return nil
							}
							if _, e := r.SyncOnce(ctx); e != nil {
								return e
							}
							if _, e := reader.GetFreshToken(ctx, gk); !errors.Is(e, ErrReauthRequired) {
								return fmt.Errorf("peer grant read after logout: %v", e)
							}
							if _, e := reader.SeedOrExtend(ctx, gk, "test-at", "test-rt", until, until, time.Now(), GrantMetadata{}, nil); !errors.Is(e, ErrReauthRequired) {
								return fmt.Errorf("peer extension after logout: %v", e)
							}
							rec, e := reader.Get(ctx, gk)
							if e != nil {
								return e
							}
							if rec.Status != GrantRevoked || rec.RefreshToken != "" || rec.AccessToken != "" {
								return errors.New("durable grant not revoked")
							}
							revoked.Add(1)
							return nil
						}
						switch cmd {
						case "isolate":
							s.blackout.Store(true)
							if _, e := r.SyncOnce(ctx); e == nil {
								return errors.New("fault inactive")
							}
							return nil
						case "repair":
							s.blackout.Store(false)
							if _, e := r.SyncOnce(ctx); e != nil {
								return e
							}
						case "create":
							return c.Save(ctx, h, &SessionView{Session: session.Create(h.IdentityProviderId, h.Id, h.UserId, time.Now(), time.Hour), User: u})
						case "logout", "grantLogout":
							request, stop := context.WithTimeout(ctx, 10*time.Second)
							defer stop()
							ss, e := c.Revoke(request, h)
							if e != nil {
								return e
							}
							if ss == nil {
								return errors.New("no session revoked")
							}
						case "prime":
							if _, e := c.Refresh(ctx, h.Id); e != nil {
								return e
							}
						case "bumpCheck", "floorCheck":
							h.DatabrokerRecordVersion = new(uint64(2))
						}
						v, e := c.Get(ctx, h)
						if cmd == "stale" {
							if !errors.Is(e, ErrContainmentActive) {
								return fmt.Errorf("expected unavailable, got %v", e)
							}
							stale.Add(1)
							return nil
						}
						if cmd == "logout" || cmd == "logoutCheck" || cmd == "grantLogout" {
							if !errors.Is(e, ErrSessionRevoked) {
								return fmt.Errorf("expected revoked, got %v", e)
							}
							revoked.Add(1)
							return nil
						}
						if e != nil {
							return e
						}
						if v.Session.Id != h.Id || v.User.Id != h.UserId || v.User.Email != u.Email {
							return errors.New("identity mismatch")
						}
						switch cmd {
						case "cold", "rotate":
							if v.Revision != 1 {
								return errors.New("wrong revision")
							}
							warm := time.Now()
							again, err := c.Get(ctx, h)
							warmTimes[i] = time.Since(warm).Microseconds()
							if err != nil || again.User.Id != h.UserId {
								return errors.New("warm read failed")
							}
						case "floorWrite":
							v.User.Name = "writer-floor"
							return c.Save(ctx, h, v)
						case "race":
							if v.Revision != 1 {
								return fmt.Errorf("unexpected initial rev %d", v.Revision)
							}
							v.User.Name = fmt.Sprintf("writer-%d", node)
							err := c.Save(ctx, h, v)
							if errors.Is(err, ErrConflict) {
								conflicts.Add(1)
								return nil
							}
							if err != nil {
								return err
							}
							successes.Add(1)
						case "bumpCheck", "floorCheck":
							if v.Revision != 2 || !strings.HasPrefix(v.User.Name, "writer-") {
								return errors.New("missed new revision")
							}
							first = v.User.Name
						}
						return nil
					}
					e := attempt()
					times[i] = time.Since(now).Microseconds() - warmTimes[i]
					if e != nil {
						failures.Add(1)
						once.Do(func() { first = e.Error() })
					}
				}
			}()
		}
		wg.Wait()
		after := c.Stats()
		if cmd == "cold" || cmd == "rotate" {
			if after.DirectReads-before.DirectReads != int64(n) || after.WarmHits-before.WarmHits != int64(n) {
				failures.Add(1)
				first = "cold/warm count mismatch"
			}
		}
		slices.Sort(times)
		slices.Sort(warmTimes)
		result := map[string]any{"node": node, "cmd": cmd, "n": n, "fail": failures.Load(), "detail": first, "reads": after.DirectReads - before.DirectReads, "warm": after.WarmHits - before.WarmHits, "ms": time.Since(start).Milliseconds(), "p50_us": times[n/2], "p95_us": times[n*95/100], "p99_us": times[n*99/100], "warm_p99_us": warmTimes[n*99/100], "won": successes.Load(), "conflicts": conflicts.Load(), "denied": revoked.Load(), "contained": stale.Load(), "faults": s.failed.Load()}
		b, _ := json.Marshal(result)
		fmt.Println("RESULT", string(b))
	}
}
