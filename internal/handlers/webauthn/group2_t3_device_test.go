package webauthn

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/internal/urlutil"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/device"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/webauthnutil"
	"github.com/pomerium/webauthn"
)

type deviceFaultStore struct {
	statecas.Store
	mu          sync.Mutex
	failPutOnce map[string]error
	onPut       func(key string)
}

func (f *deviceFaultStore) popPutErr(key string) error {
	f.mu.Lock()
	hook := f.onPut
	var ret error
	for prefix, err := range f.failPutOnce {
		if strings.HasPrefix(key, prefix) {
			delete(f.failPutOnce, prefix)
			ret = err
			break
		}
	}
	f.mu.Unlock()
	if hook != nil {
		hook(key)
	}
	return ret
}

func (f *deviceFaultStore) PutIfNoneMatch(ctx context.Context, key string, data []byte) (string, error) {
	if err := f.popPutErr(key); err != nil {
		return "", err
	}
	return f.Store.PutIfNoneMatch(ctx, key, data)
}

func (f *deviceFaultStore) PutIfMatch(ctx context.Context, key, expectedVersion string, data []byte) (string, error) {
	if err := f.popPutErr(key); err != nil {
		return "", err
	}
	return f.Store.PutIfMatch(ctx, key, expectedVersion, data)
}

type noopHandleWriter struct {
	writes atomic.Int64
}

func (w *noopHandleWriter) ClearSessionHandle(http.ResponseWriter) {}
func (w *noopHandleWriter) WriteSessionHandle(http.ResponseWriter, *session.Handle) error {
	w.writes.Add(1)
	return nil
}
func (w *noopHandleWriter) WriteSessionHandleJWT(http.ResponseWriter, []byte) error {
	w.writes.Add(1)
	return nil
}

func buildRealRegistrationJSON(t *testing.T, r *http.Request, sharedKey []byte, dt *device.Type, u *user.User, origin string, credID []byte) string {
	t.Helper()
	opts := webauthnutil.GenerateCreationOptions(r, sharedKey, dt, u)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	priv.X.FillBytes(xBytes)
	priv.Y.FillBytes(yBytes)
	// COSE_Key ES256 (kty=2 EC2, alg=-7 ES256, crv=1 P-256, x=-2, y=-3)
	coseKey, err := cbor.Marshal(map[int]any{
		1:  2,
		3:  -7,
		-1: 1,
		-2: xBytes,
		-3: yBytes,
	})
	require.NoError(t, err)

	uOrigin, err := url.Parse(origin)
	require.NoError(t, err)
	rpIDHash := sha256.Sum256([]byte(uOrigin.Hostname()))

	var authData bytes.Buffer
	authData.Write(rpIDHash[:])
	authData.WriteByte(0x01 | 0x40) // UP | AT
	_ = binary.Write(&authData, binary.BigEndian, uint32(1))
	authData.Write(make([]byte, 16)) // AAGUID
	_ = binary.Write(&authData, binary.BigEndian, uint16(len(credID)))
	authData.Write(credID)
	authData.Write(coseKey)

	attObj, err := cbor.Marshal(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": authData.Bytes(),
	})
	require.NoError(t, err)

	clientData, err := json.Marshal(map[string]any{
		"type":      "webauthn.create",
		"challenge": base64.RawURLEncoding.EncodeToString(opts.Challenge),
		"origin":    origin,
	})
	require.NoError(t, err)

	cred := webauthn.PublicKeyCreationCredential{
		ID:    base64.RawURLEncoding.EncodeToString(credID),
		RawID: credID,
		Type:  webauthn.PublicKeyCredentialTypePublicKey,
		Response: webauthn.AuthenticatorAttestationResponse{
			ClientDataJSON:    clientData,
			AttestationObject: attObj,
		},
	}
	raw, err := json.Marshal(cred)
	require.NoError(t, err)
	return string(raw)
}

func TestGroup2_T3_DeviceEnrollment_RetryCompletesSameEnrollment(t *testing.T) {
	ctx := t.Context()

	setup := func(t *testing.T) (*Handler, *deviceFaultStore, *statecas.DeviceStore, *statecas.SessionCache, []byte, string, *device.Type, *user.User, string) {
		t.Helper()
		mem, err := statecas.OpenSQLite("memory://")
		require.NoError(t, err)
		t.Cleanup(func() { _ = mem.Close() })
		fs := &deviceFaultStore{Store: mem, failPutOnce: map[string]error{}}

		rev := statecas.NewRevocationList(fs, time.Hour, time.Hour, false)
		require.NoError(t, rev.Bootstrap(ctx))
		sessions, err := statecas.NewSessionCache(ctx, rev)
		require.NoError(t, err)
		devices := statecas.NewDeviceStore(fs, rev)

		sharedKey := cryptutil.NewKey()
		now := time.Now().UTC()
		sh := session.NewHandle("idp-1")
		sh.Id = "sess-dev-t3"
		sh.UserId = "alice"
		sh.Iat = timestamppb.New(now)
		s := session.Create("idp-1", sh.Id, sh.UserId, now, time.Hour)
		u := &user.User{Id: "alice", Email: "alice@example.com"}
		require.NoError(t, sessions.Save(ctx, sh, &statecas.SessionView{Session: s, User: u}))

		dt := webauthnutil.PredefinedDeviceType(webauthnutil.DefaultDeviceType)
		enrID := uuid.NewString()
		require.NoError(t, devices.PutDeviceEnrollment(ctx, &device.Enrollment{
			Id:     enrID,
			TypeId: dt.GetId(),
			UserId: u.GetId(),
		}))
		enrToken, err := webauthnutil.NewEnrollmentToken(sharedKey, time.Hour, enrID)
		require.NoError(t, err)

		authURL := urlutil.MustParseAndValidateURL("https://authenticate.example.com")
		writer := &noopHandleWriter{}
		handler := New(func(r *http.Request) (*State, error) {
			view, err := sessions.ByID(r.Context(), sh.Id, 1)
			if err != nil {
				return nil, err
			}
			return &State{
				AuthenticateURL:         authURL,
				InternalAuthenticateURL: authURL,
				Devices:                 devices,
				Sessions:                sessions,
				User:                    view.User,
				RelyingParty:            webauthn.NewRelyingParty(authURL.String(), devices),
				Session:                 view.Session,
				SessionHandle:           proto.CloneOf(sh),
				SessionStore:            writer,
				SharedKey:               sharedKey,
			}, nil
		})
		return handler, fs, devices, sessions, sharedKey, enrID, dt, u, enrToken
	}

	postRegister := func(t *testing.T, handler *Handler, sharedKey []byte, dt *device.Type, u *user.User, enrToken string, credID []byte) *httptest.ResponseRecorder {
		t.Helper()
		origin := "https://authenticate.example.com"
		rawURL := urlutil.MustParseAndValidateURL(origin + "/.pomerium/webauthn")
		q := rawURL.Query()
		q.Set(urlutil.QueryDeviceType, dt.GetId())
		q.Set(urlutil.QueryRedirectURI, "https://app.example.com/")
		q.Set(urlutil.QueryEnrollmentToken, enrToken)
		rawURL.RawQuery = q.Encode()
		signed := urlutil.NewSignedURL(sharedKey, rawURL).String()

		seedReq := httptest.NewRequest(http.MethodPost, signed, nil)
		regJSON := buildRealRegistrationJSON(t, seedReq, sharedKey, dt, u, origin, credID)

		form := url.Values{
			"action":            {"register"},
			"register_response": {regJSON},
		}
		req := httptest.NewRequest(http.MethodPost, signed, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}

	t.Run("transient credential write failure lets retry complete the same enrollment", func(t *testing.T) {
		handler, fs, devices, sessions, sharedKey, enrID, dt, u, enrToken := setup(t)
		fs.mu.Lock()
		fs.failPutOnce["devices/creds/"] = errors.New("bucket 503 writing credential")
		fs.mu.Unlock()

		credID1 := []byte("cred-t3-attempt-1")
		w1 := postRegister(t, handler, sharedKey, dt, u, enrToken, credID1)
		assert.Equal(t, http.StatusInternalServerError, w1.Code)

		// While claimed by credID1 (even before EnrolledAt is set), a different
		// credential must be rejected with 403.
		wOther := postRegister(t, handler, sharedKey, dt, u, enrToken, []byte("cred-t3-different"))
		assert.Equal(t, http.StatusForbidden, wOther.Code, "another credential must not hijack a claimed enrollment")

		// Retry with the same credential must continue and complete the enrollment.
		w2 := postRegister(t, handler, sharedKey, dt, u, enrToken, credID1)
		require.Equal(t, http.StatusFound, w2.Code, "retry after credential write failure must succeed; body=%s", w2.Body.String())

		enr, err := devices.GetDeviceEnrollment(ctx, enrID)
		require.NoError(t, err)
		assert.Equal(t, webauthnutil.GetDeviceCredentialID(credID1), enr.GetCredentialId())
		assert.True(t, enr.GetEnrolledAt().IsValid())

		view, err := sessions.Refresh(ctx, "sess-dev-t3")
		require.NoError(t, err)
		require.Len(t, view.Session.GetDeviceCredentials(), 1)
		assert.Equal(t, webauthnutil.GetDeviceCredentialID(credID1), view.Session.GetDeviceCredentials()[0].GetId())

		// Reusing the completed enrollment token for a DIFFERENT credential must still be forbidden.
		credID3 := []byte("cred-t3-other-device")
		w3 := postRegister(t, handler, sharedKey, dt, u, enrToken, credID3)
		assert.Equal(t, http.StatusForbidden, w3.Code, "reusing completed enrollment for another credential must be rejected")
	})

	t.Run("transient session save failure lets retry with same credential complete idempotently", func(t *testing.T) {
		handler, fs, devices, sessions, sharedKey, enrID, dt, u, enrToken := setup(t)
		fs.mu.Lock()
		fs.failPutOnce["sessions/"] = errors.New("bucket 503 saving session")
		fs.mu.Unlock()

		credID := []byte("cred-t3-session-retry")
		w1 := postRegister(t, handler, sharedKey, dt, u, enrToken, credID)
		assert.Equal(t, http.StatusInternalServerError, w1.Code)

		w2 := postRegister(t, handler, sharedKey, dt, u, enrToken, credID)
		require.Equal(t, http.StatusFound, w2.Code, "retry after session write failure must complete enrollment; body=%s", w2.Body.String())

		enr, err := devices.GetDeviceEnrollment(ctx, enrID)
		require.NoError(t, err)
		assert.Equal(t, webauthnutil.GetDeviceCredentialID(credID), enr.GetCredentialId())

		view, err := sessions.Refresh(ctx, "sess-dev-t3")
		require.NoError(t, err)
		require.Len(t, view.Session.GetDeviceCredentials(), 1, "session must not get duplicate device credentials on retry")
	})

	t.Run("concurrent enrollments with one token and two credentials allow only one", func(t *testing.T) {
		handler, fs, devices, _, sharedKey, enrID, dt, u, enrToken := setup(t)

		// Hold the first request right before persisting devices/creds/ briefly
		// so both concurrent requests overlap on the enrollment check window.
		var credPutHits sync.Once
		gate := make(chan struct{})
		fs.mu.Lock()
		fs.onPut = func(key string) {
			if strings.HasPrefix(key, "devices/creds/") {
				credPutHits.Do(func() {
					select {
					case <-gate:
					case <-time.After(100 * time.Millisecond):
					}
				})
			}
		}
		fs.mu.Unlock()

		credID1 := []byte("cred-race-device-A")
		credID2 := []byte("cred-race-device-B")

		var (
			wg  sync.WaitGroup
			res [2]*httptest.ResponseRecorder
		)
		start := make(chan struct{})
		for idx, cid := range [][]byte{credID1, credID2} {
			wg.Add(1)
			go func(i int, rawID []byte) {
				defer wg.Done()
				<-start
				res[i] = postRegister(t, handler, sharedKey, dt, u, enrToken, rawID)
				select {
				case gate <- struct{}{}:
				default:
				}
			}(idx, cid)
		}
		close(start)
		wg.Wait()

		codes := []int{res[0].Code, res[1].Code}
		foundCount, forbiddenCount := 0, 0
		for _, c := range codes {
			switch c {
			case http.StatusFound:
				foundCount++
			case http.StatusForbidden:
				forbiddenCount++
			}
		}
		require.Equal(t, 1, foundCount, "exactly one concurrent enrollment must succeed; got codes=%v", codes)
		require.Equal(t, 1, forbiddenCount, "the losing concurrent enrollment must receive 403; got codes=%v", codes)

		// Exactly one device.Credential referencing enrID may exist in storage.
		entries, err := fs.List(ctx, "devices/creds/", "", 0)
		require.NoError(t, err)
		matching := 0
		for _, e := range entries {
			obj, gerr := fs.Get(ctx, e.Key)
			require.NoError(t, gerr)
			var cred device.Credential
			require.NoError(t, proto.Unmarshal(obj.Data, &cred))
			if cred.GetEnrollmentId() == enrID {
				matching++
			}
		}
		require.Equal(t, 1, matching, "exactly one device.Credential with enrollment_id=%s may exist", enrID)

		enr, err := devices.GetDeviceEnrollment(ctx, enrID)
		require.NoError(t, err)
		assert.NotEmpty(t, enr.GetCredentialId())
		assert.True(t, enr.GetEnrolledAt().IsValid())
	})
}
