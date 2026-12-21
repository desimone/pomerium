package statecas

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/storage"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/container"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gocloud.dev/blob/azureblob"
	"gocloud.dev/blob/gcsblob"
	"google.golang.org/api/option"
)

// Run the pinned SDKs against a local endpoint. A HEAD after a mutation
// could return someone else's version, so reject unexpected requests.
func TestBlobConditionalMutations(t *testing.T) {
	t.Run("GCS", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gen := r.URL.Query().Get("ifGenerationMatch")
			switch r.Method {
			case http.MethodPost:
				assert.Contains(t, []string{"0", "41"}, gen)
				w.Header().Set("Content-Type", "application/json")
				version, body := "41", "first"
				if gen == "41" {
					version, body = "42", "second"
				}
				crc := crc32.Checksum([]byte(body), crc32.MakeTable(crc32.Castagnoli))
				fmt.Fprintf(w, `{"generation":"%s","crc32c":"%s"}`, version, base64.StdEncoding.EncodeToString(binary.BigEndian.AppendUint32(nil, crc)))
			case http.MethodDelete:
				assert.Equal(t, "42", gen)
				w.WriteHeader(http.StatusNoContent)
			default:
				t.Errorf("unexpected %s", r.Method)
				w.WriteHeader(http.StatusBadRequest)
			}
		}))
		defer srv.Close()
		client, err := storage.NewClient(t.Context(), option.WithEndpoint(srv.URL), option.WithoutAuthentication())
		require.NoError(t, err)
		defer client.Close()
		bucket, err := gcsblob.OpenBucket(t.Context(), nil, "test", &gcsblob.Options{Client: client})
		require.NoError(t, err)
		defer bucket.Close()
		checkBlobMutations(t, NewBlobStore(bucket, "test", ""), "gen:41", "gen:42")
	})

	t.Run("Azure", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodPut:
				if r.Header.Get("If-None-Match") == "*" {
					w.Header().Set("ETag", `"first"`)
				} else {
					assert.Equal(t, `"first"`, r.Header.Get("If-Match"))
					w.Header().Set("ETag", `"second"`)
				}
				w.WriteHeader(http.StatusCreated)
			case http.MethodDelete:
				assert.Equal(t, `"second"`, r.Header.Get("If-Match"))
				w.WriteHeader(http.StatusAccepted)
			default:
				t.Errorf("unexpected %s", r.Method)
				w.WriteHeader(http.StatusBadRequest)
			}
		}))
		defer srv.Close()
		client, err := container.NewClientWithNoCredential(srv.URL+"/test", nil)
		require.NoError(t, err)
		bucket, err := azureblob.OpenBucket(t.Context(), client, nil)
		require.NoError(t, err)
		defer bucket.Close()
		checkBlobMutations(t, NewBlobStore(bucket, "test", ""), `"first"`, `"second"`)
	})
}

func checkBlobMutations(t *testing.T, store Store, first, second string) {
	t.Helper()
	v, err := store.PutIfNoneMatch(t.Context(), "key", []byte("first"))
	require.NoError(t, err)
	require.Equal(t, first, v)
	v, err = store.PutIfMatch(t.Context(), "key", v, []byte("second"))
	require.NoError(t, err)
	require.Equal(t, second, v)
	require.NoError(t, store.DeleteIfMatch(t.Context(), "key", v))
}

func TestBlobStore_GCSGetRetriesPartialOrReplacedGeneration(t *testing.T) {
	t.Run("retries truncated read when generation rotates mid-stream", func(t *testing.T) {
		var calls atomic.Int32
		fullBody := bytes.Repeat([]byte("revoked-entry-"), 200)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := calls.Add(1)
			if n == 1 {
				// Simulate a server response truncated mid-body (e.g. concurrent overwrite / stream drop).
				hj, ok := w.(http.Hijacker)
				require.True(t, ok)
				conn, buf, err := hj.Hijack()
				require.NoError(t, err)
				_, _ = fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nX-Goog-Generation: 10\r\n\r\n", len(fullBody))
				_, _ = buf.Write(fullBody[:50])
				_ = buf.Flush()
				_ = conn.Close()
				return
			}
			// If the SDK tries to reopen pinned to old generation 10 with Range, simulate 404 (overwritten).
			if r.URL.Query().Get("generation") == "10" {
				http.Error(w, `{"error":{"code":404,"message":"generation overwritten"}}`, http.StatusNotFound)
				return
			}
			// Fresh whole-object read gets generation 11 with exact Content-Length.
			w.Header().Set("X-Goog-Generation", "11")
			w.Header().Set("Content-Length", strconv.Itoa(len(fullBody)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(fullBody)
		}))
		defer srv.Close()

		client, err := storage.NewClient(t.Context(), option.WithEndpoint(srv.URL), option.WithoutAuthentication())
		require.NoError(t, err)
		defer client.Close()
		bucket, err := gcsblob.OpenBucket(t.Context(), nil, "test", &gcsblob.Options{Client: client})
		require.NoError(t, err)
		defer bucket.Close()

		bs := NewBlobStore(bucket, "test", "")
		obj, err := bs.Get(t.Context(), "revocations/crl.json")
		require.NoError(t, err, "BlobStore.Get must retry a truncated/replaced-generation read and never return partial data")
		assert.Equal(t, "gen:11", obj.Version)
		assert.Equal(t, fullBody, obj.Data)
		assert.GreaterOrEqual(t, calls.Load(), int32(2))
	})

	t.Run("never applies partial body when every attempt is truncated", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("generation") != "" {
				http.Error(w, `{"error":{"code":404,"message":"gone"}}`, http.StatusNotFound)
				return
			}
			hj, ok := w.(http.Hijacker)
			require.True(t, ok)
			conn, buf, err := hj.Hijack()
			require.NoError(t, err)
			_, _ = fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Length: 500\r\nX-Goog-Generation: 10\r\n\r\npartial")
			_ = buf.Flush()
			_ = conn.Close()
		}))
		defer srv.Close()

		client, err := storage.NewClient(t.Context(), option.WithEndpoint(srv.URL), option.WithoutAuthentication())
		require.NoError(t, err)
		defer client.Close()
		bucket, err := gcsblob.OpenBucket(t.Context(), nil, "test", &gcsblob.Options{Client: client})
		require.NoError(t, err)
		defer bucket.Close()

		bs := NewBlobStore(bucket, "test", "")
		obj, err := bs.Get(t.Context(), "revocations/crl.json")
		require.Error(t, err)
		assert.Nil(t, obj)
		assert.NotErrorIs(t, err, ErrNotFound, "truncated read must not be misclassified as ErrNotFound")
	})
}

func TestBlobStore_RetryOnRateLimit_WaitsAtLeastOneSecond(t *testing.T) {
	var (
		mu            sync.Mutex
		lastSuccessAt time.Time
		retryGaps     []time.Duration
		attempts      int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		now := time.Now()
		mu.Lock()
		defer mu.Unlock()
		attempts++
		gen := r.URL.Query().Get("ifGenerationMatch")
		if gen == "0" {
			lastSuccessAt = now
			crc := crc32.Checksum([]byte("v1"), crc32.MakeTable(crc32.Castagnoli))
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"generation":"1","crc32c":"%s"}`, base64.StdEncoding.EncodeToString(binary.BigEndian.AppendUint32(nil, crc)))
			return
		}
		gap := now.Sub(lastSuccessAt)
		if attempts > 2 {
			retryGaps = append(retryGaps, gap)
		}
		if gap < time.Second {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"code":429,"message":"rate limit exceeded"}}`))
			return
		}
		crc := crc32.Checksum([]byte("v2"), crc32.MakeTable(crc32.Castagnoli))
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"generation":"2","crc32c":"%s"}`, base64.StdEncoding.EncodeToString(binary.BigEndian.AppendUint32(nil, crc)))
	}))
	defer srv.Close()

	client, err := storage.NewClient(t.Context(), option.WithEndpoint(srv.URL), option.WithoutAuthentication())
	require.NoError(t, err)
	defer client.Close()
	bucket, err := gcsblob.OpenBucket(t.Context(), nil, "test", &gcsblob.Options{Client: client})
	require.NoError(t, err)
	defer bucket.Close()

	bs := NewBlobStore(bucket, "test", "")
	v1, err := bs.PutIfNoneMatch(t.Context(), "sessions/s1.enc", []byte("v1"))
	require.NoError(t, err)

	// Immediately attempt a second mutation to trigger 429 from the server.
	v2, err := bs.PutIfMatch(t.Context(), "sessions/s1.enc", v1, []byte("v2"))
	require.NoError(t, err, "429 retry must succeed once 1s window elapses")
	assert.Equal(t, "gen:2", v2)

	mu.Lock()
	gaps := append([]time.Duration(nil), retryGaps...)
	mu.Unlock()
	require.NotEmpty(t, gaps, "expected at least one 429 retry")
	for i, g := range gaps {
		assert.GreaterOrEqual(t, g, time.Second, "retry #%d fired %v after last mutation (must wait >= 1s)", i+1, g)
	}
	assert.Len(t, gaps, 1, "waiting >= 1s must succeed on the first retry with zero wasted sub-second 429s; gaps=%v", gaps)
}

// strictRateLimitedStore enforces GCS's 1-mutation-per-second-per-key quota
// across creates, overwrites, and deletes, counting every sub-second violation.
type strictRateLimitedStore struct {
	Store
	mu              sync.Mutex
	lastMut         map[string]time.Time
	subSecondHits   []string
	rateLimitedHits int
}

func (s *strictRateLimitedStore) MinMutationInterval() time.Duration {
	return 1100 * time.Millisecond
}

func (s *strictRateLimitedStore) checkAndRecord(key string) error {
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastMut == nil {
		s.lastMut = map[string]time.Time{}
	}
	if prev, ok := s.lastMut[key]; ok {
		if gap := now.Sub(prev); gap < time.Second {
			s.rateLimitedHits++
			s.subSecondHits = append(s.subSecondHits, fmt.Sprintf("%s (+%v)", key, gap.Round(time.Millisecond)))
			return ErrRateLimited
		}
	}
	return nil
}

func (s *strictRateLimitedStore) recordSuccess(key string) {
	s.mu.Lock()
	if s.lastMut == nil {
		s.lastMut = map[string]time.Time{}
	}
	s.lastMut[key] = time.Now()
	s.mu.Unlock()
}

func (s *strictRateLimitedStore) PutIfNoneMatch(ctx context.Context, key string, data []byte) (string, error) {
	if err := s.checkAndRecord(key); err != nil {
		return "", err
	}
	ver, err := s.Store.PutIfNoneMatch(ctx, key, data)
	if err == nil {
		s.recordSuccess(key)
	}
	return ver, err
}

func (s *strictRateLimitedStore) PutIfMatch(ctx context.Context, key, version string, data []byte) (string, error) {
	if err := s.checkAndRecord(key); err != nil {
		return "", err
	}
	ver, err := s.Store.PutIfMatch(ctx, key, version, data)
	if err == nil {
		s.recordSuccess(key)
	}
	return ver, err
}

func (s *strictRateLimitedStore) DeleteIfMatch(ctx context.Context, key, version string) error {
	if err := s.checkAndRecord(key); err != nil {
		return err
	}
	err := s.Store.DeleteIfMatch(ctx, key, version)
	if err == nil {
		s.recordSuccess(key)
	}
	return err
}

func TestPreflight_NoSubSecondMutationsPerKey(t *testing.T) {
	raw, err := OpenSQLite("memory://")
	require.NoError(t, err)
	defer raw.Close()

	st := &strictRateLimitedStore{Store: raw}
	rep, err := RunPreflight(t.Context(), st, "_preflight", 8)
	require.NoError(t, err)
	require.True(t, rep.Passed)

	st.mu.Lock()
	hits := st.rateLimitedHits
	details := append([]string(nil), st.subSecondHits...)
	st.mu.Unlock()
	assert.Zero(t, hits, "startup preflight must stay under 1 mutation/sec/key with zero 429s; violations=%v", details)
}
