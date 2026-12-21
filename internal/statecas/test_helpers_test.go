package statecas

import (
	"context"
	"errors"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// CountingStore wraps a Store for tests to measure wire operation counts and
// verify GCS/R2 per-object 1 write/s safety (no two writes to the same key
// within 1s during a single refresh cycle).
type CountingStore struct {
	inner Store

	mu               sync.Mutex
	Gets             int
	Heads            int
	PutIfNoneMatches int
	PutIfMatches     int
	Deletes          int
	Lists            int
	Conflicts        int
	SameKeyUnder1Sec int
	lastWriteByKey   map[string]time.Time
}

func NewCountingStore(inner Store) *CountingStore {
	return &CountingStore{
		inner:          inner,
		lastWriteByKey: map[string]time.Time{},
	}
}

func (c *CountingStore) Close() error { return c.inner.Close() }

func (c *CountingStore) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.Gets = 0
	c.Heads = 0
	c.PutIfNoneMatches = 0
	c.PutIfMatches = 0
	c.Deletes = 0
	c.Lists = 0
	c.Conflicts = 0
	c.SameKeyUnder1Sec = 0
	c.lastWriteByKey = map[string]time.Time{}
}

func (c *CountingStore) noteWrite(key string) {
	now := time.Now()
	if prev, ok := c.lastWriteByKey[key]; ok && now.Sub(prev) < time.Second {
		c.SameKeyUnder1Sec++
	}
	c.lastWriteByKey[key] = now
}

func (c *CountingStore) Get(ctx context.Context, key string) (*Object, error) {
	c.mu.Lock()
	c.Gets++
	c.mu.Unlock()
	return c.inner.Get(ctx, key)
}

func (c *CountingStore) Head(ctx context.Context, key string) (string, time.Time, error) {
	c.mu.Lock()
	c.Heads++
	c.mu.Unlock()
	return c.inner.Head(ctx, key)
}

func (c *CountingStore) PutIfNoneMatch(ctx context.Context, key string, data []byte) (string, error) {
	ver, err := c.inner.PutIfNoneMatch(ctx, key, data)
	c.mu.Lock()
	c.PutIfNoneMatches++
	if err == nil {
		c.noteWrite(key)
	} else if errors.Is(err, ErrConflict) {
		c.Conflicts++
	}
	c.mu.Unlock()
	return ver, err
}

func (c *CountingStore) PutIfMatch(ctx context.Context, key, expectedVersion string, data []byte) (string, error) {
	ver, err := c.inner.PutIfMatch(ctx, key, expectedVersion, data)
	c.mu.Lock()
	c.PutIfMatches++
	if err == nil {
		c.noteWrite(key)
	} else if errors.Is(err, ErrConflict) {
		c.Conflicts++
	}
	c.mu.Unlock()
	return ver, err
}

func (c *CountingStore) DeleteIfMatch(ctx context.Context, key, expectedVersion string) error {
	c.mu.Lock()
	c.Deletes++
	c.mu.Unlock()
	return c.inner.DeleteIfMatch(ctx, key, expectedVersion)
}

func (c *CountingStore) List(ctx context.Context, prefix, startAfter string, limit int) ([]ListEntry, error) {
	c.mu.Lock()
	c.Lists++
	c.mu.Unlock()
	return c.inner.List(ctx, prefix, startAfter, limit)
}

func openLiveBlobForTest(t *testing.T, prefix string) (uri, label string, expectFail bool, bs *BlobStore) {
	t.Helper()
	uri = os.Getenv("SPIKE_BLOB_URI")
	if uri == "" {
		t.Skip("set SPIKE_BLOB_URI to run live blob store tests")
	}
	label = os.Getenv("SPIKE_BLOB_LABEL")
	expectFail = os.Getenv("SPIKE_BLOB_EXPECT_FAIL_PREFLIGHT") == "1"

	bs, err := OpenBlob(t.Context(), uri, prefix)
	require.NoError(t, err)
	t.Cleanup(func() { _ = bs.Close() })

	u, err := url.Parse(uri)
	require.NoError(t, err)
	require.Contains(t, []string{"s3", "gs", "azblob"}, u.Scheme, "unsupported blob URI scheme %q", u.Scheme)
	require.Equal(t, u.Scheme == "s3", bs.s3Client != nil, "s3 driver binding for %q", u.Scheme)
	require.Equal(t, u.Scheme == "gs", bs.gcsBucket != nil, "gcs driver binding for %q", u.Scheme)
	require.Equal(t, u.Scheme == "azblob", bs.azure != nil, "azure driver binding for %q", u.Scheme)
	return uri, label, expectFail, bs
}
