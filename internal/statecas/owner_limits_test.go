package statecas

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// countingStore counts grant reads and can fail grant writes for a time.
type countingStore struct {
	Store
	reads     atomic.Int64
	mu        sync.Mutex
	failUntil time.Time
}

func (s *countingStore) Get(ctx context.Context, key string) (*Object, error) {
	if strings.HasPrefix(key, "grants/") {
		s.reads.Add(1)
	}
	return s.Store.Get(ctx, key)
}

func (s *countingStore) PutIfMatch(ctx context.Context, key, version string, data []byte) (string, error) {
	s.mu.Lock()
	fail := strings.HasPrefix(key, "grants/") && time.Now().Before(s.failUntil)
	s.mu.Unlock()
	if fail {
		return "", errors.New("bucket unavailable")
	}
	return s.Store.PutIfMatch(ctx, key, version, data)
}

func newOwnerStore(t *testing.T) *countingStore {
	st, err := OpenSQLite("memory://")
	require.NoError(t, err)
	t.Cleanup(func() { st.Close() })
	return &countingStore{Store: st}
}

func slowExchanger(delay time.Duration, calls *atomic.Int32) TokenExchanger {
	return funcExchanger{fn: func(ctx context.Context, _ GrantKey, _ string) (*TokenExchangeResult, error) {
		calls.Add(1)
		select {
		case <-time.After(delay):
			return &TokenExchangeResult{AccessToken: "at-new", RefreshToken: "rt-new", ExpiresIn: time.Hour}, nil
		case <-ctx.Done():
			return nil, &ExchangeError{Outcome: OutcomeUnknown, Err: ctx.Err()}
		}
	}}
}

// A replica that claimed the exchange and stopped must not leave the other
// replicas waiting for ever. With the defaults, a later request must get a
// final answer: an uncertain grant, not one more temporary failure.
func TestOwnerLimits_CrashedOwnerEnds(t *testing.T) {
	t.Parallel()
	st := newOwnerStore(t)
	key := GrantKey{ViewerID: "u", Upstream: "https://idp", AuthzContext: "s"}
	var calls atomic.Int32
	owner := NewGrantOwner("pod-b", st, slowExchanger(0, &calls))
	require.NoError(t, owner.Seed(t.Context(), key, "at-old", "rt-old", time.Now().Add(-time.Minute)))
	_, err := st.PutIfNoneMatch(t.Context(), splitAttemptKey(key.ID(), 1, 0), []byte(`{"attempt_id":"dead","owner":"pod-a"}`))
	require.NoError(t, err)

	start := time.Now()
	var errs []error
	for time.Since(start) < 2*time.Minute {
		_, err := owner.GetFreshToken(t.Context(), key)
		errs = append(errs, err)
		if !errors.Is(err, ErrTransientRefresh) {
			break
		}
	}
	t.Logf("%d requests in %s, last error: %v", len(errs), time.Since(start).Round(time.Second), errs[len(errs)-1])
	assert.NotErrorIs(t, errs[len(errs)-1], ErrTransientRefresh, "still temporary after 2 minutes")
	assert.Zero(t, calls.Load(), "the refresh token of the stopped owner must not be sent again")
}

// The provider answers after 29 s, and then the bucket is unavailable for 20 s.
// The new token must be saved when the bucket returns.
func TestOwnerLimits_SlowAnswerThenBucketOutage(t *testing.T) {
	t.Parallel()
	st := newOwnerStore(t)
	key := GrantKey{ViewerID: "u", Upstream: "https://idp", AuthzContext: "s"}
	var calls atomic.Int32
	owner := NewGrantOwner("pod-a", st, slowExchanger(29*time.Second, &calls))
	require.NoError(t, owner.Seed(t.Context(), key, "at-old", "rt-old", time.Now().Add(-time.Minute)))
	go func() {
		time.Sleep(28 * time.Second)
		st.mu.Lock()
		st.failUntil = time.Now().Add(22 * time.Second)
		st.mu.Unlock()
	}()
	rec, err := owner.GetFreshToken(t.Context(), key)
	t.Logf("first request: %v", err)
	assert.NoError(t, err)
	assert.Equal(t, "rt-new", rec.RefreshToken)
	saved, _, err := owner.loadGrant(t.Context(), key.ID())
	require.NoError(t, err)
	assert.Equal(t, "rt-new", saved.RefreshToken, "the new refresh token is lost")
	assert.Equal(t, int32(1), calls.Load())
}

// A replica that waits for another replica's 20 s exchange reads the grant.
func TestOwnerLimits_WaitingReads(t *testing.T) {
	t.Parallel()
	st := newOwnerStore(t)
	key := GrantKey{ViewerID: "u", Upstream: "https://idp", AuthzContext: "s"}
	var calls atomic.Int32
	a := NewGrantOwner("pod-a", st, slowExchanger(20*time.Second, &calls))
	b := NewGrantOwner("pod-b", st, slowExchanger(20*time.Second, &calls))
	require.NoError(t, a.Seed(t.Context(), key, "at-old", "rt-old", time.Now().Add(-time.Minute)))
	done := make(chan error, 1)
	go func() { _, err := a.GetFreshToken(t.Context(), key); done <- err }()
	time.Sleep(500 * time.Millisecond)
	before := st.reads.Load()
	_, err := b.GetFreshToken(t.Context(), key)
	require.NoError(t, err)
	require.NoError(t, <-done)
	reads := st.reads.Load() - before
	t.Logf("grant reads by the waiting replica in about 20 s: %d", reads)
	assert.Less(t, reads, int64(200), "bucket reads for one waiting request")
	assert.Equal(t, int32(1), calls.Load())
}
