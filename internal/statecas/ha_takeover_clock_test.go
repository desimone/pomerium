package statecas

import (
	"context"
	"encoding/json"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// A remote read or conditional write takes 125ms. This includes the losing
// claim and verification before the follower knows another process owns it.
type delayedAttemptStore struct{ Store }

func (s delayedAttemptStore) Get(ctx context.Context, k string) (*Object, error) {
	time.Sleep(125 * time.Millisecond)
	return s.Store.Get(ctx, k)
}
func (s delayedAttemptStore) PutIfNoneMatch(ctx context.Context, k string, b []byte) (string, error) {
	time.Sleep(125 * time.Millisecond)
	return s.Store.PutIfNoneMatch(ctx, k, b)
}
func TestTakeoverWithBucketLatency(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		db, err := OpenSQLite("memory://")
		require.NoError(t, err)
		defer db.Close()
		key := BrowserGrantKey("test", "provider", "test")
		raw, err := json.Marshal(AttemptState{AttemptID: "owned", Owner: "stopped", Gen: 1, StartedAt: time.Now(), ExpiresAt: time.Now().Add(30 * time.Second)})
		require.NoError(t, err)
		_, err = db.PutIfNoneMatch(ctx, splitAttemptKey(key.ID(), 1, 0), raw)
		require.NoError(t, err)
		idp := newStrictFakeIDP()
		peer := NewGrantOwner("peer", delayedAttemptStore{db}, idp)
		now := time.Now()
		_, outcome := peer.RefreshSession(ctx, GrantRecord{Key: key, RefreshToken: "rt", IssuedAt: now, RecordExpiresAt: now.Add(time.Hour)})
		rec, readErr := peer.Get(ctx, key)
		t.Logf("time=%s outcome=%v persisted_status=%s read_err=%v exchanges=%d", time.Since(now), outcome, rec.Status, readErr, idp.wireCalls.Load())
		require.ErrorIs(t, outcome, ErrGrantUncertain)
		require.NoError(t, readErr)
		require.Equal(t, GrantUncertain, rec.Status)
		require.Empty(t, rec.RefreshToken)
		require.Zero(t, idp.wireCalls.Load())
	})
}
