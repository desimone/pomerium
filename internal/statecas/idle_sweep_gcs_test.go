package statecas

import (
	"context"
	"encoding/json"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// Model a GCS page of 30 slots left by three replicas, including one
// concurrently replaced between listing the page and deleting that version.
type idleSweepBucket struct {
	Store
	slots   []ListEntry
	reads   atomic.Int32
	deleted atomic.Int32
}

func (b *idleSweepBucket) List(context.Context, string, string, int) ([]ListEntry, error) {
	time.Sleep(125 * time.Millisecond)
	return b.slots, nil
}
func (b *idleSweepBucket) Get(_ context.Context, k string) (*Object, error) {
	b.reads.Add(1)
	time.Sleep(125 * time.Millisecond)
	at := b.slots[0].LastModified
	raw, _ := json.Marshal(idleActivityDocument{AccessedAt: at, RecordExpiresAt: at.Add(5 * time.Second)})
	return &Object{Key: k, Version: "gen:42", Data: raw}, nil
}
func (b *idleSweepBucket) DeleteIfMatch(_ context.Context, k, version string) error {
	time.Sleep(125 * time.Millisecond)
	if version != "gen:42" {
		return fmt.Errorf("unexpected generation %q", version)
	}
	if k == b.slots[0].Key {
		return ErrConflict
	}
	b.deleted.Add(1)
	return nil
}
func TestIdleSweepBucketLatency(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		last := time.Now()
		b := &idleSweepBucket{}
		c := &SessionCache{store: b, epoch: "x", strictIdleTimeout: 5 * time.Second}
		for i := range 30 {
			b.slots = append(b.slots, ListEntry{Key: fmt.Sprintf("idle/x/session/slot-%02d.enc", i), Version: "gen:42", LastModified: last})
		}
		sweep := func() int {
			n, err := c.SweepExpiredIdle(t.Context(), time.Now(), 1200*time.Millisecond)
			require.NoError(t, err)
			return n
		}
		time.Sleep(5 * time.Second)
		require.Zero(t, sweep(), "at the exact idle boundary the markers are still active")
		time.Sleep(875 * time.Millisecond)
		require.Zero(t, sweep(), "do not delete activity within one second of the deadline")
		time.Sleep(1500 * time.Millisecond)
		removed := sweep()
		t.Logf("elapsed since last activity=%s, deleted=%d, reads=%d", time.Since(last), removed, b.reads.Load())
		require.Equal(t, 29, removed)
		require.Equal(t, int32(29), b.deleted.Load())
		require.LessOrEqual(t, time.Since(last), 10*time.Second)
		require.Zero(t, b.reads.Load())
	})
}
