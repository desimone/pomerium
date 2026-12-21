package statecas

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCASLease_ExclusiveOwnershipAndTakeover(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	st, err := OpenSQLite("memory://")
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	var activeHolders atomic.Int32
	var maxConcurrent atomic.Int32
	holderReady := make(chan string, 3)

	// Start 3 competing replicas racing for one exclusive hostname lease.
	cancels := make([]context.CancelFunc, 3)
	var wg sync.WaitGroup
	for i := range 3 {
		rctx, rcancel := context.WithCancel(ctx)
		cancels[i] = rcancel
		holderID := "replica-" + string(rune('A'+i))
		lease := &CASLease{
			Store:         st,
			Name:          "tslistener/app.ts.net",
			HolderID:      holderID,
			TTL:           400 * time.Millisecond,
			RetryInterval: 40 * time.Millisecond,
		}
		wg.Add(1)
		go func(id string, l *CASLease, c context.Context) {
			defer wg.Done()
			_ = l.Run(c, func(lctx context.Context) error {
				cur := activeHolders.Add(1)
				for {
					prev := maxConcurrent.Load()
					if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
						break
					}
				}
				select {
				case holderReady <- id:
				default:
				}
				<-lctx.Done()
				activeHolders.Add(-1)
				return lctx.Err()
			})
		}(holderID, lease, rctx)
	}

	// Exactly one replica acquires the lease first.
	var firstHolder string
	select {
	case firstHolder = <-holderReady:
	case <-time.After(3 * time.Second):
		t.Fatal("no replica acquired lease")
	}
	time.Sleep(250 * time.Millisecond)
	require.Equal(t, int32(1), maxConcurrent.Load(), "never more than 1 exclusive holder")
	require.Equal(t, int32(1), activeHolders.Load())

	// Stop the current holder -> a peer seamlessly takes over!
	firstIdx := int(firstHolder[len(firstHolder)-1] - 'A')
	cancels[firstIdx]()
	var secondHolder string
	select {
	case secondHolder = <-holderReady:
	case <-time.After(3 * time.Second):
		t.Fatal("peer replica failed to take over lease after holder stop")
	}
	require.NotEqual(t, firstHolder, secondHolder)
	require.Equal(t, int32(1), maxConcurrent.Load(), "handover must stay strictly exclusive")

	cancel()
	wg.Wait()
}
