package statecas

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type holdFirstCRLRead struct {
	Store
	held   atomic.Bool
	read   chan struct{}
	resume chan struct{}
}

func (h *holdFirstCRLRead) Get(ctx context.Context, key string) (*Object, error) {
	value, err := h.Store.Get(ctx, key)
	if err == nil && key == DefaultCRLKey && h.held.CompareAndSwap(false, true) {
		close(h.read)
		select {
		case <-h.resume:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return value, err
}

func TestRevocationDelayedPoll(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	db, err := OpenSQLite("memory://")
	require.NoError(t, err)
	defer db.Close()
	writer := NewRevocationList(db, time.Second, time.Minute, true)
	require.NoError(t, writer.Bootstrap(t.Context()))
	require.NoError(t, writer.RevokeSession(ctx, "first", "logout", time.Hour))
	h := &holdFirstCRLRead{Store: db, read: make(chan struct{}), resume: make(chan struct{})}
	release := sync.OnceFunc(func() { close(h.resume) })
	defer release()
	reader := NewRevocationList(h, time.Second, time.Minute, true)

	done := make(chan error, 1)
	go func() { _, err := reader.SyncOnce(ctx); done <- err }()
	select {
	case <-h.read:
	case <-ctx.Done():
		t.Fatal("poll never read the first revision")
	}
	require.NoError(t, reader.RevokeSession(ctx, "second", "logout", time.Hour))
	require.ErrorIs(t, reader.Check("second", "", "", "", time.Now()), ErrSessionRevoked)
	release()
	require.NoError(t, <-done)
	require.ErrorIs(t, reader.Check("second", "", "", "", time.Now()), ErrSessionRevoked, "late poll lost a committed revocation")
}

func TestRevocationMissingAfterInitialization(t *testing.T) {
	ctx := t.Context()
	db, err := OpenSQLite("memory://")
	require.NoError(t, err)
	defer db.Close()
	writer := NewRevocationList(db, time.Second, time.Minute, true)
	require.NoError(t, writer.Bootstrap(t.Context()))
	require.NoError(t, writer.RevokeSession(ctx, "first", "logout", time.Hour))
	doc, err := db.Get(ctx, writer.Key)
	require.NoError(t, err)
	require.NoError(t, db.DeleteIfMatch(ctx, writer.Key, doc.Version))

	_, err = writer.SyncOnce(ctx)
	require.ErrorIs(t, err, ErrNotFound)
	require.False(t, writer.Ready(), "a missing mandatory CRL must block warm replicas immediately")
	require.Error(t, writer.RevokeSession(ctx, "second", "logout", time.Hour))
	cold := NewRevocationList(db, time.Second, time.Minute, true)
	_, _ = cold.SyncOnce(ctx)
	require.False(t, cold.Ready(), "missing denial set reported ready")
	require.Error(t, cold.Check("first", "", "", "", time.Now()))
}
