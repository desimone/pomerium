package code

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/grpc/session"
)

type listCountingStore struct {
	statecas.Store
	lists atomic.Int64
	gets  atomic.Int64
}

func (s *listCountingStore) Get(ctx context.Context, key string) (*statecas.Object, error) {
	s.gets.Add(1)
	return s.Store.Get(ctx, key)
}

func (s *listCountingStore) List(ctx context.Context, prefix, startAfter string, limit int) ([]statecas.ListEntry, error) {
	s.lists.Add(1)
	return s.Store.List(ctx, prefix, startAfter, limit)
}

func TestStateCASIssuer_RevokeSessionBindingBySession_ZeroLists(t *testing.T) {
	ctx := t.Context()
	raw, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	defer raw.Close()

	cs := &listCountingStore{Store: raw}
	issuer := NewStateCASIssuer(ctx, cs)
	bindings := &statecas.SSHBindingStore{Store: cs}
	now := time.Now().UTC()

	// Seed 50 unrelated SSH bindings for other sessions.
	for i := range 50 {
		require.NoError(t, bindings.PutSessionBinding(ctx, fmt.Sprintf("other-key-%02d", i), &session.SessionBinding{
			SessionId: fmt.Sprintf("other-sess-%02d", i),
			UserId:    "other-user",
			Protocol:  session.ProtocolSSH,
			ExpiresAt: timestamppb.New(now.Add(time.Hour)),
		}))
	}
	// Seed 2 SSH bindings for target session.
	for _, k := range []string{"target-key-1", "target-key-2"} {
		require.NoError(t, bindings.PutSessionBinding(ctx, k, &session.SessionBinding{
			SessionId: "target-sess",
			UserId:    "alice",
			Protocol:  session.ProtocolSSH,
			ExpiresAt: timestamppb.New(now.Add(time.Hour)),
		}))
	}

	// 1. Browser-only session logout must perform zero LIST calls and O(1) GET.
	cs.lists.Store(0)
	cs.gets.Store(0)
	_, err = issuer.RevokeSessionBindingBySession(ctx, "browser-only-sess")
	require.NoError(t, err)
	assert.Equal(t, int64(0), cs.lists.Load(), "browser-only session logout must perform zero LIST calls")
	assert.LessOrEqual(t, cs.gets.Load(), int64(1), "browser-only session logout must be O(1) independent of other SSH bindings")

	// 2. SSH-bound session logout must revoke only its own bindings with zero LIST calls and O(k) GETs.
	cs.lists.Store(0)
	cs.gets.Store(0)
	_, err = issuer.RevokeSessionBindingBySession(ctx, "target-sess")
	require.NoError(t, err)
	assert.Equal(t, int64(0), cs.lists.Load(), "SSH-bound session logout must perform zero LIST calls")
	assert.LessOrEqual(t, cs.gets.Load(), int64(10), "SSH-bound session logout must not read unrelated bindings")

	for _, k := range []string{"target-key-1", "target-key-2"} {
		_, gerr := bindings.GetSessionBinding(ctx, k)
		assert.ErrorIs(t, gerr, statecas.ErrSessionRevoked, "binding %s must be revoked", k)
	}
	for i := range 50 {
		sb, gerr := bindings.GetSessionBinding(ctx, fmt.Sprintf("other-key-%02d", i))
		require.NoError(t, gerr)
		assert.Equal(t, fmt.Sprintf("other-sess-%02d", i), sb.GetSessionId())
	}
}
