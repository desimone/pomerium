package statecas

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/pkg/grpc/user"
)

func TestServiceAccountStore_IssueRotateRevokeExpiry(t *testing.T) {
	ctx := context.Background()
	st, err := OpenSQLite("memory://")
	require.NoError(t, err)
	defer st.Close()
	now := time.Now().UTC()
	saStore := &ServiceAccountStore{Store: st, Now: func() time.Time { return now }}

	sa1 := &user.ServiceAccount{
		Id:        "sa-1",
		UserId:    "ops@example.com",
		IssuedAt:  timestamppb.New(now),
		ExpiresAt: timestamppb.New(now.Add(10 * time.Minute)),
	}
	require.NoError(t, saStore.Issue(ctx, sa1))
	require.ErrorIs(t, saStore.Issue(ctx, sa1), ErrConflict)

	got, _, err := saStore.Get(ctx, "sa-1")
	require.NoError(t, err)
	require.Equal(t, "ops@example.com", got.GetUserId())

	sa2 := &user.ServiceAccount{
		Id:        "sa-2",
		UserId:    "ops@example.com",
		IssuedAt:  timestamppb.New(now),
		ExpiresAt: timestamppb.New(now.Add(20 * time.Minute)),
	}
	require.NoError(t, saStore.Rotate(ctx, "sa-1", sa2))

	_, _, err = saStore.Get(ctx, "sa-1")
	require.ErrorIs(t, err, ErrSessionRevoked)
	// Terminal tombstone prevents re-issuing the same ID.
	require.ErrorIs(t, saStore.Issue(ctx, sa1), ErrConflict)

	list, err := saStore.List(ctx)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Equal(t, "sa-2", list[0].GetId())

	// Expiry rejects Get and omits from List.
	now = now.Add(25 * time.Minute)
	_, _, err = saStore.Get(ctx, "sa-2")
	require.True(t, errors.Is(err, ErrSessionRevoked))
	list, err = saStore.List(ctx)
	require.NoError(t, err)
	require.Empty(t, list)
}
