package statecas

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/pkg/grpc/session"
)

func TestSSHBindingStore_PutGetRevokeAndIdentity(t *testing.T) {
	ctx := context.Background()
	st, err := OpenSQLite("memory://")
	require.NoError(t, err)
	defer st.Close()

	now := time.Now().UTC()
	bs := &SSHBindingStore{Store: st, Now: func() time.Time { return now }}

	sb := &session.SessionBinding{
		SessionId: "sess-1",
		UserId:    "alice",
		Protocol:  session.ProtocolSSH,
		ExpiresAt: timestamppb.New(now.Add(10 * time.Minute)),
	}
	require.NoError(t, bs.PutSessionBinding(ctx, "key-1", sb))

	got, err := bs.GetSessionBinding(ctx, "key-1")
	require.NoError(t, err)
	require.Equal(t, "sess-1", got.GetSessionId())

	ib := &session.IdentityBinding{
		Protocol: session.ProtocolSSH,
		UserId:   "alice",
		IdpId:    "idp-1",
	}
	require.NoError(t, bs.PutIdentityBinding(ctx, "key-1", ib))
	gotIB, err := bs.GetIdentityBinding(ctx, "key-1")
	require.NoError(t, err)
	require.Equal(t, "alice", gotIB.GetUserId())

	require.NoError(t, bs.RevokeSessionBinding(ctx, "key-1"))
	_, err = bs.GetSessionBinding(ctx, "key-1")
	require.ErrorIs(t, err, ErrSessionRevoked)
}
