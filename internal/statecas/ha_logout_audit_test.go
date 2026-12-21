package statecas

import (
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
)

func TestBrowserGrantLogout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		db, err := OpenSQLite("memory://")
		require.NoError(t, err)
		defer db.Close()
		store := newRateLimitedObjectStore(db, time.Second)
		local := NewRevocationList(store, 5*time.Second, 30*time.Second, true)
		require.NoError(t, local.Bootstrap(ctx))
		sessions, err := NewSessionCache(ctx, local)
		require.NoError(t, err)
		peer := NewRevocationList(store, 5*time.Second, 30*time.Second, true)
		_, err = peer.SyncOnce(ctx)
		require.NoError(t, err)
		reader := NewGrantOwner("peer", store, nil)
		reader.Revocations = peer
		var handles []*session.Handle
		var grants []GrantKey
		until := time.Now().Add(time.Hour)
		for i := range 3 {
			h := session.NewHandle("provider")
			h.UserId = fmt.Sprint(i)
			s := session.Create(h.IdentityProviderId, h.Id, h.UserId, time.Now(), time.Hour)
			require.NoError(t, sessions.Save(ctx, h, &SessionView{Session: s, User: &user.User{Id: h.UserId}}))
			key := BrowserGrantKey(h.UserId, h.IdentityProviderId, h.Id)
			require.NoError(t, reader.SeedWithMetadata(ctx, key, "at", "rt", until, until, GrantMetadata{SessionID: h.Id}))
			_, err = reader.GetFreshToken(ctx, key)
			require.NoError(t, err)
			handles = append(handles, h)
			grants = append(grants, key)
		}
		// Separate session creation from logout under the per-object limit.
		time.Sleep(2 * time.Second)
		for _, h := range handles {
			_, err = sessions.Revoke(ctx, h)
			require.NoError(t, err)
			_, err = sessions.Get(ctx, h)
			require.ErrorIs(t, err, ErrSessionRevoked)
		}
		_, err = peer.SyncOnce(ctx)
		require.NoError(t, err)
		time.Sleep(30 * time.Second)
		_, err = peer.SyncOnce(ctx)
		require.NoError(t, err)
		require.Equal(t, uint64(1), peer.Status().Revision, "individual browser sign-outs must not update the shared list")
		for _, k := range grants {
			_, err = reader.GetFreshToken(ctx, k)
			require.ErrorIs(t, err, ErrReauthRequired)
			_, err = reader.SeedOrExtend(ctx, k, "at", "rt", until, until, time.Now(), GrantMetadata{}, nil)
			require.ErrorIs(t, err, ErrReauthRequired)
		}
		require.Zero(t, store.rev429.Load())
	})
}
