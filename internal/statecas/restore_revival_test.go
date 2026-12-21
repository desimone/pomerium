package statecas

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/user"
)

// Access that ended after the backup must not return with the restore.
func TestRestore_KeepsLaterRevocations(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	ring, err := NewKeyRing("", cryptutil.NewKey(), nil)
	require.NoError(t, err)
	open := func(st Store) (*RevocationList, *ServiceAccountStore) {
		return NewShardedRevocationList(st, 1, time.Second, 30*time.Second, true), &ServiceAccountStore{Store: st, Now: time.Now}
	}

	st, err := OpenSQLite("file://" + filepath.Join(dir, "state"))
	require.NoError(t, err)
	rev, accounts := open(st)
	require.NoError(t, rev.Bootstrap(ctx))
	require.NoError(t, accounts.Issue(ctx, &user.ServiceAccount{Id: "sa", UserId: "ops"}))
	issued := time.Now()
	require.NoError(t, rev.Check("signed-out", "alice", "", "", issued))

	backup := filepath.Join(dir, "backup")
	require.NoError(t, st.EncryptedBackup(ctx, backup, ring))
	require.NoError(t, rev.RevokeSession(ctx, "signed-out", "sign-out", time.Hour))
	require.NoError(t, rev.ContainUser(ctx, "bob", "administrator"))
	require.NoError(t, accounts.Revoke(ctx, "sa"))
	require.Error(t, rev.Check("signed-out", "alice", "", "", issued))
	require.Error(t, rev.Check("other", "bob", "", "", issued))
	_, _, err = accounts.Get(ctx, "sa")
	require.Error(t, err)
	require.NoError(t, st.Close())

	restored, err := RestoreEncryptedBackup(ctx, backup, filepath.Join(dir, "restored"), ring)
	require.NoError(t, err)
	defer restored.Close()
	rev, accounts = open(restored)
	_, err = rev.SyncOnce(ctx)
	require.NoError(t, err)
	assert.Error(t, rev.Check("signed-out", "alice", "", "", issued), "signed-out session")
	assert.Error(t, rev.Check("other", "bob", "", "", issued), "blocked user")
	_, _, err = accounts.Get(ctx, "sa")
	assert.Error(t, err, "revoked service account")
}
