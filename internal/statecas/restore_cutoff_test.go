package statecas

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/device"
	"github.com/pomerium/pomerium/pkg/grpc/user"
)

func TestRestoreCutoff_AllRequirements(t *testing.T) {
	ctx := t.Context()

	t.Run("sqlite_restore_disables_sa_and_devices_and_refuses_pre_restore_grants", func(t *testing.T) {
		dir := t.TempDir()
		ring, err := NewKeyRing("k1", cryptutil.NewKey(), nil)
		require.NoError(t, err)

		raw, err := OpenSQLite("file://" + filepath.Join(dir, "src"))
		require.NoError(t, err)
		enc := WrapEncrypted(raw, ring)

		rev := NewShardedRevocationList(enc, 1, time.Second, 30*time.Second, true)
		require.NoError(t, rev.Bootstrap(ctx))
		require.NoError(t, WriteDeploymentComplete(ctx, enc, DeploymentState{
			Epoch:            rev.Epoch(),
			RevocationShards: 1,
			PrimaryKeyID:     ring.primaryID,
			Completed:        true,
		}))

		saStore := &ServiceAccountStore{Store: enc, Now: time.Now}
		require.NoError(t, saStore.Issue(ctx, &user.ServiceAccount{Id: "sa-active", UserId: "ops"}))
		require.NoError(t, saStore.Issue(ctx, &user.ServiceAccount{Id: "sa-revoked-before", UserId: "ops"}))
		require.NoError(t, saStore.Revoke(ctx, "sa-revoked-before"))

		devStore := NewDeviceStore(enc, rev)
		require.NoError(t, devStore.PutDeviceEnrollment(ctx, &device.Enrollment{Id: "enr-1", ApprovedBy: "admin"}))

		grantKey := GrantKey{ViewerID: "alice", Upstream: "https://idp.example", AuthzContext: "s1"}
		owner := NewGrantOwner("r1", enc, nil)
		owner.Revocations = rev
		require.NoError(t, owner.Seed(ctx, grantKey, "at-pre", "rt-pre", time.Now().Add(time.Hour)))

		backupPath := filepath.Join(dir, "backup.enc")
		require.NoError(t, raw.EncryptedBackup(ctx, backupPath, ring))
		require.NoError(t, raw.Close())

		// Restore with default safe options: global cutoff + SAs & devices disabled.
		restoredRaw, res, err := RestoreEncryptedBackupWithOptions(ctx, backupPath, filepath.Join(dir, "restored"), ring, RestoreOptions{})
		require.NoError(t, err)
		defer restoredRaw.Close()

		assert.Equal(t, []string{"sa-active"}, res.DisabledServiceAccountIDs)
		assert.Equal(t, []string{"enr-1"}, res.DisabledDeviceEnrollmentIDs)
		assert.Contains(t, res.Warning, "must be applied again")

		restoredEnc := WrapEncrypted(restoredRaw, ring)
		rev2 := NewShardedRevocationList(restoredEnc, 1, time.Second, 30*time.Second, true)
		_, err = rev2.SyncOnce(ctx)
		require.NoError(t, err)

		// Startup check passes after completed restore cutoff.
		_, err = VerifyDeploymentReadyWithRevocations(ctx, restoredEnc, rev2)
		require.NoError(t, err)

		// Pre-restore provider grant is refused.
		owner2 := NewGrantOwner("r2", restoredEnc, nil)
		owner2.Revocations = rev2
		_, err = owner2.GetFreshToken(ctx, grantKey)
		require.ErrorIs(t, err, ErrReauthRequired)

		// Restored SA is disabled until operator enables it; revoked SA cannot be re-enabled.
		saStore2 := &ServiceAccountStore{Store: restoredEnc, Now: time.Now}
		_, _, err = saStore2.Get(ctx, "sa-active")
		require.ErrorIs(t, err, ErrSessionRevoked)
		require.ErrorIs(t, saStore2.Enable(ctx, "sa-revoked-before"), ErrSessionRevoked)
		require.NoError(t, saStore2.Enable(ctx, "sa-active"))
		gotSA, _, err := saStore2.Get(ctx, "sa-active")
		require.NoError(t, err)
		assert.Equal(t, "sa-active", gotSA.GetId())

		// Restored device approval is cleared until operator approves it again.
		devStore2 := NewDeviceStore(restoredEnc, rev2)
		enr, err := devStore2.GetDeviceEnrollment(ctx, "enr-1")
		require.NoError(t, err)
		assert.Empty(t, enr.GetApprovedBy(), "restored device approval must be off by default")
		_, err = devStore2.ApproveDeviceEnrollment(ctx, "enr-1", "admin-recheck")
		require.NoError(t, err)
		enr, err = devStore2.GetDeviceEnrollment(ctx, "enr-1")
		require.NoError(t, err)
		assert.Equal(t, "admin-recheck", enr.GetApprovedBy())

		// Explicit opt-in flag keeps SAs & devices enabled while still applying the global user cutoff.
		keptRaw, keptRes, err := RestoreEncryptedBackupWithOptions(ctx, backupPath, filepath.Join(dir, "restored-keep"), ring, RestoreOptions{
			KeepServiceAccountsAndDevices: true,
		})
		require.NoError(t, err)
		defer keptRaw.Close()
		assert.True(t, keptRes.KeptServiceAccountsDevices)
		assert.Empty(t, keptRes.DisabledServiceAccountIDs)
		assert.Empty(t, keptRes.DisabledDeviceEnrollmentIDs)

		keptEnc := WrapEncrypted(keptRaw, ring)
		revKeep := NewShardedRevocationList(keptEnc, 1, time.Second, 30*time.Second, true)
		_, err = revKeep.SyncOnce(ctx)
		require.NoError(t, err)
		// Global cutoff still refuses pre-restore user sessions!
		require.ErrorIs(t, revKeep.Check("s-old", "alice", "", "", res.RestoreCutoff.Add(-time.Second)), ErrSessionRevoked)
		// Service account and device approval stayed enabled.
		_, _, err = (&ServiceAccountStore{Store: keptEnc, Now: time.Now}).Get(ctx, "sa-active")
		require.NoError(t, err)
		enrKeep, err := NewDeviceStore(keptEnc, revKeep).GetDeviceEnrollment(ctx, "enr-1")
		require.NoError(t, err)
		assert.Equal(t, "admin", enrKeep.GetApprovedBy())
	})

	t.Run("core_refuses_startup_when_step1_did_not_complete", func(t *testing.T) {
		base, err := OpenSQLite("memory://")
		require.NoError(t, err)
		defer base.Close()

		rev := NewShardedRevocationList(base, 2, time.Second, 30*time.Second, true)
		require.NoError(t, rev.Bootstrap(ctx))
		require.NoError(t, WriteDeploymentComplete(ctx, base, DeploymentState{
			Epoch:            rev.Epoch(),
			RevocationShards: 2,
			Completed:        true,
		}))

		// Inject a failure during step 1 (writing global cutoff to shard-01).
		failShard1 := &failWriteOnKeyStore{Store: base, failPrefix: "revocations/shard-01.json"}
		_, err = ApplyRestoreCutoff(ctx, failShard1, 2, RestoreOptions{})
		require.Error(t, err, "ApplyRestoreCutoff must fail when shard-01 write fails")

		// Core startup verification MUST refuse to start on the incomplete restored store!
		revCheck := NewShardedRevocationList(base, 2, time.Second, 30*time.Second, true)
		_, err = revCheck.SyncOnce(ctx)
		require.NoError(t, err)
		_, err = VerifyDeploymentReadyWithRevocations(ctx, base, revCheck)
		require.ErrorIs(t, err, ErrDeploymentIncomplete)
		assert.Contains(t, err.Error(), "restore_in_progress=true")

		// Completing restore-cutoff on healthy store clears restore_in_progress and allows startup.
		res, err := ApplyRestoreCutoff(ctx, base, 2, RestoreOptions{})
		require.NoError(t, err)
		assert.Equal(t, 2, res.Shards)
		_, err = revCheck.SyncOnce(ctx)
		require.NoError(t, err)
		_, err = VerifyDeploymentReadyWithRevocations(ctx, base, revCheck)
		require.NoError(t, err)
		// Pre-restore sessions refused across both shards; post-restore session allowed!
		require.ErrorIs(t, revCheck.Check("s-old", "alice", "", "", res.RestoreCutoff.Add(-time.Second)), ErrSessionRevoked)
		require.NoError(t, revCheck.Check("s-new", "alice", "", "", res.RestoreCutoff.Add(time.Second)))
	})
}

type failWriteOnKeyStore struct {
	Store
	failPrefix string
}

func (f *failWriteOnKeyStore) PutIfMatch(ctx context.Context, key, expectedVersion string, data []byte) (string, error) {
	if key == f.failPrefix {
		return "", errors.New("injected bucket failure during step 1")
	}
	return f.Store.PutIfMatch(ctx, key, expectedVersion, data)
}
