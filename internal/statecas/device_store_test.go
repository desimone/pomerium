package statecas

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/pkg/grpc/device"
	"github.com/pomerium/webauthn"
)

func TestDeviceStore_LifecycleAndUniqueOwner(t *testing.T) {
	ctx := t.Context()
	store, err := OpenSQLite("memory://")
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	rev := NewRevocationList(store, time.Second, 5*time.Second, false)
	require.NoError(t, rev.Bootstrap(ctx))

	repA := NewDeviceStore(store, rev)
	repB := NewDeviceStore(store, rev)

	// Device type CRUD
	_, err = repA.GetDeviceType(ctx, "corp-laptop")
	require.ErrorIs(t, err, ErrNotFound)
	require.NoError(t, repA.PutDeviceType(ctx, &device.Type{Id: "corp-laptop", Name: "Corp Laptop"}))
	dt, err := repB.GetDeviceType(ctx, "corp-laptop")
	require.NoError(t, err)
	require.Equal(t, "Corp Laptop", dt.GetName())

	// Unique credential owner enforcement
	rawCredID := []byte("cred-raw-1")
	_, err = repA.GetCredential(ctx, rawCredID)
	require.ErrorIs(t, err, webauthn.ErrCredentialNotFound)
	require.NoError(t, repA.SetCredential(ctx, &webauthn.Credential{
		ID:        rawCredID,
		OwnerID:   []byte("user-alice"),
		PublicKey: []byte("pk-1"),
	}))
	gotOwner, err := repB.GetCredential(ctx, rawCredID)
	require.NoError(t, err)
	require.Equal(t, []byte("user-alice"), gotOwner.OwnerID)

	// Same owner update succeeds; different owner is rejected.
	require.NoError(t, repB.SetCredential(ctx, &webauthn.Credential{
		ID:        rawCredID,
		OwnerID:   []byte("user-alice"),
		PublicKey: []byte("pk-1"),
	}))
	err = repB.SetCredential(ctx, &webauthn.Credential{
		ID:        rawCredID,
		OwnerID:   []byte("user-bob"),
		PublicKey: []byte("pk-2"),
	})
	require.ErrorIs(t, err, ErrCredentialOwnerConflict)

	// Enrollment, credential, and user index across replicas
	require.NoError(t, repA.PutDeviceEnrollment(ctx, &device.Enrollment{
		Id:           "enr-1",
		TypeId:       "any",
		UserId:       "user-alice",
		CredentialId: "cred-1",
	}))
	require.NoError(t, repA.PutDeviceCredential(ctx, &device.Credential{
		Id:           "cred-1",
		TypeId:       "any",
		EnrollmentId: "enr-1",
		UserId:       "user-alice",
		Specifier: &device.Credential_Webauthn{
			Webauthn: &device.Credential_WebAuthn{Id: rawCredID},
		},
	}))
	require.NoError(t, repA.AddUserDeviceCredentialID(ctx, "user-alice", "cred-1"))
	require.NoError(t, repB.AddUserDeviceCredentialID(ctx, "user-alice", "cred-2"))

	ids, err := repA.GetUserDeviceCredentialIDs(ctx, "user-alice")
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"cred-1", "cred-2"}, ids)

	credB, err := repB.GetDeviceCredential(ctx, "cred-1")
	require.NoError(t, err)
	require.Equal(t, "enr-1", credB.GetEnrollmentId())

	enrB, err := repB.GetDeviceEnrollment(ctx, "enr-1")
	require.NoError(t, err)
	require.Equal(t, "cred-1", enrB.GetCredentialId())

	// Deletion removes credential, owner record, enrollment, and user index entry.
	deletedCred, err := repA.DeleteDeviceCredential(ctx, "cred-1")
	require.NoError(t, err)
	require.Equal(t, "cred-1", deletedCred.GetId())
	_, err = repA.GetDeviceCredential(ctx, "cred-1")
	require.ErrorIs(t, err, ErrNotFound)
	_, err = repA.GetCredential(ctx, rawCredID)
	require.ErrorIs(t, err, webauthn.ErrCredentialNotFound)

	_, err = repA.DeleteDeviceEnrollment(ctx, "enr-1")
	require.NoError(t, err)
	_, err = repA.GetDeviceEnrollment(ctx, "enr-1")
	require.ErrorIs(t, err, ErrNotFound)

	require.NoError(t, repA.RemoveUserDeviceCredentialID(ctx, "user-alice", "cred-1"))
	ids, err = repB.GetUserDeviceCredentialIDs(ctx, "user-alice")
	require.NoError(t, err)
	require.Equal(t, []string{"cred-2"}, ids)
}

func TestDeviceStore_TypesApproveRevokeAndConcurrentOwner(t *testing.T) {
	ctx := t.Context()
	store, err := OpenSQLite("memory://")
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	rev := NewRevocationList(store, time.Second, 5*time.Second, false)
	require.NoError(t, rev.Bootstrap(ctx))

	ds := NewDeviceStore(store, rev)
	require.NoError(t, ds.PutDeviceType(ctx, &device.Type{Id: "corp-key", Name: "Corp Key"}))
	require.NoError(t, ds.PutDeviceType(ctx, &device.Type{Id: "lab-key", Name: "Lab Key"}))
	types, err := ds.ListDeviceTypes(ctx)
	require.NoError(t, err)
	require.Len(t, types, 2)
	require.NoError(t, ds.DeleteDeviceType(ctx, "lab-key"))
	types, err = ds.ListDeviceTypes(ctx)
	require.NoError(t, err)
	require.Len(t, types, 1)
	require.Equal(t, "corp-key", types[0].GetId())

	// Concurrent distinct users racing for the same raw WebAuthn credential ID:
	// exactly one user wins; the loser gets ErrCredentialOwnerConflict.
	rawID := []byte("shared-hw-key-01")
	results := make(chan error, 2)
	for _, owner := range []string{"user-a", "user-b"} {
		go func(u string) {
			results <- ds.SetCredential(ctx, &webauthn.Credential{
				ID:        rawID,
				OwnerID:   []byte(u),
				PublicKey: []byte("pk-" + u),
			})
		}(owner)
	}
	err1, err2 := <-results, <-results
	if err1 == nil {
		require.ErrorIs(t, err2, ErrCredentialOwnerConflict)
	} else {
		require.NoError(t, err2)
		require.ErrorIs(t, err1, ErrCredentialOwnerConflict)
	}

	// Approve then revoke: RevokeDeviceCredential removes credential & enrollment
	// while keeping OwnerCredentialRecord intact against cross-user hijack.
	require.NoError(t, ds.PutDeviceEnrollment(ctx, &device.Enrollment{
		Id:           "enr-approve",
		TypeId:       "corp-key",
		UserId:       "user-a",
		CredentialId: "cred-approve",
	}))
	require.NoError(t, ds.PutDeviceCredential(ctx, &device.Credential{
		Id:           "cred-approve",
		TypeId:       "corp-key",
		EnrollmentId: "enr-approve",
		UserId:       "user-a",
		Specifier: &device.Credential_Webauthn{
			Webauthn: &device.Credential_WebAuthn{Id: rawID},
		},
	}))
	require.NoError(t, ds.AddUserDeviceCredentialID(ctx, "user-a", "cred-approve"))

	approved, err := ds.ApproveDeviceEnrollment(ctx, "enr-approve", "admin-1")
	require.NoError(t, err)
	require.Equal(t, "admin-1", approved.GetApprovedBy())

	require.NoError(t, ds.RevokeDeviceCredential(ctx, "user-a", "cred-approve"))
	_, err = ds.GetDeviceCredential(ctx, "cred-approve")
	require.ErrorIs(t, err, ErrNotFound)
	_, err = ds.GetDeviceEnrollment(ctx, "enr-approve")
	require.ErrorIs(t, err, ErrNotFound)
	ids, err := ds.GetUserDeviceCredentialIDs(ctx, "user-a")
	require.NoError(t, err)
	require.Empty(t, ids)
	// Owner record still exists, blocking a third user from claiming rawID.
	err = ds.SetCredential(ctx, &webauthn.Credential{
		ID:        rawID,
		OwnerID:   []byte("user-c"),
		PublicKey: []byte("pk-c"),
	})
	require.ErrorIs(t, err, ErrCredentialOwnerConflict)
}
