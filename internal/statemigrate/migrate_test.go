package statemigrate

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/pomerium/pomerium/internal/mcp"
	oauth21proto "github.com/pomerium/pomerium/internal/oauth21/gen"
	rfc7591v1 "github.com/pomerium/pomerium/internal/rfc7591"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/encoding/base58"
	configpb "github.com/pomerium/pomerium/pkg/grpc/config"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/device"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/protoutil"
	"github.com/pomerium/pomerium/pkg/storage"
)

func seedPopulatedLegacyBackend(t *testing.T, ctx context.Context, legacy storage.Backend) {
	t.Helper()
	now := time.Now().UTC()
	future := timestamppb.New(now.Add(24 * time.Hour))
	past := timestamppb.New(now.Add(-1 * time.Hour))
	issued := timestamppb.New(now.Add(-5 * time.Minute))

	u1 := &user.User{Id: "u1", Email: "alice@example.com", Name: "Alice"}
	u2 := &user.User{Id: "u2", Email: "bob@example.com", Name: "Bob"}
	s1 := &session.Session{Id: "sess-active-1", UserId: "u1", IssuedAt: issued, ExpiresAt: future}
	s2 := &session.Session{Id: "sess-signout-2", UserId: "u2", IssuedAt: issued, ExpiresAt: future}
	s3 := &session.Session{Id: "sess-deleted-3", UserId: "u1", IssuedAt: issued, ExpiresAt: future}

	sa1 := &user.ServiceAccount{Id: "sa-active-1", UserId: "u1", IssuedAt: issued, ExpiresAt: future}
	sa2 := &user.ServiceAccount{Id: "sa-revoke-2", UserId: "u2", IssuedAt: issued, ExpiresAt: future}
	sa3 := &user.ServiceAccount{Id: "sa-expired-3", UserId: "u1", IssuedAt: issued, ExpiresAt: past}

	rt1 := &oauth21proto.MCPRefreshToken{Id: "rt-active-1", UserId: "u1", ClientId: "client-1", UpstreamRefreshToken: "up-rt-1", IssuedAt: issued, ExpiresAt: future}
	rt2 := &oauth21proto.MCPRefreshToken{Id: "rt-spend-2", UserId: "u2", ClientId: "client-1", UpstreamRefreshToken: "up-rt-2", IssuedAt: issued, ExpiresAt: future}
	rt3 := &oauth21proto.MCPRefreshToken{Id: "rt-revoked-3", UserId: "u1", ClientId: "client-1", IssuedAt: issued, ExpiresAt: future, Revoked: true}

	client1 := &rfc7591v1.ClientRegistration{ResponseMetadata: &rfc7591v1.Metadata{ClientName: protoString("MCP App")}}
	consent1 := &oauth21proto.MCPClientConsent{UserId: "u1", RouteId: "route-1", ClientId: "client-1"}
	consentWithdraw := &oauth21proto.MCPClientConsent{UserId: "u2", RouteId: "route-1", ClientId: "client-1"}

	upRot := &oauth21proto.UpstreamMCPToken{
		UserId:                    "u1",
		RouteId:                   "route-1",
		UpstreamServer:            "https://upstream-rot.example",
		AccessToken:               "at-old-1",
		RefreshToken:              "rt-old-spent-1",
		TokenType:                 "Bearer",
		IssuedAt:                  issued,
		ExpiresAt:                 future,
		ClientId:                  "up-client-1",
		AuthorizationServerIssuer: "https://as.example",
		TokenEndpoint:             "https://as.example/token",
	}
	upRevoke := &oauth21proto.UpstreamMCPToken{
		UserId:                    "u2",
		RouteId:                   "route-1",
		UpstreamServer:            "https://upstream-del.example",
		AccessToken:               "at-del-1",
		RefreshToken:              "rt-del-1",
		TokenType:                 "Bearer",
		IssuedAt:                  issued,
		ExpiresAt:                 future,
		ClientId:                  "up-client-2",
		AuthorizationServerIssuer: "https://as.example",
		TokenEndpoint:             "https://as.example/token",
	}

	dt := &device.Type{Id: "corp-key", Name: "Corporate Key"}
	enr1 := &device.Enrollment{Id: "enr-1", ApprovedBy: "admin"}
	dc1 := &device.Credential{Id: "dc-active-1", UserId: "u1", TypeId: "corp-key", EnrollmentId: "enr-1"}
	dc2 := &device.Credential{Id: "dc-revoke-2", UserId: "u2", TypeId: "corp-key", EnrollmentId: "enr-1"}
	owner1 := &device.OwnerCredentialRecord{Id: []byte("raw-cred-1"), OwnerId: []byte("u1"), PublicKey: []byte("pk1")}
	owner2 := &device.OwnerCredentialRecord{Id: []byte("raw-cred-2"), OwnerId: []byte("u2"), PublicKey: []byte("pk2")}

	ssh1 := &session.SessionBinding{SessionId: "sess-active-1", UserId: "u1", ExpiresAt: future}
	sshIDActive := &session.IdentityBinding{Protocol: "ssh", UserId: "u1"}
	sshIDDelete := &session.IdentityBinding{Protocol: "ssh", UserId: "u2"}

	cfgRec := &configpb.Config{Name: "legacy-db-config"}

	dirUser1, err := structpb.NewStruct(map[string]any{"id": "u1", "email": "alice@example.com", "group_ids": []any{"g-eng", "g-admin"}})
	require.NoError(t, err)
	dirUser2, err := structpb.NewStruct(map[string]any{"id": "u2", "email": "bob@example.com", "group_ids": []any{"g-eng"}})
	require.NoError(t, err)
	dirGroupEng, err := structpb.NewStruct(map[string]any{"id": "g-eng", "name": "Engineering"})
	require.NoError(t, err)
	dirGroupAdmin, err := structpb.NewStruct(map[string]any{"id": "g-admin", "name": "Admins"})
	require.NoError(t, err)
	customRow1, err := structpb.NewStruct(map[string]any{"id": "c1", "tier": "vip"})
	require.NoError(t, err)
	customRow2, err := structpb.NewStruct(map[string]any{"id": "c2", "tier": "internal"})
	require.NoError(t, err)

	recs := []*databroker.Record{
		{Type: protoutil.GetTypeURL(u1), Id: u1.Id, Data: protoutil.NewAny(u1)},
		{Type: protoutil.GetTypeURL(u2), Id: u2.Id, Data: protoutil.NewAny(u2)},
		{Type: protoutil.GetTypeURL(s1), Id: s1.Id, Data: protoutil.NewAny(s1)},
		{Type: protoutil.GetTypeURL(s2), Id: s2.Id, Data: protoutil.NewAny(s2)},
		{Type: protoutil.GetTypeURL(s3), Id: s3.Id, Data: protoutil.NewAny(s3)},
		{Type: protoutil.GetTypeURL(sa1), Id: sa1.Id, Data: protoutil.NewAny(sa1)},
		{Type: protoutil.GetTypeURL(sa2), Id: sa2.Id, Data: protoutil.NewAny(sa2)},
		{Type: protoutil.GetTypeURL(sa3), Id: sa3.Id, Data: protoutil.NewAny(sa3)},
		{Type: protoutil.GetTypeURL(rt1), Id: rt1.Id, Data: protoutil.NewAny(rt1)},
		{Type: protoutil.GetTypeURL(rt2), Id: rt2.Id, Data: protoutil.NewAny(rt2)},
		{Type: protoutil.GetTypeURL(rt3), Id: rt3.Id, Data: protoutil.NewAny(rt3)},
		{Type: protoutil.GetTypeURL(client1), Id: "client-1", Data: protoutil.NewAny(client1)},
		{Type: protoutil.GetTypeURL(consent1), Id: databroker.CompositeRecordID(map[string]any{"user_id": "u1", "route_id": "route-1", "client_id": "client-1"}), Data: protoutil.NewAny(consent1)},
		{Type: protoutil.GetTypeURL(consentWithdraw), Id: databroker.CompositeRecordID(map[string]any{"user_id": "u2", "route_id": "route-1", "client_id": "client-1"}), Data: protoutil.NewAny(consentWithdraw)},
		{Type: protoutil.GetTypeURL(upRot), Id: databroker.CompositeRecordID(map[string]any{"user_id": upRot.UserId, "route_id": upRot.RouteId, "upstream_server": upRot.UpstreamServer}), Data: protoutil.NewAny(upRot)},
		{Type: protoutil.GetTypeURL(upRevoke), Id: databroker.CompositeRecordID(map[string]any{"user_id": upRevoke.UserId, "route_id": upRevoke.RouteId, "upstream_server": upRevoke.UpstreamServer}), Data: protoutil.NewAny(upRevoke)},
		{Type: protoutil.GetTypeURL(dt), Id: dt.Id, Data: protoutil.NewAny(dt)},
		{Type: protoutil.GetTypeURL(enr1), Id: enr1.Id, Data: protoutil.NewAny(enr1)},
		{Type: protoutil.GetTypeURL(dc1), Id: dc1.Id, Data: protoutil.NewAny(dc1)},
		{Type: protoutil.GetTypeURL(dc2), Id: dc2.Id, Data: protoutil.NewAny(dc2)},
		{Type: protoutil.GetTypeURL(owner1), Id: base58.Encode(owner1.Id), Data: protoutil.NewAny(owner1)},
		{Type: protoutil.GetTypeURL(owner2), Id: base58.Encode(owner2.Id), Data: protoutil.NewAny(owner2)},
		{Type: protoutil.GetTypeURL(ssh1), Id: "ssh-key-1", Data: protoutil.NewAny(ssh1)},
		{Type: protoutil.GetTypeURL(sshIDActive), Id: "ssh-id-active", Data: protoutil.NewAny(sshIDActive)},
		{Type: protoutil.GetTypeURL(sshIDDelete), Id: "ssh-id-delete", Data: protoutil.NewAny(sshIDDelete)},
		{Type: protoutil.GetTypeURL(cfgRec), Id: "cfg-1", Data: protoutil.NewAny(cfgRec)},
		{Type: "pomerium.io/DirectoryUser", Id: "u1", Data: protoutil.NewAny(dirUser1)},
		{Type: "pomerium.io/DirectoryUser", Id: "u2", Data: protoutil.NewAny(dirUser2)},
		{Type: "pomerium.io/DirectoryGroup", Id: "g-eng", Data: protoutil.NewAny(dirGroupEng)},
		{Type: "pomerium.io/DirectoryGroup", Id: "g-admin", Data: protoutil.NewAny(dirGroupAdmin)},
		{Type: "example.com/CustomPolicyTable", Id: "c1", Data: protoutil.NewAny(customRow1)},
		{Type: "example.com/CustomPolicyTable", Id: "c2", Data: protoutil.NewAny(customRow2)},
	}
	_, err = legacy.Put(ctx, recs)
	require.NoError(t, err)

	// Explicitly delete s3 in legacy before cutover (signed out before migration).
	_, err = legacy.Put(ctx, []*databroker.Record{{
		Type:      protoutil.GetTypeURL(s3),
		Id:        s3.Id,
		DeletedAt: timestamppb.New(now),
	}})
	require.NoError(t, err)
}

func runCutoverAndRollbackVerification(t *testing.T, ctx context.Context, legacy storage.Backend, stateDSN string) {
	t.Helper()
	key1 := make([]byte, 32)
	_, err := rand.Read(key1)
	require.NoError(t, err)

	store, err := statecas.Open(ctx, stateDSN, statecas.OpenOptions{
		EncryptionKey:   key1,
		EncryptionKeyID: "k1",
	})
	require.NoError(t, err)
	defer store.Close()

	rev := statecas.NewRevocationList(store, time.Second, time.Minute, true)
	sum, err := ImportFromLegacy(ctx, legacy, store, rev)
	require.NoError(t, err)
	require.Equal(t, 2, sum.SessionsActive)
	require.Equal(t, 2, sum.ServiceAccountsActive)
	require.Equal(t, 2, sum.MCPRefreshActive)
	require.Equal(t, 1, sum.MCPRefreshSpentOrRevoked)
	require.Equal(t, 2, sum.MCPConsentsCopied)
	require.Equal(t, 2, sum.MCPUpstreamTokensCopied)

	// Verify config records were counted and warned explicitly (Point 6).
	cfgType := protoutil.GetTypeURL(new(configpb.Config))
	require.Equal(t, 1, sum.ConfigRecordsFound[cfgType])
	require.Equal(t, 1, sum.SkippedByType[cfgType])
	require.NotEmpty(t, sum.Warnings)
	require.Contains(t, sum.Warnings[0], "does not apply in databroker_storage_type=none")

	// Verify active records work and pre-deleted/pre-revoked records were NOT revived.
	sessCache, err := statecas.NewSessionCache(ctx, rev)
	require.NoError(t, err)
	v1, err := sessCache.ByID(ctx, "sess-active-1", 1)
	require.NoError(t, err)
	require.Equal(t, "alice@example.com", v1.Email())
	_, err = sessCache.ByID(ctx, "sess-deleted-3", 1)
	require.Error(t, err, "deleted legacy session must not be revived")

	saStore := &statecas.ServiceAccountStore{Store: store}
	_, _, err = saStore.Get(ctx, "sa-active-1")
	require.NoError(t, err)
	_, _, err = saStore.Get(ctx, "sa-expired-3")
	require.Error(t, err, "expired service account must not be revived")

	mcpStore := mcp.NewStateCASStorage(store, rev, "test", sessCache, nil)
	_, _, _, err = mcpStore.SpendMCPRefreshToken(ctx, "rt-revoked-3", "client-1")
	require.Error(t, err, "revoked MCP refresh token must not be revived")

	// Perform live statecas mutations after cutover:
	// 1. Sign out sess-signout-2
	require.NoError(t, sessCache.RevokeByID(ctx, "sess-signout-2"))
	// 2. Spend rt-spend-2 and issue rotated successor rt-spend-2-next
	spentTok, famID, gen, err := mcpStore.SpendMCPRefreshToken(ctx, "rt-spend-2", "client-1")
	require.NoError(t, err)
	require.Equal(t, "u2", spentTok.UserId)
	rt2Next := &oauth21proto.MCPRefreshToken{
		Id:        "rt-spend-2-next",
		UserId:    "u2",
		ClientId:  "client-1",
		IssuedAt:  timestamppb.Now(),
		ExpiresAt: timestamppb.New(time.Now().UTC().Add(24 * time.Hour)),
	}
	require.NoError(t, mcpStore.PutMCPRefreshTokenInFamily(ctx, rt2Next, famID, gen+1))
	// 3. Revoke sa-revoke-2, dc-revoke-2, ssh-key-1, and SSH identity binding ssh-id-delete
	require.NoError(t, saStore.Revoke(ctx, "sa-revoke-2"))
	ds := statecas.NewDeviceStore(store, rev)
	require.NoError(t, ds.RevokeDeviceCredential(ctx, "u2", "dc-revoke-2"))
	sshStore := &statecas.SSHBindingStore{Store: store}
	require.NoError(t, sshStore.RevokeSessionBinding(ctx, "ssh-key-1"))
	require.NoError(t, sshStore.RevokeIdentityBinding(ctx, "ssh-id-delete"))
	// 4. Withdraw MCP consent for u2
	require.NoError(t, mcpStore.WithdrawMCPClientConsent(ctx, "u2", "route-1", "client-1"))
	// 5. Rotate upstream MCP token for u1 to a newer refresh/access token, and disconnect u2's upstream token
	rotatedUp := &oauth21proto.UpstreamMCPToken{
		UserId:                    "u1",
		RouteId:                   "route-1",
		UpstreamServer:            "https://upstream-rot.example",
		AccessToken:               "at-new-2",
		RefreshToken:              "rt-new-2",
		TokenType:                 "Bearer",
		IssuedAt:                  timestamppb.Now(),
		ExpiresAt:                 timestamppb.New(time.Now().UTC().Add(24 * time.Hour)),
		ClientId:                  "up-client-1",
		AuthorizationServerIssuer: "https://as.example",
		TokenEndpoint:             "https://as.example/token",
	}
	require.NoError(t, mcpStore.PutUpstreamMCPToken(ctx, rotatedUp))
	require.NoError(t, mcpStore.DeleteUpstreamMCPToken(ctx, "u2", "route-1", "https://upstream-del.example"))
	// 6. Mutate directory users/groups and delete a custom record type on statecas:
	//    - remove u2 from DirectoryUser and remove g-admin from u1's group_ids
	//    - remove g-admin from DirectoryGroup
	//    - delete example.com/CustomPolicyTable completely
	recordStore := statecas.NewRecordSnapshotStore(store, rev)
	mutTime := time.Now().UTC().Add(time.Second)
	_, err = recordStore.Publish(ctx, "pomerium.io/DirectoryUser", map[string]json.RawMessage{
		"u1": json.RawMessage(`{"id":"u1","email":"alice@example.com","group_ids":["g-eng"]}`),
	}, "", mutTime)
	require.NoError(t, err)
	_, err = recordStore.Publish(ctx, "pomerium.io/DirectoryGroup", map[string]json.RawMessage{
		"g-eng": json.RawMessage(`{"id":"g-eng","name":"Engineering"}`),
	}, "", mutTime)
	require.NoError(t, err)
	require.NoError(t, recordStore.DeleteType(ctx, "example.com/CustomPolicyTable", mutTime))

	// S4: Re-running ImportFromLegacy against a non-fresh target MUST be refused
	// with ErrTargetNotFresh, leaving all live mutations on statecas untouched!
	_, err = ImportFromLegacy(ctx, legacy, store, rev)
	require.ErrorIs(t, err, statecas.ErrTargetNotFresh)

	_, err = sessCache.ByID(ctx, "sess-signout-2", 1)
	require.Error(t, err, "re-import must not revive signed-out session")
	_, _, _, err = mcpStore.SpendMCPRefreshToken(ctx, "rt-spend-2", "client-1")
	require.Error(t, err, "re-import must not revive spent refresh token")
	_, _, err = saStore.Get(ctx, "sa-revoke-2")
	require.Error(t, err, "re-import must not revive revoked service account")
	hasConsent, err := mcpStore.HasMCPClientConsent(ctx, "u2", "route-1", "client-1")
	require.NoError(t, err)
	require.False(t, hasConsent, "re-import must not restore withdrawn MCP consent")
	_, err = sshStore.GetIdentityBinding(ctx, "ssh-id-delete")
	require.Error(t, err, "re-import must not restore deleted SSH identity binding")
	gotUpRot, err := mcpStore.GetUpstreamMCPToken(ctx, "u1", "route-1", "https://upstream-rot.example")
	require.NoError(t, err)
	require.Equal(t, "rt-new-2", gotUpRot.GetRefreshToken(), "re-import must not overwrite rotated upstream MCP token with old token")
	require.Equal(t, "at-new-2", gotUpRot.GetAccessToken())
	_, err = mcpStore.GetUpstreamMCPToken(ctx, "u2", "route-1", "https://upstream-del.example")
	require.Error(t, err, "re-import must not revive disconnected upstream MCP token")
	// Re-import must not restore removed directory user/group, old group membership, or deleted custom type.
	_, err = recordStore.Lookup(ctx, "pomerium.io/DirectoryUser", "u2")
	require.ErrorIs(t, err, statecas.ErrNotFound, "re-import must not restore removed DirectoryUser u2")
	var u1AfterReimport struct {
		GroupIDs []string `json:"group_ids"`
	}
	require.NoError(t, recordStore.LookupJSON(ctx, "pomerium.io/DirectoryUser", "u1", &u1AfterReimport))
	require.Equal(t, []string{"g-eng"}, u1AfterReimport.GroupIDs, "re-import must not restore removed g-admin membership")
	_, err = recordStore.Lookup(ctx, "pomerium.io/DirectoryGroup", "g-admin")
	require.ErrorIs(t, err, statecas.ErrNotFound, "re-import must not restore removed DirectoryGroup g-admin")
	_, err = recordStore.Lookup(ctx, "example.com/CustomPolicyTable", "c1")
	require.ErrorIs(t, err, statecas.ErrRecordTypeMissing, "re-import must not restore deleted custom record type")

	// Issue a clean fresh rt-active-1 -> rt-active-1-next rotation WITHOUT replaying rt-active-1.
	_, fam1, gen1, err := mcpStore.SpendMCPRefreshToken(ctx, "rt-active-1", "client-1")
	require.NoError(t, err)
	rt1Next := &oauth21proto.MCPRefreshToken{
		Id:        "rt-active-1-next",
		UserId:    "u1",
		ClientId:  "client-1",
		IssuedAt:  timestamppb.Now(),
		ExpiresAt: timestamppb.New(time.Now().UTC().Add(24 * time.Hour)),
	}
	require.NoError(t, mcpStore.PutMCPRefreshTokenInFamily(ctx, rt1Next, fam1, gen1+1))
}

func runUndecodableRecordFailsImportVerification(t *testing.T, ctx context.Context, legacy storage.Backend) {
	t.Helper()
	// Store a mismatched payload under session.Session so UnmarshalTo fails!
	badUser := &user.User{Id: "wrong-type"}
	_, err := legacy.Put(ctx, []*databroker.Record{{
		Type: protoutil.GetTypeURL(new(session.Session)),
		Id:   "corrupt-sess-1",
		Data: &anypb.Any{
			TypeUrl: protoutil.GetTypeURL(badUser),
			Value:   protoutil.NewAny(badUser).GetValue(),
		},
	}})
	require.NoError(t, err)

	store, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	defer store.Close()
	rev := statecas.NewRevocationList(store, time.Second, time.Minute, true)

	_, err = ImportFromLegacy(ctx, legacy, store, rev)
	require.Error(t, err, "import must fail by default on undecodable record")
	require.Contains(t, err.Error(), "corrupt-sess-1")
	require.Contains(t, err.Error(), protoutil.GetTypeURL(new(session.Session)))
}

func TestMigrate_PopulatedPebble_CutoverAndRollback_NoRevival(t *testing.T) {
	ctx := t.Context()
	pebbleDir := filepath.Join(t.TempDir(), "pebble")
	legacy, err := OpenLegacyBackend(ctx, "file", pebbleDir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = legacy.Close() })

	seedPopulatedLegacyBackend(t, ctx, legacy)
	walDir := filepath.Join(t.TempDir(), "wal")
	runCutoverAndRollbackVerification(t, ctx, legacy, "file://"+walDir)

	// Verify undecodable record fails import by default on Pebble.
	badPebbleDir := filepath.Join(t.TempDir(), "pebble-bad")
	badLegacy, err := OpenLegacyBackend(ctx, "file", badPebbleDir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = badLegacy.Close() })
	runUndecodableRecordFailsImportVerification(t, ctx, badLegacy)
}

func TestMigrate_PopulatedPostgres_CutoverAndRollback_NoRevival(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	containerName := fmt.Sprintf("pm-migrate-pg-%d", time.Now().UnixNano())
	cmd := exec.CommandContext(ctx, "docker", "run", "-d", "--rm",
		"--name", containerName,
		"-e", "POSTGRES_PASSWORD=pomerium",
		"-e", "POSTGRES_USER=pomerium",
		"-e", "POSTGRES_DB=pomerium",
		"-p", fmt.Sprintf("127.0.0.1:%d:5432", port),
		"postgres:17-alpine",
	)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "start postgres container: %s", string(out))
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", containerName).Run()
	})

	dsn := fmt.Sprintf("postgres://pomerium:pomerium@127.0.0.1:%d/pomerium?sslmode=disable", port)

	var legacy storage.Backend
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		b, oerr := OpenLegacyBackend(ctx, "postgres", dsn)
		if oerr == nil {
			if _, lerr := b.ListTypes(ctx); lerr == nil {
				legacy = b
				break
			}
			_ = b.Close()
		}
		time.Sleep(300 * time.Millisecond)
	}
	require.NotNil(t, legacy, "postgres did not become ready at %s", dsn)
	t.Cleanup(func() { _ = legacy.Close() })

	seedPopulatedLegacyBackend(t, ctx, legacy)
	walDir := filepath.Join(t.TempDir(), "wal-pg")
	runCutoverAndRollbackVerification(t, ctx, legacy, "file://"+walDir)

	// Verify undecodable record fails import by default on PostgreSQL as well.
	runUndecodableRecordFailsImportVerification(t, ctx, legacy)
}

func TestKeyRotationAndEncryptedSQLiteBackupRestore_NoRevival(t *testing.T) {
	ctx := t.Context()
	key1 := make([]byte, 32)
	key2 := make([]byte, 32)
	wrongKey := make([]byte, 32)
	_, _ = rand.Read(key1)
	_, _ = rand.Read(key2)
	_, _ = rand.Read(wrongKey)

	walDir := filepath.Join(t.TempDir(), "wal")
	st1, err := statecas.Open(ctx, "file://"+walDir, statecas.OpenOptions{
		EncryptionKey:   key1,
		EncryptionKeyID: "k1",
	})
	require.NoError(t, err)

	rev1 := statecas.NewRevocationList(st1, time.Second, time.Minute, true)
	require.NoError(t, rev1.Bootstrap(ctx))
	_, err = rev1.SyncOnce(ctx)
	require.NoError(t, err)

	sessCache1, err := statecas.NewSessionCache(ctx, rev1)
	require.NoError(t, err)
	now := time.Now().UTC()
	future := timestamppb.New(now.Add(24 * time.Hour))
	require.NoError(t, sessCache1.Save(ctx, nil, &statecas.SessionView{
		Session: &session.Session{Id: "s-live", UserId: "u1", IssuedAt: timestamppb.New(now), ExpiresAt: future},
		User:    &user.User{Id: "u1", Email: "alice@example.com"},
	}))
	require.NoError(t, sessCache1.Save(ctx, nil, &statecas.SessionView{
		Session: &session.Session{Id: "s-dead", UserId: "u2", IssuedAt: timestamppb.New(now), ExpiresAt: future},
		User:    &user.User{Id: "u2", Email: "bob@example.com"},
	}))
	require.NoError(t, sessCache1.RevokeByID(ctx, "s-dead"))

	mcp1 := mcp.NewStateCASStorage(st1, rev1, "r1", sessCache1, nil)
	require.NoError(t, mcp1.PutMCPRefreshToken(ctx, &oauth21proto.MCPRefreshToken{
		Id: "rt-live", UserId: "u1", ClientId: "c1", IssuedAt: timestamppb.New(now), ExpiresAt: future,
	}))
	require.NoError(t, mcp1.PutMCPRefreshToken(ctx, &oauth21proto.MCPRefreshToken{
		Id: "rt-spent", UserId: "u1", ClientId: "c1", IssuedAt: timestamppb.New(now), ExpiresAt: future,
	}))
	_, _, _, err = mcp1.SpendMCPRefreshToken(ctx, "rt-spent", "c1")
	require.NoError(t, err)
	require.NoError(t, st1.Close())

	// 1. Rotate encryption keys from k1 -> k2.
	stRot, err := statecas.Open(ctx, "file://"+walDir, statecas.OpenOptions{
		EncryptionKey:   key2,
		EncryptionKeyID: "k2",
		FallbackKeys:    map[string][]byte{"k1": key1},
	})
	require.NoError(t, err)
	encStore, ok := stRot.(*statecas.EncryptedStore)
	require.True(t, ok)
	rotated, skipped, err := encStore.RotatePrefix(ctx, "")
	require.NoError(t, err)
	require.Greater(t, rotated, 0)
	require.Equal(t, 0, skipped)
	require.NoError(t, stRot.Close())

	// 2. Encrypted SQLite backup using k2; verify wrong key fails restore.
	backupFile := filepath.Join(t.TempDir(), "state.backup.enc")
	rawSQLite, err := statecas.OpenSQLite("file://" + walDir)
	require.NoError(t, err)
	ring2, err := statecas.NewKeyRing("k2", key2, nil)
	require.NoError(t, err)
	require.NoError(t, rawSQLite.EncryptedBackup(ctx, backupFile, ring2))
	require.NoError(t, rawSQLite.Close())

	wrongRing, err := statecas.NewKeyRing("wrong", wrongKey, nil)
	require.NoError(t, err)
	_, err = statecas.RestoreEncryptedBackup(ctx, backupFile, filepath.Join(t.TempDir(), "bad-restore"), wrongRing)
	require.Error(t, err, "wrong key must fail encrypted SQLite restore")

	restoredDir := filepath.Join(t.TempDir(), "restored-wal")
	restoredRaw, err := statecas.RestoreEncryptedBackup(ctx, backupFile, restoredDir, ring2)
	require.NoError(t, err)
	require.NoError(t, restoredRaw.Close())

	// 3. Re-open restored WAL with ONLY k2 (k1 completely removed!):
	// pre-restore sessions & MCP tokens are refused by the restore global cutoff
	// (no revival of post-backup revocations), while post-restore sign-ins work on k2.
	st2, err := statecas.Open(ctx, "file://"+restoredDir, statecas.OpenOptions{
		EncryptionKey:   key2,
		EncryptionKeyID: "k2",
	})
	require.NoError(t, err)
	defer st2.Close()

	rev2 := statecas.NewRevocationList(st2, time.Second, 30*time.Second, true)
	_, err = rev2.SyncOnce(ctx)
	require.NoError(t, err)
	sessCache2, err := statecas.NewSessionCache(ctx, rev2)
	require.NoError(t, err)

	_, err = sessCache2.ByID(ctx, "s-live", 1)
	require.ErrorIs(t, err, statecas.ErrSessionRevoked, "pre-restore session must be refused by restore cutoff")

	_, err = sessCache2.ByID(ctx, "s-dead", 1)
	require.Error(t, err, "signed-out session tombstone must survive key rotation and backup/restore")

	mcp2 := mcp.NewStateCASStorage(st2, rev2, "r2", sessCache2, nil)
	_, _, _, err = mcp2.SpendMCPRefreshToken(ctx, "rt-spent", "c1")
	require.Error(t, err, "spent MCP refresh token must stay rejected after key rotation and backup/restore")
	_, _, _, err = mcp2.SpendMCPRefreshToken(ctx, "rt-live", "c1")
	require.Error(t, err, "pre-restore MCP refresh token must be refused by restore cutoff")

	// New sign-in after restore succeeds using ONLY k2.
	postNow := time.Now().UTC().Add(time.Second)
	sNew := session.Create("idp1", "s-post-restore", "u1", postNow, time.Hour)
	require.NoError(t, sessCache2.Save(ctx, nil, &statecas.SessionView{
		Session: sNew,
		User:    &user.User{Id: "u1", Email: "alice@example.com"},
	}))
	vNew, err := sessCache2.ByID(ctx, "s-post-restore", 1)
	require.NoError(t, err)
	require.Equal(t, "alice@example.com", vNew.Email())
}

func protoString(s string) *string { return &s }

// TestMigrate_S4_ExistingOnlyFreshTargetCompletionMarkAndB3Counts covers S4 (B2, B3, B6, B12):
//   - Existing-only open refuses missing/empty Pebble & missing SQLite WAL without creating files
//   - Pre-write validation checks shard count, key ID, source identity, and fresh target
//   - Completion mark is written LAST; VerifyDeploymentReady refuses missing mark or shard mismatch
//   - Reports UsersRequireSignIn & MCPClientsRequireReconnect and never duplicates one rotating RT
func TestMigrate_S4_ExistingOnlyFreshTargetCompletionMarkAndB3Counts(t *testing.T) {
	ctx := t.Context()

	// 1. Existing-only open refuses nonexistent & empty sources without creating files.
	missingPebble := filepath.Join(t.TempDir(), "does-not-exist")
	_, err := OpenLegacyBackendExisting(ctx, "file", missingPebble)
	require.Error(t, err)
	_, statErr := os.Stat(missingPebble)
	require.True(t, os.IsNotExist(statErr), "existing-only open must not create nonexistent pebble dir")

	emptyDir := t.TempDir()
	_, err = OpenLegacyBackendExisting(ctx, "file", emptyDir)
	require.Error(t, err, "empty directory without Pebble CURRENT/MANIFEST must be refused")

	missingSQLite := filepath.Join(t.TempDir(), "no-sqlite")
	_, err = statecas.OpenSQLiteExisting("file://" + missingSQLite)
	require.Error(t, err)
	_, statErr = os.Stat(missingSQLite)
	require.True(t, os.IsNotExist(statErr), "OpenSQLiteExisting must not create missing SQLite dir")

	// 2. Seed a real Pebble source with overlapping browser/MCP rotating refresh tokens (B3).
	pebbleDir := filepath.Join(t.TempDir(), "pebble-s4")
	legacy, err := OpenLegacyBackend(ctx, "file", pebbleDir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = legacy.Close() })

	now := time.Now().UTC()
	exp := now.Add(24 * time.Hour)
	s1 := session.Create("idp", "sess-b3", "u1", now, 24*time.Hour)
	s1.OauthToken = &session.OAuthToken{AccessToken: "at-1", RefreshToken: "rt-shared-browser", ExpiresAt: timestamppb.New(exp)}
	rtSharedWithBrowser := &oauth21proto.MCPRefreshToken{
		Id: "rt-mcp-shared-browser", UserId: "u1", ClientId: "c1", IdpId: "idp",
		UpstreamRefreshToken: "rt-shared-browser", IssuedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(exp),
	}
	rtDup1 := &oauth21proto.MCPRefreshToken{
		Id: "rt-mcp-dup-1", UserId: "u2", ClientId: "c1", IdpId: "idp",
		UpstreamRefreshToken: "rt-shared-mcp-only", IssuedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(exp),
	}
	rtDup2 := &oauth21proto.MCPRefreshToken{
		Id: "rt-mcp-dup-2", UserId: "u2", ClientId: "c2", IdpId: "idp",
		UpstreamRefreshToken: "rt-shared-mcp-only", IssuedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(exp),
	}
	_, err = legacy.Put(ctx, []*databroker.Record{
		{Type: protoutil.GetTypeURL(s1), Id: s1.Id, Data: protoutil.NewAny(s1)},
		{Type: protoutil.GetTypeURL(rtSharedWithBrowser), Id: rtSharedWithBrowser.Id, Data: protoutil.NewAny(rtSharedWithBrowser)},
		{Type: protoutil.GetTypeURL(rtDup1), Id: rtDup1.Id, Data: protoutil.NewAny(rtDup1)},
		{Type: protoutil.GetTypeURL(rtDup2), Id: rtDup2.Id, Data: protoutil.NewAny(rtDup2)},
	})
	require.NoError(t, err)
	require.NoError(t, legacy.Close())

	// Existing-only open succeeds on the populated Pebble directory.
	legacyRO, err := OpenLegacyBackendExisting(ctx, "file", pebbleDir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = legacyRO.Close() })

	// 3. Pre-write validation checks shard mismatch & key ID mismatch BEFORE any write.
	key := make([]byte, 32)
	_, err = rand.Read(key)
	require.NoError(t, err)
	st, err := statecas.Open(ctx, "file://"+t.TempDir(), statecas.OpenOptions{EncryptionKey: key, EncryptionKeyID: "k1"})
	require.NoError(t, err)
	defer st.Close()

	// Uninitialized target fails VerifyDeploymentReady.
	_, err = statecas.VerifyDeploymentReady(ctx, st, 2, "")
	require.ErrorIs(t, err, statecas.ErrDeploymentIncomplete)

	rev2 := statecas.NewShardedRevocationList(st, 2, time.Second, 30*time.Second, true)
	_, err = ImportFromLegacyWithOptions(ctx, legacyRO, st, rev2, ImportOptions{
		Shards: 4, PrimaryKeyID: "k1", SourceIdentity: "pebble:" + pebbleDir,
	})
	require.Error(t, err, "mismatched shard count must fail before first write")
	fresh, _, err := statecas.IsTargetFresh(ctx, st)
	require.NoError(t, err)
	require.True(t, fresh, "failed shard check must leave target completely fresh")

	_, err = ImportFromLegacyWithOptions(ctx, legacyRO, st, rev2, ImportOptions{
		Shards: 2, PrimaryKeyID: "wrong-key-id", SourceIdentity: "pebble:" + pebbleDir,
	})
	require.Error(t, err, "mismatched key ID must fail before first write")

	// 4. Valid 2-shard import succeeds, writes completion mark LAST, and enforces B3 single-owner + counts.
	sum, err := ImportFromLegacyWithOptions(ctx, legacyRO, st, rev2, ImportOptions{
		Shards: 2, PrimaryKeyID: "k1", SourceIdentity: "pebble:" + pebbleDir,
	})
	require.NoError(t, err)
	require.Equal(t, 1, sum.UsersRequireSignIn, "active legacy browser user must be counted as requiring sign-in")
	require.Equal(t, 1, sum.MCPClientsRequireReconnect, "second MCP client sharing rotating RT must be marked for reconnect, not duplicated")

	// Verify shared browser/MCP RT was bound to SessionId instead of copying the secret.
	sessCache, err := statecas.NewSessionCache(ctx, rev2)
	require.NoError(t, err)
	mcpStore := mcp.NewStateCASStorage(st, rev2, "check", sessCache, nil)
	gotShared, err := mcpStore.GetMCPRefreshToken(ctx, "rt-mcp-shared-browser")
	require.NoError(t, err)
	require.Equal(t, "sess-b3", gotShared.GetSessionId())
	require.Empty(t, gotShared.GetUpstreamRefreshToken(), "must never copy one rotating secret into two owners")

	// Verify completion mark matches 2 shards + epoch, and rejects 1 shard!
	ds, err := statecas.VerifyDeploymentReady(ctx, st, 2, rev2.Epoch())
	require.NoError(t, err)
	require.Equal(t, 2, ds.RevocationShards)
	require.Equal(t, "k1", ds.PrimaryKeyID)
	require.Equal(t, "pebble:"+pebbleDir, ds.SourceIdentity)

	_, err = statecas.VerifyDeploymentReady(ctx, st, 1, rev2.Epoch())
	require.ErrorIs(t, err, statecas.ErrDeploymentIncomplete, "shard count mismatch must fail startup verification")
}

type conflictOnPutMatchStore struct {
	statecas.Store
	failPut atomic.Bool
}

func (c *conflictOnPutMatchStore) PutIfMatch(ctx context.Context, key, expectedVersion string, data []byte) (string, error) {
	if c.failPut.Load() {
		return "", statecas.ErrConflict
	}
	return c.Store.PutIfMatch(ctx, key, expectedVersion, data)
}

// TestKeyRotation_S6_StoppedWritersOnlyAndVerification covers S6 (B7):
//   - Any concurrent conflict during RotatePrefix returns an error (writers must be stopped)
//   - Any object left encrypted with an old key fails verification
//   - Clean stopped-writer rotation re-encrypts all objects and updates DeploymentState.PrimaryKeyID
func TestKeyRotation_S6_StoppedWritersOnlyAndVerification(t *testing.T) {
	ctx := t.Context()
	key1, key2 := make([]byte, 32), make([]byte, 32)
	_, err := rand.Read(key1)
	require.NoError(t, err)
	_, err = rand.Read(key2)
	require.NoError(t, err)

	rawBase, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	defer rawBase.Close()

	ring1, err := statecas.NewKeyRing("k1", key1, nil)
	require.NoError(t, err)
	enc1 := statecas.WrapEncrypted(rawBase, ring1)
	rev1 := statecas.NewRevocationList(enc1, time.Second, 30*time.Second, true)
	require.NoError(t, rev1.Bootstrap(ctx))
	require.NoError(t, statecas.WriteDeploymentComplete(ctx, enc1, statecas.DeploymentState{
		Version: 1, Epoch: rev1.Epoch(), RevocationShards: 1, PrimaryKeyID: "k1", SourceIdentity: "init-state", Completed: true,
	}))
	_, err = enc1.PutIfNoneMatch(ctx, "sessions/s1.enc", []byte(`{"id":"s1"}`))
	require.NoError(t, err)

	// 1. Conflict during rotation MUST return an error immediately (not silently skip).
	conflictStore := &conflictOnPutMatchStore{Store: rawBase}
	conflictStore.failPut.Store(true)
	ring2, err := statecas.NewKeyRing("k2", key2, map[string][]byte{"k1": key1})
	require.NoError(t, err)
	encConflict := statecas.WrapEncrypted(conflictStore, ring2)
	_, _, err = encConflict.RotatePrefix(ctx, "")
	require.Error(t, err, "concurrent write conflict during key rotation must return an error")
	require.Contains(t, err.Error(), "stop all writers")

	// 2. Clean stopped-writer rotation succeeds and verifies ZERO objects remain on k1.
	conflictStore.failPut.Store(false)
	rotated, _, err := encConflict.RotatePrefix(ctx, "")
	require.NoError(t, err)
	require.GreaterOrEqual(t, rotated, 3)

	// Verify k2-only reader sees every object and deployment PrimaryKeyID == "k2".
	ring2Only, err := statecas.NewKeyRing("k2", key2, nil)
	require.NoError(t, err)
	enc2Only := statecas.WrapEncrypted(rawBase, ring2Only)
	ds, err := statecas.VerifyDeploymentReady(ctx, enc2Only, 1, rev1.Epoch())
	require.NoError(t, err)
	require.Equal(t, "k2", ds.PrimaryKeyID)
}

// TestMigrate_S7_NestedCIDR_Tailscale_UnattachedUsers_AndPreWriteRefusal covers S7 (B8):
//   - Nested $index.cidr is converted and queryable by IP
//   - tailscale.com/ipn/state BytesValue is written to native tailscale/<id>.enc bytes
//   - Unattached user.User records are preserved
//   - Unconvertible record refuses import BEFORE the first write, naming type & count
func TestMigrate_S7_NestedCIDR_Tailscale_UnattachedUsers_AndPreWriteRefusal(t *testing.T) {
	ctx := t.Context()
	pebbleDir := filepath.Join(t.TempDir(), "pebble-s7")
	legacy, err := OpenLegacyBackend(ctx, "file", pebbleDir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = legacy.Close() })

	// Nested $index.cidr record (legacy DataBroker IP index layout).
	ipStruct, err := structpb.NewStruct(map[string]any{
		"name": "corp-vpn",
		"$index": map[string]any{
			"cidr": "10.77.0.0/16",
		},
	})
	require.NoError(t, err)

	// Native Tailscale listener BytesValue record.
	tsPayload := []byte("tailscale-opaque-machine-key-bytes")

	// Unattached user.User with no browser session.
	unattachedUser := &user.User{Id: "u-standalone", Name: "Standalone User", Email: "standalone@example.com"}

	_, err = legacy.Put(ctx, []*databroker.Record{
		{Type: "example.com/LegacyIP", Id: "vpn-1", Data: protoutil.NewAny(ipStruct)},
		{Type: "tailscale.com/ipn/state", Id: "pomerium-node/machine-key", Data: protoutil.NewAny(wrapperspb.Bytes(tsPayload))},
		{Type: protoutil.GetTypeURL(unattachedUser), Id: unattachedUser.Id, Data: protoutil.NewAny(unattachedUser)},
	})
	require.NoError(t, err)

	store, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	defer store.Close()
	rev := statecas.NewRevocationList(store, time.Second, 30*time.Second, true)

	sum, err := ImportFromLegacy(ctx, legacy, store, rev)
	require.NoError(t, err)
	require.Equal(t, 1, sum.TailscaleStateCopied)
	require.Equal(t, 1, sum.UnattachedUsersPreserved)

	// 1. Nested $index.cidr matches IP lookup!
	rs := statecas.NewRecordSnapshotStore(store, rev)
	rec, err := rs.Lookup(ctx, "example.com/LegacyIP", "10.77.5.9")
	require.NoError(t, err)
	require.Equal(t, "vpn-1", rec.GetId())

	// 2. Tailscale raw bytes exist at native statecas key!
	tsObj, err := store.Get(ctx, "tailscale/pomerium-node/machine-key.enc")
	require.NoError(t, err)
	require.Equal(t, tsPayload, tsObj.Data)

	// 3. Unattached user is preserved in user snapshot!
	var gotUser struct {
		Email string `json:"email"`
	}
	require.NoError(t, rs.LookupJSON(ctx, protoutil.GetTypeURL(unattachedUser), "u-standalone", &gotUser))
	require.Equal(t, "standalone@example.com", gotUser.Email)

	// 4. Unconvertible record (e.g. non-object primitive in custom type) refuses
	//    import BEFORE writing a single object, reporting record type and count!
	badPebbleDir := filepath.Join(t.TempDir(), "pebble-s7-bad")
	badLegacy, err := OpenLegacyBackend(ctx, "file", badPebbleDir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = badLegacy.Close() })
	_, err = badLegacy.Put(ctx, []*databroker.Record{
		{Type: "example.com/BadBinary", Id: "b1", Data: protoutil.NewAny(wrapperspb.Bytes([]byte("raw1")))},
		{Type: "example.com/BadBinary", Id: "b2", Data: protoutil.NewAny(wrapperspb.Bytes([]byte("raw2")))},
	})
	require.NoError(t, err)

	freshStore, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	defer freshStore.Close()
	freshRev := statecas.NewRevocationList(freshStore, time.Second, 30*time.Second, true)

	_, err = ImportFromLegacy(ctx, badLegacy, freshStore, freshRev)
	require.Error(t, err)
	require.Contains(t, err.Error(), "example.com/BadBinary")
	require.Contains(t, err.Error(), "2 unconvertible")
	stillFresh, existingKey, err := statecas.IsTargetFresh(ctx, freshStore)
	require.NoError(t, err)
	require.True(t, stillFresh, "refused import must write ZERO objects to target (found %q)", existingKey)
}

// modifiedAtOverrideBackend wraps a storage.Backend to stamp deterministic
// historical ModifiedAt timestamps on SyncLatest records (since Pebble Put
// always overwrites ModifiedAt with timestamppb.Now()).
type modifiedAtOverrideBackend struct {
	storage.Backend
	overrides map[string]time.Time // key: recordType + "\x00" + id
}

func (b *modifiedAtOverrideBackend) SyncLatest(ctx context.Context, recordType string, expr storage.FilterExpression) (uint64, uint64, storage.RecordIterator, error) {
	sv, rv, seq, err := b.Backend.SyncLatest(ctx, recordType, expr)
	if err != nil {
		return sv, rv, nil, err
	}
	wrapped := func(yield func(*databroker.Record, error) bool) {
		for rec, rerr := range seq {
			if rerr == nil && rec != nil {
				if ts, ok := b.overrides[rec.GetType()+"\x00"+rec.GetId()]; ok {
					rec.ModifiedAt = timestamppb.New(ts)
				}
			}
			if !yield(rec, rerr) {
				return
			}
		}
	}
	return sv, rv, wrapped, nil
}

func TestMigrate_S2_S3_ImportedRecordsUseOldestModifiedAt(t *testing.T) {
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	oldestDirTS := now.Add(-20 * time.Minute)
	newerDirTS := now.Add(-2 * time.Minute)
	unattachedUserTS := now.Add(-15 * time.Minute)

	pebbleDir := filepath.Join(t.TempDir(), "pebble")
	legacy, err := OpenLegacyBackend(ctx, "file", pebbleDir)
	require.NoError(t, err)
	defer legacy.Close()

	dirU1, err := anypb.New(&structpb.Struct{Fields: map[string]*structpb.Value{
		"id": structpb.NewStringValue("u1"),
	}})
	require.NoError(t, err)
	dirU2, err := anypb.New(&structpb.Struct{Fields: map[string]*structpb.Value{
		"id": structpb.NewStringValue("u2"),
	}})
	require.NoError(t, err)
	soloUser, err := anypb.New(&user.User{Id: "solo", Email: "solo@example.com"})
	require.NoError(t, err)

	_, err = legacy.Put(ctx, []*databroker.Record{
		{Type: "pomerium.io/DirectoryUser", Id: "u1", Data: dirU1},
		{Type: "pomerium.io/DirectoryUser", Id: "u2", Data: dirU2},
		{Type: "type.googleapis.com/user.User", Id: "solo", Data: soloUser},
	})
	require.NoError(t, err)

	wrapped := &modifiedAtOverrideBackend{
		Backend: legacy,
		overrides: map[string]time.Time{
			"pomerium.io/DirectoryUser\x00u1":       oldestDirTS,
			"pomerium.io/DirectoryUser\x00u2":       newerDirTS,
			"type.googleapis.com/user.User\x00solo": unattachedUserTS,
		},
	}

	store, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	defer store.Close()
	rev := statecas.NewRevocationList(store, time.Second, 30*time.Second, true)

	_, err = ImportFromLegacyWithOptions(ctx, wrapped, store, rev, ImportOptions{
		Shards:         1,
		SourceIdentity: "file:" + pebbleDir,
	})
	require.NoError(t, err)

	rs := statecas.NewRecordSnapshotStore(store, rev)
	snaps, err := rs.ListAllTypes(ctx)
	require.NoError(t, err)
	byType := make(map[string]statecas.RecordSnapshot, len(snaps))
	for _, s := range snaps {
		byType[s.Type] = s
	}

	require.Contains(t, byType, "pomerium.io/DirectoryUser")
	require.True(t, byType["pomerium.io/DirectoryUser"].SourceTime.Equal(oldestDirTS),
		"imported DirectoryUser source_time must be oldest modified_at (%s), got %s",
		oldestDirTS.Format(time.RFC3339), byType["pomerium.io/DirectoryUser"].SourceTime.Format(time.RFC3339))

	require.Contains(t, byType, "type.googleapis.com/user.User")
	require.True(t, byType["type.googleapis.com/user.User"].SourceTime.Equal(unattachedUserTS),
		"imported unattached user source_time must be oldest modified_at (%s), got %s",
		unattachedUserTS.Format(time.RFC3339), byType["type.googleapis.com/user.User"].SourceTime.Format(time.RFC3339))

	// Directory data older than 10m must be expired until the first `records publish`.
	_, err = rs.Lookup(ctx, "pomerium.io/DirectoryUser", "u1")
	require.ErrorIs(t, err, statecas.ErrEvidenceExpired,
		"imported directory snapshot older than 10m must be expired until first records publish")
}

func TestMigrate_S4_SourceIdentityRedactsPostgresCredentials(t *testing.T) {
	ctx := t.Context()
	secretUser := "pgadminuser"
	secretPass := "Sup3rS3cr3tPgPass99"
	secretQuery := "sslmode=require&application_name=secretapp"
	rawDSN := fmt.Sprintf("postgres://%s:%s@db.internal.example:5432/pomerium_prod?%s", secretUser, secretPass, secretQuery)

	assertNoLeaks := func(label, s string) {
		t.Helper()
		require.NotContains(t, s, secretUser, "%s leaked postgres username", label)
		require.NotContains(t, s, secretPass, "%s leaked postgres password", label)
		require.NotContains(t, s, "sslmode", "%s leaked postgres query", label)
		require.NotContains(t, s, "secretapp", "%s leaked postgres query value", label)
	}

	// 0. SanitizeSourceIdentity strips user, password, and query from URL and libpq DSNs.
	gotURL := SanitizeSourceIdentity("postgres", rawDSN)
	require.Equal(t, "postgres:db.internal.example:5432/pomerium_prod", gotURL)
	assertNoLeaks("SanitizeSourceIdentity URL", gotURL)

	gotKV := SanitizeSourceIdentity("postgres", fmt.Sprintf("host=db.internal.example port=5432 user=%s password=%s dbname=pomerium_prod sslmode=require application_name=secretapp", secretUser, secretPass))
	require.Equal(t, "postgres:db.internal.example:5432/pomerium_prod", gotKV)
	assertNoLeaks("SanitizeSourceIdentity KV", gotKV)

	// Quoted password containing spaces and "host=secret" must never leak or override host.
	quotedDSN := "host=real.db.internal port=5432 dbname=pomerium_prod user=pgadminuser password='a host=secret'"
	gotQuoted := SanitizeSourceIdentity("postgres", quotedDSN)
	require.Equal(t, "postgres:real.db.internal:5432/pomerium_prod", gotQuoted)
	require.NotContains(t, gotQuoted, "secret")
	require.NotContains(t, gotQuoted, "pgadminuser")

	// Unparseable postgres DSN must store postgres:<redacted>.
	require.Equal(t, "postgres:<redacted>", SanitizeSourceIdentity("postgres", "host=real.db.internal password='unterminated"))

	// 1. OpenLegacyBackendExisting error on bad/unreachable postgres DSN must never leak credentials.
	_, err := OpenLegacyBackendExisting(ctx, "postgres", rawDSN)
	require.Error(t, err)
	assertNoLeaks("OpenLegacyBackendExisting unreachable error", err.Error())

	_, err = OpenLegacyBackendExisting(ctx, "postgres", "postgres://"+secretUser+":"+secretPass+"@bad host:notaport/db?"+secretQuery)
	require.Error(t, err)
	assertNoLeaks("OpenLegacyBackendExisting parse error", err.Error())

	// 2. ImportFromLegacyWithOptions must store ONLY type, host and database name in
	// state/deployment.json even if a raw DSN was passed in SourceIdentity, and neither
	// the deployment record nor the summary JSON may contain user/password/query.
	pebbleDir := filepath.Join(t.TempDir(), "pebble")
	legacy, err := OpenLegacyBackend(ctx, "file", pebbleDir)
	require.NoError(t, err)
	defer legacy.Close()

	store, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	defer store.Close()
	rev := statecas.NewRevocationList(store, time.Second, 30*time.Second, true)

	sum, err := ImportFromLegacyWithOptions(ctx, legacy, store, rev, ImportOptions{
		Shards:         1,
		SourceIdentity: "import:postgres:" + rawDSN,
	})
	require.NoError(t, err)

	sumJSON, err := json.Marshal(sum)
	require.NoError(t, err)
	assertNoLeaks("Summary JSON", string(sumJSON))

	depObj, err := store.Get(ctx, statecas.DeploymentStateKey)
	require.NoError(t, err)
	assertNoLeaks("DeploymentState raw JSON", string(depObj.Data))

	var dep statecas.DeploymentState
	require.NoError(t, json.Unmarshal(depObj.Data, &dep))
	require.Equal(t, "postgres:db.internal.example:5432/pomerium_prod", dep.SourceIdentity)
}
