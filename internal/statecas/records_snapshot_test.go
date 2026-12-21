package statecas

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestRecordSnapshotStore_DirectoryCustomAndCIDR(t *testing.T) {
	ctx := t.Context()
	st, err := OpenSQLite("memory://")
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	rev := NewRevocationList(st, time.Second, 5*time.Second, false)
	require.NoError(t, rev.Bootstrap(ctx))

	rs := NewRecordSnapshotStore(st, rev)

	// Unpublished type is authoritatively missing (ErrRecordTypeMissing).
	_, err = rs.Lookup(ctx, "pomerium.io/DirectoryUser", "alice")
	require.ErrorIs(t, err, ErrRecordTypeMissing)

	t0 := time.Now().UTC()
	// Publish DirectoryUser and custom CIDR table.
	rev1, err := rs.Publish(ctx, "pomerium.io/DirectoryUser", map[string]json.RawMessage{
		"alice": json.RawMessage(`{"id":"alice","email":"alice@example.com","group_ids":["eng","sre"]}`),
	}, "", t0)
	require.NoError(t, err)
	require.Equal(t, uint64(1), rev1)

	rec, err := rs.Lookup(ctx, "pomerium.io/DirectoryUser", "alice")
	require.NoError(t, err)
	var m structpb.Struct
	require.NoError(t, rec.GetData().UnmarshalTo(&m))
	require.Equal(t, "alice@example.com", m.AsMap()["email"])

	// Publish IP/CIDR table with overlapping prefixes; verify longest-prefix match.
	_, err = rs.Publish(ctx, "example.com/IPIntel", map[string]json.RawMessage{
		"broad":  json.RawMessage(`{"cidr":"10.0.0.0/8","tier":"internal"}`),
		"narrow": json.RawMessage(`{"cidr":"10.99.4.0/24","tier":"prod-vpn"}`),
		"v6":     json.RawMessage(`{"cidr":"2001:db8:abcd::/48","tier":"ipv6-corp"}`),
	}, "cidr", t0)
	require.NoError(t, err)

	recBroad, err := rs.Lookup(ctx, "example.com/IPIntel", "10.1.2.3")
	require.NoError(t, err)
	require.Equal(t, "broad", recBroad.GetId())

	recNarrow, err := rs.Lookup(ctx, "example.com/IPIntel", "10.99.4.42")
	require.NoError(t, err)
	require.Equal(t, "narrow", recNarrow.GetId())

	recV6, err := rs.Lookup(ctx, "example.com/IPIntel", "2001:db8:abcd::7")
	require.NoError(t, err)
	require.Equal(t, "v6", recV6.GetId())

	_, err = rs.Lookup(ctx, "example.com/IPIntel", "192.0.2.1")
	require.ErrorIs(t, err, ErrNotFound)

	types, err := rs.ListTypes(ctx)
	require.NoError(t, err)
	require.Len(t, types, 2)

	require.NoError(t, rs.DeleteType(ctx, "example.com/IPIntel", t0.Add(time.Second)))
	_, err = rs.Lookup(ctx, "example.com/IPIntel", "10.99.4.42")
	require.True(t, errors.Is(err, ErrRecordTypeMissing))

	// DeleteType preserves a deleted marker so ListTypes hides the deleted type
	// and ListAllTypes surfaces the tombstone.
	activeTypes, err := rs.ListTypes(ctx)
	require.NoError(t, err)
	require.Len(t, activeTypes, 1)
	require.Equal(t, "pomerium.io/DirectoryUser", activeTypes[0].Type)

	allTypes, err := rs.ListAllTypes(ctx)
	require.NoError(t, err)
	require.Len(t, allTypes, 2)
	var sawTombstone bool
	for _, s := range allTypes {
		if s.Type == "example.com/IPIntel" && s.DeletedAt != nil {
			sawTombstone = true
		}
	}
	require.True(t, sawTombstone, "expected DeletedAt tombstone in ListAllTypes")

	// Undecodable snapshot must fail ListTypes / ListAllTypes rather than being skipped.
	_, err = st.PutIfNoneMatch(ctx, "records/snapshots/corrupt.enc", []byte("{not-valid-json"))
	require.NoError(t, err)
	_, err = rs.ListTypes(ctx)
	require.Error(t, err)
	_, err = rs.ListAllTypes(ctx)
	require.Error(t, err)
}

func TestRecordSnapshotStore_FailsClosedWhenRevocationsNotReady(t *testing.T) {
	ctx := t.Context()
	st, err := OpenSQLite("memory://")
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	// Unbootstrapped revocation list -> Ready() == false
	rev := NewRevocationList(st, time.Second, 5*time.Second, true)
	rs := NewRecordSnapshotStore(st, rev)

	_, err = rs.Lookup(ctx, "pomerium.io/DirectoryUser", "alice")
	require.ErrorIs(t, err, ErrRevocationNotReady)
}
