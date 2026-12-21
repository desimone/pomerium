package tsrouter

import (
	"testing"

	"github.com/stretchr/testify/require"
	"tailscale.com/ipn"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/nullable"
)

func TestStateCASTSListenerStateStore_ReadWriteDeleteAcrossReplicas(t *testing.T) {
	ctx := t.Context()
	st, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })

	liA := &tsListener{Settings: config.TailscaleListenerSettings{Hostname: nullable.Value[string]{Value: "app.ts.net", IsSet: true}}}
	liB := &tsListener{Settings: config.TailscaleListenerSettings{Hostname: nullable.Value[string]{Value: "app.ts.net", IsSet: true}}}
	storeA := newStateCASTSListenerStateStore(ctx, liA, st)
	storeB := newStateCASTSListenerStateStore(ctx, liB, st)
	key := ipn.StateKey("_machinekey")

	_, err = storeA.ReadState(key)
	require.ErrorIs(t, err, ipn.ErrStateNotExist)

	require.NoError(t, storeA.WriteState(key, []byte(`{"node":"key-1"}`)))
	got, err := storeB.ReadState(key)
	require.NoError(t, err)
	require.Equal(t, []byte(`{"node":"key-1"}`), got)

	require.NoError(t, storeB.WriteState(key, []byte(`{"node":"key-2"}`)))
	got, err = storeA.ReadState(key)
	require.NoError(t, err)
	require.Equal(t, []byte(`{"node":"key-2"}`), got)

	// Empty write deletes state (matching tsListenerStateStore semantics).
	require.NoError(t, storeA.WriteState(key, nil))
	_, err = storeB.ReadState(key)
	require.ErrorIs(t, err, ipn.ErrStateNotExist)
}
