package authorize_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"

	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/telemetry/trace"
)

func TestAuditBucketAfterTestEnv(t *testing.T) {
	prev := otel.GetTracerProvider()
	defer otel.SetTracerProvider(prev)
	trace.UseGlobalPanicTracer()
	guard := otel.GetTracerProvider()
	t.Run("with-guard", TestTwoReplicaConvergenceBucket)
	require.Equal(t, guard, otel.GetTracerProvider())
}

func TestAuditConcurrentAndSequentialRefusal(t *testing.T) {
	const name = "multireplica-refusal-check"
	host, _, _ := startFakeGCSServer(t, name)
	t.Setenv("STORAGE_EMULATOR_HOST", host)
	st, err := statecas.OpenBlob(t.Context(), "gs://"+name, "audit")
	require.NoError(t, err)
	defer st.Close()
	rep, err := statecas.RunPreflight(t.Context(), st, "audit", 16)
	require.Error(t, err)
	require.NotNil(t, rep)
	t.Logf("C1 %d/%d, S4 passed=%v, failures=%d", rep.CreateRoundsPassed, rep.Rounds, rep.Sequential["S4_create_existing"], len(rep.Failures))
	require.Contains(t, rep.Sequential, "S4_create_existing")
	require.False(t, rep.Sequential["S4_create_existing"])
}
