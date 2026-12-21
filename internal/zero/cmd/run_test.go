package cmd

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/pomerium/pomerium/pkg/cryptutil"
)

func TestRefuseNewStateStoreInZero_PropagatesMixedFileSettings(t *testing.T) {
	t.Run("allows clean zero config file", func(t *testing.T) {
		t.Setenv("POMERIUM_ZERO_TOKEN", "zero-token")
		t.Setenv("DATABROKER_STORAGE_TYPE", "")
		t.Setenv("STATE_STORAGE_DSN", "")

		fp := filepath.Join(t.TempDir(), "zero.yaml")
		require.NoError(t, os.WriteFile(fp, []byte("token: zero-token\n"), 0o600))
		require.NoError(t, refuseNewStateStoreInZero(fp))
	})

	t.Run("refuses env zero token combined with state_storage_dsn in config file", func(t *testing.T) {
		t.Setenv("POMERIUM_ZERO_TOKEN", "zero-token")
		t.Setenv("DATABROKER_STORAGE_TYPE", "")
		t.Setenv("STATE_STORAGE_DSN", "")

		fp := filepath.Join(t.TempDir(), "mixed.yaml")
		cfg := "authenticate_service_url: https://authenticate.localhost.pomerium.io\n" +
			"shared_secret: " + cryptutil.NewBase64Key() + "\n" +
			"databroker_storage_type: none\n" +
			"state_storage_dsn: file:///tmp/pomerium-zero-mixed.sqlite\n"
		require.NoError(t, os.WriteFile(fp, []byte(cfg), 0o600))

		err := refuseNewStateStoreInZero(fp)
		require.Error(t, err)
		require.Contains(t, err.Error(), "Zero")
	})
}
