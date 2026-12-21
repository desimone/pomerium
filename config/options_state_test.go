package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/volatiletech/null/v9"

	"github.com/pomerium/pomerium/pkg/cryptutil"
)

func validStateOptions(t *testing.T) *Options {
	t.Helper()
	t.Setenv("POMERIUM_ZERO_TOKEN", "")
	t.Setenv("DEBUG_FORCE_AUTHENTICATE_FLOW", "")
	opts := NewDefaultOptions()
	opts.AuthenticateURLString = "https://authenticate.localhost.pomerium.io"
	opts.SharedKey = cryptutil.NewBase64Key()
	opts.DataBroker.StorageType = StorageNoneName
	opts.StateStorageDSN = "file:///var/lib/pomerium/state.sqlite"
	return opts
}

func TestValidateStateCompatibility_RefusesZeroAndConsole(t *testing.T) {
	t.Run("refuses enterprise console with databroker_storage_type=none", func(t *testing.T) {
		opts := validStateOptions(t)
		opts.Enterprise.IsSet = true
		opts.Enterprise.Value.URL.IsSet = true
		opts.Enterprise.Value.URL.Value = "https://console.localhost.pomerium.io"

		err := opts.ValidateStateCompatibility()
		require.Error(t, err)
		require.Contains(t, err.Error(), "Enterprise Console")
	})

	t.Run("refuses zero managed mode with databroker_storage_type=none", func(t *testing.T) {
		opts := validStateOptions(t)
		t.Setenv("POMERIUM_ZERO_TOKEN", "test-zero-token")

		err := opts.ValidateStateCompatibility()
		require.Error(t, err)
		require.Contains(t, err.Error(), "Zero")
	})

	t.Run("allows self-hosted core with databroker_storage_type=none", func(t *testing.T) {
		opts := validStateOptions(t)
		require.NoError(t, opts.ValidateStateCompatibility())
	})

	t.Run("refuses hosted stateless authenticate flow with databroker_storage_type=none", func(t *testing.T) {
		opts := validStateOptions(t)
		opts.AuthenticateURLString = "https://authenticate.pomerium.app"

		err := opts.ValidateStateCompatibility()
		require.Error(t, err)
		require.Contains(t, err.Error(), "hosted/stateless authenticate")
	})

	t.Run("refuses split service mode with databroker_storage_type=none", func(t *testing.T) {
		opts := validStateOptions(t)
		opts.Services = ServiceAuthorize

		err := opts.ValidateStateCompatibility()
		require.Error(t, err)
		require.Contains(t, err.Error(), "split service mode")
	})

	t.Run("refuses remote databroker URL and cluster settings with databroker_storage_type=none", func(t *testing.T) {
		opts := validStateOptions(t)
		opts.DataBroker.ServiceURL = "https://databroker.example.com"

		err := opts.ValidateStateCompatibility()
		require.Error(t, err)
		require.Contains(t, err.Error(), "databroker_service_url")
	})

	t.Run("allows tailscale listeners in both WAL and HA bucket modes", func(t *testing.T) {
		opts := validStateOptions(t)
		opts.StateStorageDSN = "gs://example-bucket"
		opts.RuntimeFlags = RuntimeFlags{RuntimeFlagTailscale: true}
		opts.TailscaleListeners.IsSet = true
		opts.TailscaleListeners.Value = []TailscaleListenerSettings{{}}

		require.NoError(t, opts.ValidateStateCompatibility())
	})
}

func TestValidateStateCompatibility_S5_ProfileDSNsKeyAndStaleness(t *testing.T) {
	t.Run("refuses implicit hosted sign-in when authenticate_service_url is omitted", func(t *testing.T) {
		opts := validStateOptions(t)
		opts.AuthenticateURLString = ""
		opts.AuthenticateInternalURLString = ""

		err := opts.ValidateStateCompatibility()
		require.Error(t, err)
		require.Contains(t, err.Error(), "authenticate_service_url")
	})

	t.Run("refuses mixed postgres plus state_storage_dsn", func(t *testing.T) {
		opts := validStateOptions(t)
		opts.DataBroker.StorageType = StoragePostgresName
		opts.DataBroker.StorageConnectionString = "postgres://user:pass@localhost:5432/pomerium"

		err := opts.ValidateStateCompatibility()
		require.Error(t, err)
		require.Contains(t, err.Error(), "databroker_storage_type=none")
	})

	t.Run("refuses mixed default memory databroker plus state_storage_dsn", func(t *testing.T) {
		opts := validStateOptions(t)
		opts.DataBroker.StorageType = StorageInMemoryName

		err := opts.ValidateStateCompatibility()
		require.Error(t, err)
		require.Contains(t, err.Error(), "databroker_storage_type=none")
	})

	t.Run("refuses databroker_storage_connection_string with none", func(t *testing.T) {
		opts := validStateOptions(t)
		opts.DataBroker.StorageConnectionString = "postgres://user:pass@localhost:5432/pomerium"

		err := opts.ValidateStateCompatibility()
		require.Error(t, err)
		require.Contains(t, err.Error(), "databroker_storage_connection_string")
	})

	t.Run("refuses databroker_raft_bind_address with none", func(t *testing.T) {
		opts := validStateOptions(t)
		opts.DataBroker.RaftBindAddress = null.StringFrom("127.0.0.1:9000")

		err := opts.ValidateStateCompatibility()
		require.Error(t, err)
		require.Contains(t, err.Error(), "databroker_raft_bind_address")
	})

	t.Run("refuses process-random shared key in state mode", func(t *testing.T) {
		opts := validStateOptions(t)
		opts.SharedKey = ""
		opts.SharedSecretFile = ""

		err := opts.ValidateStateCompatibility()
		require.Error(t, err)
		require.Contains(t, err.Error(), "shared_secret")
	})

	t.Run("refuses state_revocation_max_staleness above 30s", func(t *testing.T) {
		opts := validStateOptions(t)
		opts.StateRevocationMaxStaleness = 31 * time.Second

		err := opts.ValidateStateCompatibility()
		require.Error(t, err)
		require.Contains(t, err.Error(), "state_revocation_max_staleness")

		opts.StateRevocationMaxStaleness = 30 * time.Second
		require.NoError(t, opts.ValidateStateCompatibility())
	})

	t.Run("accepts file, gs and s3 only; refuses azblob, bare paths and production memory", func(t *testing.T) {
		for _, okDSN := range []string{
			"file:///var/lib/pomerium/state.sqlite",
			"gs://prod-bucket",
			"s3://prod-bucket?region=us-east-1",
		} {
			opts := validStateOptions(t)
			opts.StateStorageDSN = okDSN
			require.NoError(t, opts.ValidateStateCompatibility(), "dsn=%s", okDSN)
		}

		for _, badDSN := range []string{
			"memory://",
			"azblob://container",
			"/var/lib/pomerium/state.sqlite",
			"file://",
			"gs://",
			"s3://",
			"http://example.com/bucket",
		} {
			opts := validStateOptions(t)
			opts.StateStorageDSN = badDSN
			require.Error(t, opts.ValidateStateCompatibility(), "dsn=%s should fail", badDSN)
		}
	})
}
