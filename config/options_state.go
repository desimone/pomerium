package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

// MaxStateRevocationStaleness is the hard upper bound on how long a replica may
// continue serving cached state without a complete revocation list poll (30s).
const MaxStateRevocationStaleness = 30 * time.Second

// StateOptions configures Pomerium Core's compare-and-swap state layer,
// key rotation, strict idle timeout, and offline/local inspection.
type StateOptions struct {
	// StateStorageDSN configures the shared CAS state store (memory://,
	// file:///path, s3://..., gs://..., azblob://...).
	StateStorageDSN string `mapstructure:"state_storage_dsn" yaml:"state_storage_dsn,omitempty"`
	// StateStoragePrefix namespaces keys inside a shared object bucket.
	StateStoragePrefix string `mapstructure:"state_storage_prefix" yaml:"state_storage_prefix,omitempty"`
	// StateEncryptionKeyID optionally names the active state encryption key ID.
	StateEncryptionKeyID string `mapstructure:"state_encryption_key_id" yaml:"state_encryption_key_id,omitempty"`
	// StateFallbackKeys maps retired key IDs to base64-encoded 32-byte keys for
	// zero-downtime key rotation.
	StateFallbackKeys map[string]string `mapstructure:"state_fallback_keys" yaml:"state_fallback_keys,omitempty"`
	// StateRevocationSyncInterval controls how frequently replicas poll the
	// CAS-managed revocation list (default 5s).
	StateRevocationSyncInterval time.Duration `mapstructure:"state_revocation_sync_interval" yaml:"state_revocation_sync_interval,omitempty"`
	// StateRevocationMaxStaleness is the maximum time a replica tolerates
	// without a complete revocation list poll before latching fail-closed
	// containment (default 30s).
	StateRevocationMaxStaleness time.Duration `mapstructure:"state_revocation_max_staleness" yaml:"state_revocation_max_staleness,omitempty"`
	// StateRevocationShards sets the number of denial-set objects (default 1:
	// revocations/crl.json; >1: revocations/shard-XX.json with per-shard freshness).
	StateRevocationShards int `mapstructure:"state_revocation_shards" yaml:"state_revocation_shards,omitempty"`
	// StateStrictIdleTimeout optionally enforces a shared session idle timeout
	// on stateful CAS sessions with an explicit bound.
	StateStrictIdleTimeout time.Duration `mapstructure:"state_strict_idle_timeout" yaml:"state_strict_idle_timeout,omitempty"`
	// InspectSocketPath optionally enables the local 0600 Unix domain socket
	// served for `pomerium inspect -o json`.
	InspectSocketPath string `mapstructure:"inspect_socket_path" yaml:"inspect_socket_path,omitempty"`
	// StateApprovalOperators lists user IDs or email addresses authorized to
	// approve or deny four-eyes requests via /.pomerium/api/v1/approvals.
	StateApprovalOperators []string `mapstructure:"state_approval_operators" yaml:"state_approval_operators,omitempty"`
}

// GetStateFallbackKeys decodes all configured fallback keys for key rotation.
func (o *StateOptions) GetStateFallbackKeys() (map[string][]byte, error) {
	if len(o.StateFallbackKeys) == 0 {
		return nil, nil
	}
	out := make(map[string][]byte, len(o.StateFallbackKeys))
	for id, raw := range o.StateFallbackKeys {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
		if err != nil || len(b) != 32 {
			return nil, fmt.Errorf("config: state_fallback_keys[%q] must be a 32-byte base64 key", id)
		}
		out[id] = b
	}
	return out, nil
}

// LoadOptionsFromConfig parses and validates configuration offline without
// allocating network ports, starting file watchers, or opening storage buckets.
func LoadOptionsFromConfig(configFile string) (*Options, error) {
	return newOptionsFromConfig(configFile)
}

// LegacyDataBrokerDisabled reports whether the legacy DataBroker service and
// RPCs must remain off for this deployment profile.
func (o *Options) LegacyDataBrokerDisabled() bool {
	return o != nil && o.DataBroker.StorageType == StorageNoneName
}

// ValidateStateCompatibility checks StateOptions syntax and cross-feature
// incompatibilities offline (for both startup and `pomerium validate`).
func (o *Options) ValidateStateCompatibility() error {
	dsn := strings.TrimSpace(o.StateStorageDSN)
	noneStorage := o.DataBroker.StorageType == StorageNoneName
	stateMode := noneStorage || dsn != ""

	if o.StateRevocationMaxStaleness < 0 || o.StateRevocationMaxStaleness > MaxStateRevocationStaleness {
		return fmt.Errorf("config: state_revocation_max_staleness must be between 0 and %s, got %s",
			MaxStateRevocationStaleness, o.StateRevocationMaxStaleness)
	}
	if o.StateRevocationSyncInterval < 0 || o.StateRevocationSyncInterval > MaxStateRevocationStaleness {
		return fmt.Errorf("config: state_revocation_sync_interval must be between 0 and %s, got %s",
			MaxStateRevocationStaleness, o.StateRevocationSyncInterval)
	}
	if o.StateRevocationMaxStaleness > 0 && o.StateRevocationSyncInterval > o.StateRevocationMaxStaleness {
		return fmt.Errorf("config: state_revocation_sync_interval (%s) must not exceed state_revocation_max_staleness (%s)",
			o.StateRevocationSyncInterval, o.StateRevocationMaxStaleness)
	}
	if o.StateRevocationShards < 0 || o.StateRevocationShards > 64 {
		return fmt.Errorf("config: state_revocation_shards must be in [0, 64], got %d", o.StateRevocationShards)
	}
	if _, err := o.GetStateFallbackKeys(); err != nil {
		return err
	}

	if !stateMode {
		return nil
	}

	if o.Enterprise.IsSet {
		return errors.New("config: databroker_storage_type=none and state_storage_dsn are not supported with Pomerium Enterprise Console; keep Console deployments on databroker_storage_type=memory or postgres")
	}
	if strings.TrimSpace(os.Getenv("POMERIUM_ZERO_TOKEN")) != "" {
		return errors.New("config: databroker_storage_type=none and state_storage_dsn are not supported in Pomerium Zero managed mode; keep Zero deployments on legacy DataBroker storage")
	}
	if noneStorage && dsn == "" {
		return errors.New("config: databroker_storage_type=none requires state_storage_dsn")
	}
	if dsn != "" && !noneStorage {
		return fmt.Errorf("config: state_storage_dsn requires databroker_storage_type=none (cannot combine with legacy databroker_storage_type=%q)", o.DataBroker.StorageType)
	}
	if svc := strings.TrimSpace(o.Services); svc != "" && svc != ServiceAll {
		return fmt.Errorf("config: databroker_storage_type=none requires single-binary services=all mode (split service mode %q is not supported)", svc)
	}
	if strings.TrimSpace(o.DataBroker.StorageConnectionString) != "" ||
		strings.TrimSpace(o.DataBroker.StorageConnectionStringFile) != "" ||
		strings.TrimSpace(o.DataBroker.ServiceURL) != "" ||
		len(o.DataBroker.ServiceURLs) > 0 ||
		strings.TrimSpace(o.DataBroker.InternalServiceURL) != "" ||
		o.DataBroker.ClusterNodeID.IsValid() ||
		o.DataBroker.ClusterLeaderID.IsValid() ||
		len(o.DataBroker.ClusterNodes) > 0 ||
		o.DataBroker.RaftBindAddress.IsValid() {
		return errors.New("config: databroker_storage_type=none and state_storage_dsn cannot be combined with legacy databroker_storage_connection_string, databroker_service_url, databroker_raft_bind_address, or databroker cluster settings")
	}
	if strings.TrimSpace(o.AuthenticateURLString) == "" && strings.TrimSpace(o.AuthenticateInternalURLString) == "" {
		return errors.New("config: databroker_storage_type=none requires an explicit self-hosted authenticate_service_url (implicit hosted authenticate flow is not supported)")
	}
	if o.UseStatelessAuthenticateFlow() {
		return errors.New("config: databroker_storage_type=none is not supported with hosted/stateless authenticate flow")
	}
	if strings.TrimSpace(o.SharedKey) == "" && strings.TrimSpace(o.SharedSecretFile) == "" {
		return errors.New("config: databroker_storage_type=none requires a configured shared_secret or shared_secret_file (process-random keys are not supported)")
	}
	key, err := o.GetSharedKey()
	if err != nil {
		return fmt.Errorf("config: invalid shared secret for state store: %w", err)
	}
	if len(key) != 32 {
		return fmt.Errorf("config: databroker_storage_type=none requires a 32-byte shared_secret, got %d bytes", len(key))
	}
	if err := validateStateStorageDSN(dsn); err != nil {
		return err
	}
	return nil
}

func validateStateStorageDSN(dsn string) error {
	if dsn == "memory://" {
		return errors.New("config: state_storage_dsn=memory:// is not supported; use file://, gs://, or s3://")
	}
	if strings.HasPrefix(dsn, "file://") {
		rest := strings.TrimPrefix(dsn, "file://")
		if pathPart, _, _ := strings.Cut(rest, "?"); strings.TrimSpace(pathPart) == "" {
			return errors.New("config: file:// state_storage_dsn requires a non-empty file path")
		}
		return nil
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return fmt.Errorf("config: invalid state_storage_dsn: %w", err)
	}
	switch u.Scheme {
	case "gs", "s3":
		if strings.TrimSpace(u.Host) == "" {
			return fmt.Errorf("config: %s:// state_storage_dsn requires a bucket name", u.Scheme)
		}
		return nil
	default:
		return fmt.Errorf("config: unsupported state_storage_dsn %q (supported schemes: file://, gs://, s3://)", dsn)
	}
}
