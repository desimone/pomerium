package tsrouter

import (
	"path/filepath"

	"github.com/pomerium/pomerium/internal/fileutil"
	"github.com/pomerium/pomerium/internal/statecas"
)

type tsRouterConfig struct {
	directory  string
	stateStore statecas.Store
	replicaID  string
}

// An Option customizes the config.
type Option func(cfg *tsRouterConfig)

// WithDirectory sets the directory to use the tsrouter.
func WithDirectory(directory string) Option {
	return func(cfg *tsRouterConfig) {
		cfg.directory = directory
	}
}

// WithStateStore configures tsrouter to store tailscale.com/ipn/state and
// acquire exclusive per-hostname leases using statecas.Store without DataBroker.
func WithStateStore(store statecas.Store, replicaID string) Option {
	return func(cfg *tsRouterConfig) {
		cfg.stateStore = store
		cfg.replicaID = replicaID
	}
}

func getTSRouterConfig(options ...Option) *tsRouterConfig {
	cfg := new(tsRouterConfig)
	WithDirectory(filepath.Join(fileutil.DataDir(), "tsrouter"))(cfg)
	for _, option := range options {
		option(cfg)
	}
	return cfg
}
