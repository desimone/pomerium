package statecas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// DeploymentStateKey stores the installation/migration completion marker.
	// Both `pomerium-migrate init-state` and `import-legacy` write this object
	// LAST so Core refuses to start against an uninitialized or half-migrated
	// target.
	DeploymentStateKey = "state/deployment.json"
)

var (
	// ErrDeploymentIncomplete indicates the state store is missing its
	// completion marker or was left incomplete by an interrupted migration.
	ErrDeploymentIncomplete = errors.New("statecas: deployment initialization or migration incomplete")
	// ErrTargetNotFresh indicates an initialization or import targeted a store
	// that already contains state objects.
	ErrTargetNotFresh = errors.New("statecas: target state store is not fresh")
)

// DeploymentState records the verified initialization, migration, or restore
// completion metadata for a statecas deployment.
type DeploymentState struct {
	Version           int        `json:"version"`
	Epoch             string     `json:"epoch"`
	RevocationShards  int        `json:"revocation_shards"`
	PrimaryKeyID      string     `json:"primary_key_id,omitempty"`
	SourceIdentity    string     `json:"source_identity,omitempty"`
	Completed         bool       `json:"completed"`
	CompletedAt       time.Time  `json:"completed_at"`
	RestoreInProgress bool       `json:"restore_in_progress,omitempty"`
	RestoreCutoff     *time.Time `json:"restore_cutoff,omitempty"`
}

// IsTargetFresh reports whether store contains no existing state objects
// (ignoring transient `_preflight/` capability-check objects).
func IsTargetFresh(ctx context.Context, store Store) (bool, string, error) {
	if store == nil {
		return false, "", errors.New("statecas: store is required")
	}
	var cursor string
	for {
		entries, err := store.List(ctx, "", cursor, 64)
		if err != nil {
			return false, "", err
		}
		for _, e := range entries {
			cursor = e.Key
			if strings.HasPrefix(e.Key, "_preflight/") {
				continue
			}
			return false, e.Key, nil
		}
		if len(entries) < 64 {
			break
		}
	}
	return true, "", nil
}

// WriteDeploymentComplete writes the final completion marker via PutIfNoneMatch.
func WriteDeploymentComplete(ctx context.Context, store Store, state DeploymentState) error {
	if store == nil {
		return errors.New("statecas: store is required")
	}
	if state.Version == 0 {
		state.Version = 1
	}
	if state.RevocationShards < 1 {
		state.RevocationShards = 1
	}
	if state.Epoch == "" {
		return errors.New("statecas: deployment epoch is required")
	}
	if !state.Completed {
		return errors.New("statecas: completion marker must have completed=true")
	}
	if state.CompletedAt.IsZero() {
		state.CompletedAt = time.Now().UTC()
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	_, err = store.PutIfNoneMatch(ctx, DeploymentStateKey, raw)
	return err
}

// UpdateDeploymentPrimaryKeyID updates PrimaryKeyID in state/deployment.json if
// the completion marker exists (used after offline key rotation).
func UpdateDeploymentPrimaryKeyID(ctx context.Context, store Store, keyID string) error {
	if store == nil {
		return errors.New("statecas: store is required")
	}
	obj, err := store.Get(ctx, DeploymentStateKey)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	var ds DeploymentState
	if err := json.Unmarshal(obj.Data, &ds); err != nil {
		return fmt.Errorf("decode %s: %w", DeploymentStateKey, err)
	}
	if ds.PrimaryKeyID == keyID {
		return nil
	}
	ds.PrimaryKeyID = keyID
	raw, err := json.Marshal(ds)
	if err != nil {
		return err
	}
	_, err = store.PutIfMatch(ctx, DeploymentStateKey, obj.Version, raw)
	return err
}

// MarkRestoreInProgress marks state/deployment.json as incomplete before a
// restore cutoff runs so Core refuses to start if step 1 fails or is aborted.
func MarkRestoreInProgress(ctx context.Context, store Store) error {
	if store == nil {
		return errors.New("statecas: store is required")
	}
	for range 6 {
		obj, err := store.Get(ctx, DeploymentStateKey)
		var ds DeploymentState
		var ver string
		switch {
		case errors.Is(err, ErrNotFound):
			ds = DeploymentState{Version: 1}
		case err != nil:
			return fmt.Errorf("read %s: %w", DeploymentStateKey, err)
		default:
			if uerr := json.Unmarshal(obj.Data, &ds); uerr != nil {
				return fmt.Errorf("decode %s: %w", DeploymentStateKey, uerr)
			}
			ver = obj.Version
		}
		ds.Completed = false
		ds.RestoreInProgress = true
		raw, merr := json.Marshal(ds)
		if merr != nil {
			return merr
		}
		if ver == "" {
			_, err = store.PutIfNoneMatch(ctx, DeploymentStateKey, raw)
		} else {
			_, err = store.PutIfMatch(ctx, DeploymentStateKey, ver, raw)
		}
		if errors.Is(err, ErrConflict) {
			continue
		}
		return err
	}
	return ErrConflict
}

// MarkRestoreComplete clears RestoreInProgress, records RestoreCutoff, and
// marks state/deployment.json completed AFTER step 1 succeeds across all shards.
func MarkRestoreComplete(ctx context.Context, store Store, epoch string, shards int, cutoff time.Time) error {
	if store == nil {
		return errors.New("statecas: store is required")
	}
	if shards < 1 {
		shards = 1
	}
	cutoffUTC := cutoff.UTC()
	for range 6 {
		obj, err := store.Get(ctx, DeploymentStateKey)
		var ds DeploymentState
		var ver string
		switch {
		case errors.Is(err, ErrNotFound):
			ds = DeploymentState{Version: 1}
		case err != nil:
			return fmt.Errorf("read %s: %w", DeploymentStateKey, err)
		default:
			if uerr := json.Unmarshal(obj.Data, &ds); uerr != nil {
				return fmt.Errorf("decode %s: %w", DeploymentStateKey, uerr)
			}
			ver = obj.Version
		}
		if ds.Version == 0 {
			ds.Version = 1
		}
		if epoch != "" {
			ds.Epoch = epoch
		}
		ds.RevocationShards = shards
		ds.RestoreInProgress = false
		ds.RestoreCutoff = &cutoffUTC
		ds.Completed = true
		ds.CompletedAt = cutoffUTC
		raw, merr := json.Marshal(ds)
		if merr != nil {
			return merr
		}
		if ver == "" {
			_, err = store.PutIfNoneMatch(ctx, DeploymentStateKey, raw)
		} else {
			_, err = store.PutIfMatch(ctx, DeploymentStateKey, ver, raw)
		}
		if errors.Is(err, ErrConflict) {
			continue
		}
		return err
	}
	return ErrConflict
}

// VerifyDeploymentReady checks that store carries a valid completed deployment
// marker matching the configured shard count and revocation epoch.
func VerifyDeploymentReady(ctx context.Context, store Store, expectedShards int, expectedEpoch string) (*DeploymentState, error) {
	if store == nil {
		return nil, errors.New("statecas: store is required")
	}
	obj, err := store.Get(ctx, DeploymentStateKey)
	if errors.Is(err, ErrNotFound) {
		return nil, fmt.Errorf("%w: missing %s (run pomerium-migrate init-state or complete import-legacy)", ErrDeploymentIncomplete, DeploymentStateKey)
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", DeploymentStateKey, err)
	}
	var ds DeploymentState
	if err := json.Unmarshal(obj.Data, &ds); err != nil {
		return nil, fmt.Errorf("%w: decode %s: %w", ErrDeploymentIncomplete, DeploymentStateKey, err)
	}
	if ds.RestoreInProgress {
		return nil, fmt.Errorf("%w: %s has restore_in_progress=true (run pomerium-migrate restore-cutoff to finish restore cutoff)", ErrDeploymentIncomplete, DeploymentStateKey)
	}
	if !ds.Completed || ds.Epoch == "" {
		return nil, fmt.Errorf("%w: %s is not marked completed", ErrDeploymentIncomplete, DeploymentStateKey)
	}
	if expectedShards <= 0 {
		expectedShards = 1
	}
	if ds.RevocationShards != expectedShards {
		return nil, fmt.Errorf("%w: deployment has %d revocation shard(s), config expects %d", ErrDeploymentIncomplete, ds.RevocationShards, expectedShards)
	}
	if expectedEpoch != "" && ds.Epoch != expectedEpoch {
		return nil, fmt.Errorf("%w: deployment epoch %q does not match revocation epoch %q", ErrDeploymentIncomplete, ds.Epoch, expectedEpoch)
	}
	return &ds, nil
}

// VerifyDeploymentReadyWithRevocations verifies state/deployment.json AND, when
// a restore cutoff was recorded, verifies every revocation shard carries a
// GlobalCutoff at or after RestoreCutoff.
func VerifyDeploymentReadyWithRevocations(ctx context.Context, store Store, rev *RevocationList) (*DeploymentState, error) {
	if rev == nil {
		return nil, errors.New("statecas: revocation list is required")
	}
	ds, err := VerifyDeploymentReady(ctx, store, rev.ShardCount(), rev.Epoch())
	if err != nil {
		return nil, err
	}
	if ds.RestoreCutoff != nil {
		gc := rev.GlobalCutoff()
		if gc == nil || gc.NotBefore.Before(*ds.RestoreCutoff) {
			return nil, fmt.Errorf("%w: revocation shards missing restore cutoff %s (run pomerium-migrate restore-cutoff)",
				ErrDeploymentIncomplete, ds.RestoreCutoff.Format(time.RFC3339))
		}
	}
	return ds, nil
}
