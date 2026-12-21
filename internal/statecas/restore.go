package statecas

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// RestorePostBackupBlockWarning is printed by restore commands to remind
// operators that post-backup user containment blocks are absent from the
// backup snapshot and must be re-applied.
const RestorePostBackupBlockWarning = "WARNING: administrator user blocks (containment) made after the backup are not in the restored state and must be applied again."

// RestoreOptions configures post-restore cutoff and credential disabling.
type RestoreOptions struct {
	// KeepServiceAccountsAndDevices leaves restored service accounts and device
	// approvals enabled. Leave false unless the operator verified that no
	// service account or device was revoked after the backup.
	KeepServiceAccountsAndDevices bool
	// CutoffTime overrides the global restore cutoff timestamp (defaults to
	// time.Now().UTC()).
	CutoffTime time.Time
}

// RestoreResult reports the exact cutoff, disabled credentials, and operator
// warning emitted after a SQLite restore or bucket restore cutoff.
type RestoreResult struct {
	RestoreCutoff               time.Time `json:"restore_cutoff"`
	Shards                      int       `json:"shards"`
	DisabledServiceAccountIDs   []string  `json:"disabled_service_account_ids,omitempty"`
	DisabledDeviceEnrollmentIDs []string  `json:"disabled_device_enrollment_ids,omitempty"`
	KeptServiceAccountsDevices  bool      `json:"kept_service_accounts_and_devices,omitempty"`
	Warning                     string    `json:"warning"`
}

func detectRevocationShards(ctx context.Context, store Store) (int, error) {
	entries, err := store.List(ctx, "revocations/", "", 128)
	if err != nil {
		return 0, err
	}
	shardCount := 0
	hasSingle := false
	for _, e := range entries {
		if e.Key == DefaultCRLKey {
			hasSingle = true
		} else if strings.HasPrefix(e.Key, "revocations/shard-") && strings.HasSuffix(e.Key, ".json") {
			shardCount++
		}
	}
	if shardCount > 0 {
		return shardCount, nil
	}
	if hasSingle {
		return 1, nil
	}
	return 1, nil
}

func isEncryptedStoreContent(ctx context.Context, store Store) bool {
	for _, key := range []string{DefaultCRLKey, "revocations/shard-00.json", DeploymentStateKey} {
		obj, err := store.Get(ctx, key)
		if err == nil && len(obj.Data) >= len(envelopeMagic) {
			return bytes.HasPrefix(obj.Data, envelopeMagic)
		}
	}
	entries, err := store.List(ctx, "", "", 16)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Key, "_preflight/") {
			continue
		}
		obj, gerr := store.Get(ctx, e.Key)
		if gerr == nil && len(obj.Data) >= len(envelopeMagic) {
			return bytes.HasPrefix(obj.Data, envelopeMagic)
		}
	}
	return false
}

// ApplyRestoreCutoff enforces post-restore safety on any restored SQLite or
// bucket store before Core is allowed to serve traffic:
//  0. Marks state/deployment.json as restore_in_progress=true (completed=false)
//     so Core refuses to start if step 1 fails or is interrupted.
//  1. Writes a global cutoff at restore time across all revocation shards so
//     every pre-restore browser session, provider token, and MCP token is refused.
//  2. Unless opts.KeepServiceAccountsAndDevices is set, disables every active
//     service account and device enrollment approval and returns their IDs.
//  3. Marks state/deployment.json completed=true with restore_cutoff LAST.
func ApplyRestoreCutoff(ctx context.Context, store Store, shards int, opts RestoreOptions) (*RestoreResult, error) {
	if store == nil {
		return nil, errors.New("statecas: store is required")
	}
	if shards <= 0 {
		detected, err := detectRevocationShards(ctx, store)
		if err != nil {
			return nil, fmt.Errorf("statecas: detect revocation shards: %w", err)
		}
		shards = detected
	}
	cutoff := opts.CutoffTime.UTC()
	if cutoff.IsZero() {
		cutoff = time.Now().UTC()
	}

	// Step 0: mark restore in progress BEFORE writing cutoff so Core refuses
	// to start if step 1 fails or crashes partway through.
	if err := MarkRestoreInProgress(ctx, store); err != nil {
		return nil, fmt.Errorf("statecas: mark restore in progress: %w", err)
	}

	// Step 1: load current revocation shards and apply global cutoff across all shards.
	rev := NewShardedRevocationList(store, shards, time.Second, 30*time.Second, true)
	if _, err := rev.SyncOnce(ctx); err != nil {
		return nil, fmt.Errorf("statecas: sync revocation list for restore cutoff: %w", err)
	}
	if err := rev.RevokeAllBefore(ctx, cutoff, "state restore cutoff"); err != nil {
		return nil, fmt.Errorf("statecas: write global restore cutoff: %w", err)
	}

	res := &RestoreResult{
		RestoreCutoff:              cutoff,
		Shards:                     shards,
		KeptServiceAccountsDevices: opts.KeepServiceAccountsAndDevices,
		Warning:                    RestorePostBackupBlockWarning,
	}

	// Step 2: disable restored service accounts and device approvals unless the
	// operator explicitly opted in to keeping all of them.
	if !opts.KeepServiceAccountsAndDevices {
		saStore := &ServiceAccountStore{Store: store}
		saIDs, err := saStore.DisableAll(ctx)
		if err != nil {
			return nil, fmt.Errorf("statecas: disable restored service accounts: %w", err)
		}
		slices.Sort(saIDs)
		res.DisabledServiceAccountIDs = saIDs

		devStore := NewDeviceStore(store, nil)
		devIDs, err := devStore.DisableAllApprovals(ctx)
		if err != nil {
			return nil, fmt.Errorf("statecas: disable restored device approvals: %w", err)
		}
		slices.Sort(devIDs)
		res.DisabledDeviceEnrollmentIDs = devIDs
	}

	// Step 3: record completion LAST so Core can verify step 1 finished.
	if err := MarkRestoreComplete(ctx, store, rev.Epoch(), shards, cutoff); err != nil {
		return nil, fmt.Errorf("statecas: mark restore complete: %w", err)
	}

	return res, nil
}

// RestoreEncryptedBackupWithOptions decrypts an SCV1 encrypted SQLite backup
// into a fresh local directory, verifies PRAGMA integrity_check, and applies
// the mandatory post-restore global cutoff and service-account/device disabling
// before returning the usable store.
func RestoreEncryptedBackupWithOptions(
	ctx context.Context,
	backupPath, targetDir string,
	ring *KeyRing,
	opts RestoreOptions,
) (*SQLiteStore, *RestoreResult, error) {
	if ring == nil {
		return nil, nil, errors.New("statecas: restore encrypted backup requires a key ring")
	}
	sealed, err := os.ReadFile(backupPath)
	if err != nil {
		return nil, nil, fmt.Errorf("statecas: read encrypted backup: %w", err)
	}
	plain, _, err := ring.Open(sqliteBackupAAD, sealed)
	if err != nil {
		return nil, nil, fmt.Errorf("statecas: decrypt backup: %w", err)
	}
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("statecas: mkdir restore target: %w", err)
	}
	if err := rejectIncompatiblePebbleDir(targetDir); err != nil {
		return nil, nil, err
	}
	dbPath := filepath.Join(targetDir, "state.db")
	if _, statErr := os.Stat(dbPath); statErr == nil {
		return nil, nil, fmt.Errorf("%w: restore target %q already contains state.db", ErrIncompatibleStoreFormat, targetDir)
	}
	if err := os.WriteFile(dbPath, plain, 0o600); err != nil {
		return nil, nil, fmt.Errorf("statecas: write restored state.db: %w", err)
	}
	st, err := OpenSQLite("file://" + targetDir)
	if err != nil {
		_ = os.Remove(dbPath)
		return nil, nil, err
	}
	var integrity string
	if err := st.db.QueryRowContext(ctx, `PRAGMA integrity_check`).Scan(&integrity); err != nil || integrity != "ok" {
		_ = st.Close()
		_ = os.Remove(dbPath)
		return nil, nil, fmt.Errorf("statecas: restored sqlite integrity_check=%q err=%w", integrity, err)
	}

	var opStore Store = st
	if isEncryptedStoreContent(ctx, st) {
		opStore = WrapEncrypted(st, ring)
	}
	res, err := ApplyRestoreCutoff(ctx, opStore, 0, opts)
	if err != nil {
		_ = st.Close()
		return nil, nil, err
	}
	return st, res, nil
}
