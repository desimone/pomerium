// Command pomerium-migrate manages state initialization, key rotation, and
// encrypted SQLite backup/restore for statecas deployments.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/volatiletech/null/v9"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/internal/statemigrate"
	"github.com/pomerium/pomerium/internal/version"
	"github.com/pomerium/pomerium/pkg/cryptutil"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/webauthnutil"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: pomerium-migrate init-state | backup-sqlite | restore-sqlite | restore-cutoff | rotate-keys | import-legacy | service-account | device | records")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "version", "--version", "-version":
		fmt.Println(version.FullVersion())
		return
	case "init-state":
		err = initState()
	case "backup-sqlite":
		err = runBackupSQLite(os.Args[2:])
	case "restore-sqlite":
		err = runRestoreSQLite(os.Args[2:])
	case "restore-cutoff":
		err = runRestoreCutoff(os.Args[2:])
	case "rotate-keys":
		err = runRotateKeys(os.Args[2:])
	case "import-legacy":
		err = runImportLegacy(os.Args[2:])
	case "service-account":
		err = runServiceAccount(os.Args[2:])
	case "device":
		err = runDevice(os.Args[2:])
	case "records":
		err = runRecords(os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, "usage: pomerium-migrate init-state | backup-sqlite | restore-sqlite | restore-cutoff | rotate-keys | import-legacy | service-account | device | records")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func decodeSharedSecret() ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv("SHARED_SECRET")))
	if err != nil || len(key) != 32 {
		return nil, errors.New("SHARED_SECRET must be a 32-byte base64-encoded key")
	}
	return key, nil
}

type migrateStorageConfig struct {
	DSN             string
	Prefix          string
	EncryptionKey   []byte
	EncryptionKeyID string
	FallbackKeys    map[string][]byte
	Shards          int
}

// loadMigrateStorageConfig shares one storage/key/shard loader across all
// pomerium-migrate subcommands (S4 / B6).
func loadMigrateStorageConfig(overrideDSN, overridePrefix string) (migrateStorageConfig, error) {
	key, err := decodeSharedSecret()
	if err != nil {
		return migrateStorageConfig{}, err
	}
	dsn := strings.TrimSpace(overrideDSN)
	if dsn == "" {
		dsn = strings.TrimSpace(os.Getenv("STATE_STORAGE_DSN"))
	}
	prefix := overridePrefix
	if prefix == "" {
		prefix = os.Getenv("STATE_STORAGE_PREFIX")
	}
	shards := 1
	if raw := strings.TrimSpace(os.Getenv("STATE_REVOCATION_SHARDS")); raw != "" {
		shards, err = strconv.Atoi(raw)
		if err != nil || shards < 1 || shards > 64 {
			return migrateStorageConfig{}, fmt.Errorf("invalid STATE_REVOCATION_SHARDS %q (must be 1..64)", raw)
		}
	}
	var fallbackKeys map[string][]byte
	if rawFB := strings.TrimSpace(os.Getenv("STATE_FALLBACK_KEYS")); rawFB != "" {
		fallbackKeys = make(map[string][]byte)
		for pair := range strings.SplitSeq(rawFB, ",") {
			pair = strings.TrimSpace(pair)
			if pair == "" {
				continue
			}
			id, b64, ok := strings.Cut(pair, ":")
			if !ok || strings.TrimSpace(id) == "" || strings.TrimSpace(b64) == "" {
				return migrateStorageConfig{}, fmt.Errorf("invalid STATE_FALLBACK_KEYS entry %q (expected key_id:base64)", pair)
			}
			fb, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
			if derr != nil || len(fb) != 32 {
				return migrateStorageConfig{}, fmt.Errorf("invalid fallback key %q: must be 32-byte base64", strings.TrimSpace(id))
			}
			fallbackKeys[strings.TrimSpace(id)] = fb
		}
	}
	return migrateStorageConfig{
		DSN:             dsn,
		Prefix:          prefix,
		EncryptionKey:   key,
		EncryptionKeyID: strings.TrimSpace(os.Getenv("STATE_ENCRYPTION_KEY_ID")),
		FallbackKeys:    fallbackKeys,
		Shards:          shards,
	}, nil
}

func (c migrateStorageConfig) openOptions() statecas.OpenOptions {
	return statecas.OpenOptions{
		Prefix:          c.Prefix,
		EncryptionKey:   c.EncryptionKey,
		EncryptionKeyID: c.EncryptionKeyID,
		FallbackKeys:    c.FallbackKeys,
	}
}

func initState() error {
	cfg, err := loadMigrateStorageConfig("", "")
	if err != nil || cfg.DSN == "" || cfg.DSN == "memory://" {
		return errors.New("set SHARED_SECRET and a persistent STATE_STORAGE_DSN, plus STATE_STORAGE_PREFIX if configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	store, err := statecas.Open(ctx, cfg.DSN, cfg.openOptions())
	if err != nil {
		return err
	}
	defer store.Close()
	fresh, existingKey, err := statecas.IsTargetFresh(ctx, store)
	if err != nil {
		return err
	}
	if !fresh {
		return fmt.Errorf("%w: found existing object %q", statecas.ErrTargetNotFresh, existingKey)
	}
	rev := statecas.NewShardedRevocationList(store, cfg.Shards, time.Second, 30*time.Second, true)
	if err := rev.Bootstrap(ctx); err != nil {
		return err
	}
	return statecas.WriteDeploymentComplete(ctx, store, statecas.DeploymentState{
		Version:          1,
		Epoch:            rev.Epoch(),
		RevocationShards: cfg.Shards,
		PrimaryKeyID:     cfg.EncryptionKeyID,
		SourceIdentity:   "init-state",
		Completed:        true,
		CompletedAt:      time.Now().UTC(),
	})
}

func runBackupSQLite(args []string) error {
	fs := flag.NewFlagSet("backup-sqlite", flag.ContinueOnError)
	srcDir := fs.String("source", "", "source SQLite WAL directory")
	dest := fs.String("dest", "", "destination encrypted backup file path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *srcDir == "" || *dest == "" {
		return errors.New("usage: pomerium-migrate backup-sqlite --source <dir> --dest <file>")
	}
	key, err := decodeSharedSecret()
	if err != nil {
		return err
	}
	ring, err := statecas.NewKeyRing(os.Getenv("STATE_ENCRYPTION_KEY_ID"), key, nil)
	if err != nil {
		return err
	}
	st, err := statecas.OpenSQLiteExisting("file://" + *srcDir)
	if err != nil {
		return err
	}
	defer st.Close()
	return st.EncryptedBackup(context.Background(), *dest, ring)
}

func runRestoreSQLite(args []string) error {
	fs := flag.NewFlagSet("restore-sqlite", flag.ContinueOnError)
	backupFile := fs.String("backup", "", "encrypted backup file path")
	targetDir := fs.String("target", "", "fresh target SQLite WAL directory")
	keep := fs.Bool("keep-service-accounts-and-devices", false, "keep restored service accounts and device approvals enabled (use only if nothing was revoked after the backup)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *backupFile == "" || *targetDir == "" {
		return errors.New("usage: pomerium-migrate restore-sqlite --backup <file> --target <dir> [--keep-service-accounts-and-devices]")
	}
	key, err := decodeSharedSecret()
	if err != nil {
		return err
	}
	ring, err := statecas.NewKeyRing(os.Getenv("STATE_ENCRYPTION_KEY_ID"), key, nil)
	if err != nil {
		return err
	}
	st, res, err := statecas.RestoreEncryptedBackupWithOptions(context.Background(), *backupFile, *targetDir, ring, statecas.RestoreOptions{
		KeepServiceAccountsAndDevices: *keep,
	})
	if err != nil {
		return err
	}
	if err := st.Close(); err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, res.Warning)
	return json.NewEncoder(os.Stdout).Encode(res)
}

func runRestoreCutoff(args []string) error {
	fs := flag.NewFlagSet("restore-cutoff", flag.ContinueOnError)
	dsn := fs.String("dsn", os.Getenv("STATE_STORAGE_DSN"), "statecas DSN (gs://, s3://, or file://)")
	prefix := fs.String("prefix", os.Getenv("STATE_STORAGE_PREFIX"), "bucket prefix")
	keep := fs.Bool("keep-service-accounts-and-devices", false, "keep restored service accounts and device approvals enabled (use only if nothing was revoked after the backup)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadMigrateStorageConfig(*dsn, *prefix)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	st, err := statecas.Open(ctx, cfg.DSN, cfg.openOptions())
	if err != nil {
		return err
	}
	defer st.Close()
	res, err := statecas.ApplyRestoreCutoff(ctx, st, cfg.Shards, statecas.RestoreOptions{
		KeepServiceAccountsAndDevices: *keep,
	})
	if err != nil {
		return err
	}
	fmt.Fprintln(os.Stderr, res.Warning)
	return json.NewEncoder(os.Stdout).Encode(res)
}

func runRotateKeys(args []string) error {
	fs := flag.NewFlagSet("rotate-keys", flag.ContinueOnError)
	dsn := fs.String("dsn", os.Getenv("STATE_STORAGE_DSN"), "statecas DSN")
	prefix := fs.String("prefix", os.Getenv("STATE_STORAGE_PREFIX"), "bucket prefix")
	keyPrefix := fs.String("key-prefix", "", "object key prefix to rotate (default: all)")
	oldKeyID := fs.String("old-key-id", "", "retired key ID")
	oldKeyB64 := fs.String("old-key", os.Getenv("OLD_SHARED_SECRET"), "retired base64 32-byte key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := loadMigrateStorageConfig(*dsn, *prefix)
	if err != nil {
		return err
	}
	oldKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(*oldKeyB64))
	if err != nil || len(oldKey) != 32 {
		return errors.New("old key (--old-key or OLD_SHARED_SECRET) must be a 32-byte base64 key")
	}
	if cfg.FallbackKeys == nil {
		cfg.FallbackKeys = make(map[string][]byte)
	}
	cfg.FallbackKeys[*oldKeyID] = oldKey
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	st, err := statecas.Open(ctx, cfg.DSN, cfg.openOptions())
	if err != nil {
		return err
	}
	defer st.Close()
	encStore, ok := st.(*statecas.EncryptedStore)
	if !ok {
		return errors.New("state store is not encrypted")
	}
	rotated, skipped, err := encStore.RotatePrefix(ctx, *keyPrefix)
	if err != nil {
		return err
	}
	fmt.Printf(`{"rotated":%d,"skipped":%d,"primary_key_id":%q}`+"\n", rotated, skipped, encStore.PrimaryKeyID())
	return nil
}

func runServiceAccount(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: pomerium-migrate service-account issue | revoke | list")
	}
	cfg, err := loadMigrateStorageConfig("", "")
	if err != nil {
		return err
	}
	if cfg.DSN == "" {
		return errors.New("STATE_STORAGE_DSN is required")
	}
	key := cfg.EncryptionKey
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := statecas.Open(ctx, cfg.DSN, cfg.openOptions())
	if err != nil {
		return err
	}
	defer st.Close()
	saStore := &statecas.ServiceAccountStore{Store: st}

	switch args[0] {
	case "issue":
		fs := flag.NewFlagSet("service-account issue", flag.ContinueOnError)
		id := fs.String("id", "", "service account ID (defaults to new UUID)")
		userID := fs.String("user-id", "", "user ID")
		desc := fs.String("description", "", "description")
		ttl := fs.Duration("ttl", 0, "optional lifetime (e.g. 24h)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*userID) == "" {
			return errors.New("--user-id is required")
		}
		saID := strings.TrimSpace(*id)
		if saID == "" {
			saID = uuid.NewString()
		}
		now := time.Now().UTC()
		sa := &user.ServiceAccount{
			Id:          saID,
			UserId:      strings.TrimSpace(*userID),
			Description: desc,
			IssuedAt:    timestamppb.New(now),
		}
		var exp null.Time
		if *ttl > 0 {
			e := now.Add(*ttl)
			sa.ExpiresAt = timestamppb.New(e)
			exp = null.TimeFrom(e)
		}
		if err := saStore.Issue(ctx, sa); err != nil {
			return err
		}
		jwt, err := cryptutil.SignServiceAccount(key, sa.Id, sa.UserId, now, exp)
		if err != nil {
			return err
		}
		out := map[string]any{"id": sa.Id, "user_id": sa.UserId, "jwt": jwt}
		if exp.Valid {
			out["expires_at"] = exp.Time.Format(time.RFC3339)
		}
		return json.NewEncoder(os.Stdout).Encode(out)

	case "revoke":
		fs := flag.NewFlagSet("service-account revoke", flag.ContinueOnError)
		id := fs.String("id", "", "service account ID")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*id) == "" {
			return errors.New("--id is required")
		}
		return saStore.Revoke(ctx, strings.TrimSpace(*id))

	case "enable":
		fs := flag.NewFlagSet("service-account enable", flag.ContinueOnError)
		id := fs.String("id", "", "service account ID")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*id) == "" {
			return errors.New("--id is required")
		}
		return saStore.Enable(ctx, strings.TrimSpace(*id))

	case "list":
		items, err := saStore.List(ctx)
		if err != nil {
			return err
		}
		out := make([]map[string]any, 0, len(items))
		for _, sa := range items {
			row := map[string]any{"id": sa.GetId(), "user_id": sa.GetUserId(), "description": sa.GetDescription()}
			if sa.GetExpiresAt() != nil {
				row["expires_at"] = sa.GetExpiresAt().AsTime().UTC().Format(time.RFC3339)
			}
			out = append(out, row)
		}
		return json.NewEncoder(os.Stdout).Encode(out)

	default:
		return errors.New("usage: pomerium-migrate service-account issue | revoke | list")
	}
}

func runDevice(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: pomerium-migrate device type-put | type-list | approve | revoke")
	}
	cfg, err := loadMigrateStorageConfig("", "")
	if err != nil {
		return err
	}
	if cfg.DSN == "" {
		return errors.New("STATE_STORAGE_DSN is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := statecas.Open(ctx, cfg.DSN, cfg.openOptions())
	if err != nil {
		return err
	}
	defer st.Close()
	ds := statecas.NewDeviceStore(st, nil)

	switch args[0] {
	case "type-put":
		fs := flag.NewFlagSet("device type-put", flag.ContinueOnError)
		id := fs.String("id", "", "device type ID")
		name := fs.String("name", "", "display name")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*id) == "" {
			return errors.New("--id is required")
		}
		dt := webauthnutil.PredefinedDeviceType(strings.TrimSpace(*id))
		if strings.TrimSpace(*name) != "" {
			dt.Name = strings.TrimSpace(*name)
		}
		return ds.PutDeviceType(ctx, dt)

	case "type-list":
		types, err := ds.ListDeviceTypes(ctx)
		if err != nil {
			return err
		}
		out := make([]map[string]string, 0, len(types))
		for _, dt := range types {
			out = append(out, map[string]string{"id": dt.GetId(), "name": dt.GetName()})
		}
		return json.NewEncoder(os.Stdout).Encode(out)

	case "approve":
		fs := flag.NewFlagSet("device approve", flag.ContinueOnError)
		enrollmentID := fs.String("enrollment-id", "", "device enrollment ID")
		approvedBy := fs.String("approved-by", "", "approver user ID")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		enr, err := ds.ApproveDeviceEnrollment(ctx, strings.TrimSpace(*enrollmentID), strings.TrimSpace(*approvedBy))
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]string{"id": enr.GetId(), "approved_by": enr.GetApprovedBy()})

	case "revoke":
		fs := flag.NewFlagSet("device revoke", flag.ContinueOnError)
		userID := fs.String("user-id", "", "optional user ID")
		credID := fs.String("credential-id", "", "device credential ID")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return ds.RevokeDeviceCredential(ctx, strings.TrimSpace(*userID), strings.TrimSpace(*credID))

	default:
		return errors.New("usage: pomerium-migrate device type-put | type-list | approve | revoke")
	}
}

func runRecords(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: pomerium-migrate records publish | delete | list")
	}
	cfg, err := loadMigrateStorageConfig("", "")
	if err != nil {
		return err
	}
	if cfg.DSN == "" {
		return errors.New("STATE_STORAGE_DSN is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	st, err := statecas.Open(ctx, cfg.DSN, cfg.openOptions())
	if err != nil {
		return err
	}
	defer st.Close()
	rs := statecas.NewRecordSnapshotStore(st, nil)

	switch args[0] {
	case "publish":
		fs := flag.NewFlagSet("records publish", flag.ContinueOnError)
		recType := fs.String("type", "", "record type (e.g. pomerium.io/DirectoryUser)")
		file := fs.String("file", "", "path to JSON map of record_id -> JSON object")
		cidrField := fs.String("cidr-field", "", "optional JSON field containing CIDR prefix(es)")
		sourceTimeRaw := fs.String("source-time", "", "RFC3339 timestamp when snapshot collection started (required)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*recType) == "" || strings.TrimSpace(*file) == "" || strings.TrimSpace(*sourceTimeRaw) == "" {
			return errors.New("--type, --file, and --source-time are required")
		}
		sourceTime, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(*sourceTimeRaw))
		if err != nil {
			return fmt.Errorf("parse --source-time (RFC3339): %w", err)
		}
		raw, err := os.ReadFile(*file)
		if err != nil {
			return err
		}
		var records map[string]json.RawMessage
		if err := json.Unmarshal(raw, &records); err != nil {
			return fmt.Errorf("parse records JSON map: %w", err)
		}
		rev, err := rs.Publish(ctx, *recType, records, *cidrField, sourceTime)
		if err != nil {
			return err
		}
		fmt.Printf(`{"type":%q,"revision":%d,"count":%d,"source_time":%q}`+"\n", *recType, rev, len(records), sourceTime.UTC().Format(time.RFC3339Nano))
		return nil

	case "delete":
		fs := flag.NewFlagSet("records delete", flag.ContinueOnError)
		recType := fs.String("type", "", "record type to delete")
		sourceTimeRaw := fs.String("source-time", "", "RFC3339 timestamp when deletion was collected (required)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*recType) == "" || strings.TrimSpace(*sourceTimeRaw) == "" {
			return errors.New("--type and --source-time are required")
		}
		sourceTime, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(*sourceTimeRaw))
		if err != nil {
			return fmt.Errorf("parse --source-time (RFC3339): %w", err)
		}
		return rs.DeleteType(ctx, *recType, sourceTime)

	case "list":
		snaps, err := rs.ListTypes(ctx)
		if err != nil {
			return err
		}
		out := make([]map[string]any, 0, len(snaps))
		for _, s := range snaps {
			out = append(out, map[string]any{
				"type":        s.Type,
				"revision":    s.Revision,
				"count":       len(s.Records),
				"cidr_field":  s.CIDRField,
				"source_time": s.SourceTime.Format(time.RFC3339Nano),
				"updated_at":  s.UpdatedAt.Format(time.RFC3339),
			})
		}
		return json.NewEncoder(os.Stdout).Encode(out)

	default:
		return errors.New("usage: pomerium-migrate records publish | delete | list")
	}
}

func runImportLegacy(args []string) error {
	fs := flag.NewFlagSet("import-legacy", flag.ContinueOnError)
	srcType := fs.String("source-type", "file", "legacy backend type (file or postgres)")
	srcDSN := fs.String("source-dsn", "", "legacy backend path (file/pebble) or postgres DSN")
	targetDSN := fs.String("target-dsn", os.Getenv("STATE_STORAGE_DSN"), "target statecas DSN")
	targetPrefix := fs.String("target-prefix", os.Getenv("STATE_STORAGE_PREFIX"), "target statecas bucket prefix")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*srcDSN) == "" || strings.TrimSpace(*targetDSN) == "" {
		return errors.New("usage: pomerium-migrate import-legacy --source-type file|postgres --source-dsn <dsn> --target-dsn <statecas-dsn>")
	}
	cfg, err := loadMigrateStorageConfig(*targetDSN, *targetPrefix)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	legacy, err := statemigrate.OpenLegacyBackendExisting(ctx, *srcType, *srcDSN)
	if err != nil {
		return err
	}
	defer legacy.Close()
	store, err := statecas.Open(ctx, cfg.DSN, cfg.openOptions())
	if err != nil {
		return err
	}
	defer store.Close()
	rev := statecas.NewShardedRevocationList(store, cfg.Shards, time.Second, 30*time.Second, true)
	sum, err := statemigrate.ImportFromLegacyWithOptions(ctx, legacy, store, rev, statemigrate.ImportOptions{
		Shards:         cfg.Shards,
		PrimaryKeyID:   cfg.EncryptionKeyID,
		SourceIdentity: statemigrate.SanitizeSourceIdentity(*srcType, *srcDSN),
	})
	if err != nil {
		return err
	}
	for _, w := range sum.Warnings {
		fmt.Fprintf(os.Stderr, "WARNING: %s\n", w)
	}
	return json.NewEncoder(os.Stdout).Encode(sum)
}
