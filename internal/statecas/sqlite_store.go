package statecas

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	sqlite "modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

const sqliteBackupAAD = "pomerium-sqlite-backup-v1"

// SQLiteStore implements Store on an embedded SQLite database via
// modernc.org/sqlite (>= v1.46.2 / SQLite >= 3.51.3 WAL fix), unifying BOTH:
//   - memory://  (ephemeral in-memory SQLite with identical SQL semantics)
//   - file://    (crash-safe local-disk WAL with synchronous=FULL, fullfsync=1
//     on macOS, 0700/0600 permissions, statfs local-FS guard, VACUUM INTO
//     online encrypted backup, and safe 2-process single-node rolling-update overlap)
//
// Constraint: file:// requires a local filesystem (WAL does not support NFS/EFS/SMB).
type SQLiteStore struct {
	db *sql.DB
}

const sqliteSchema = `
CREATE TABLE IF NOT EXISTS state_objects (
	key         TEXT PRIMARY KEY,
	version     TEXT NOT NULL,
	data        BLOB NOT NULL,
	modified_at INTEGER NOT NULL
);
`

// OpenSQLiteDB opens a validated SQLite database with crash-safe durability
// pragmas (WAL + synchronous=FULL + fullfsync on macOS + _txlock=immediate +
// busy_timeout=10000), SQLite >= 3.51.3 verification, 0700/0600 permissions,
// local-filesystem check, and refusal of populated Pebble directories.
func OpenSQLiteDB(dsn string) (*sql.DB, error) {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" || trimmed == "memory://" || trimmed == ":memory:" {
		uri := "file::memory:?_pragma=busy_timeout(10000)&_txlock=immediate"
		db, err := sql.Open("sqlite", uri)
		if err != nil {
			return nil, fmt.Errorf("statecas: open sqlite memory: %w", err)
		}
		db.SetMaxOpenConns(1)
		db.SetMaxIdleConns(1)
		db.SetConnMaxIdleTime(0)
		db.SetConnMaxLifetime(0)
		if err := verifySQLiteVersion(db); err != nil {
			_ = db.Close()
			return nil, err
		}
		return db, nil
	}

	p := strings.TrimPrefix(trimmed, "file://")
	if p == "" {
		return nil, errors.New("statecas: empty sqlite path")
	}
	dbPath := p
	if !strings.HasSuffix(p, ".db") && !strings.HasSuffix(p, ".sqlite") {
		if err := os.MkdirAll(p, 0o700); err != nil {
			return nil, fmt.Errorf("statecas: mkdir %q: %w", p, err)
		}
		dbPath = filepath.Join(p, "state.db")
	} else {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return nil, fmt.Errorf("statecas: mkdir parent %q: %w", p, err)
		}
	}

	if err := rejectIncompatiblePebbleDir(filepath.Dir(dbPath)); err != nil {
		return nil, err
	}

	if err := checkLocalFilesystem(filepath.Dir(dbPath)); err != nil {
		return nil, err
	}

	f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("statecas: touch sqlite file %q: %w", dbPath, err)
	}
	_ = f.Close()

	pragmas := []string{
		"_pragma=busy_timeout(10000)",
		"_pragma=journal_mode(WAL)",
		"_pragma=synchronous(FULL)",
		"_txlock=immediate",
	}
	if runtime.GOOS == "darwin" {
		pragmas = append(pragmas, "_pragma=fullfsync(1)")
	}
	uri := "file:" + dbPath + "?" + strings.Join(pragmas, "&")

	db, err := sql.Open("sqlite", uri)
	if err != nil {
		return nil, fmt.Errorf("statecas: open sqlite %q: %w", dbPath, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxIdleTime(0)
	db.SetConnMaxLifetime(0)

	if err := verifySQLiteVersion(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// OpenSQLite opens a unified SQLiteStore for either "memory://" or a local
// file:// URI / path.
func OpenSQLite(dsn string) (*SQLiteStore, error) {
	db, err := OpenSQLiteDB(dsn)
	if err != nil {
		return nil, err
	}
	if err := retrySQLiteBusy(func() error {
		_, err := db.Exec(sqliteSchema)
		return err
	}); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("statecas: init sqlite schema: %w", err)
	}
	return &SQLiteStore{db: db}, nil
}

// OpenSQLiteExisting opens an existing local SQLite WAL state store without
// creating missing directories, files, or tables (B2). Returns an error if the
// database file does not exist or lacks the state_objects table.
func OpenSQLiteExisting(dsn string) (*SQLiteStore, error) {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" || trimmed == "memory://" || trimmed == ":memory:" {
		return nil, errors.New("statecas: existing-only SQLite open requires a file:// path")
	}
	p := strings.TrimPrefix(trimmed, "file://")
	if p == "" {
		return nil, errors.New("statecas: empty sqlite path")
	}
	dbPath := p
	if !strings.HasSuffix(p, ".db") && !strings.HasSuffix(p, ".sqlite") {
		dbPath = filepath.Join(p, "state.db")
	}
	info, err := os.Stat(dbPath)
	if err != nil {
		return nil, fmt.Errorf("statecas: existing SQLite database not found at %q: %w", dbPath, err)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("statecas: expected SQLite database file at %q, found directory", dbPath)
	}
	if err := rejectIncompatiblePebbleDir(filepath.Dir(dbPath)); err != nil {
		return nil, err
	}
	if err := checkLocalFilesystem(filepath.Dir(dbPath)); err != nil {
		return nil, err
	}
	pragmas := []string{
		"mode=rw",
		"_pragma=busy_timeout(10000)",
		"_pragma=journal_mode(WAL)",
		"_pragma=synchronous(FULL)",
		"_txlock=immediate",
	}
	if runtime.GOOS == "darwin" {
		pragmas = append(pragmas, "_pragma=fullfsync(1)")
	}
	db, err := sql.Open("sqlite", "file:"+dbPath+"?"+strings.Join(pragmas, "&"))
	if err != nil {
		return nil, fmt.Errorf("statecas: open existing sqlite %q: %w", dbPath, err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxIdleTime(0)
	db.SetConnMaxLifetime(0)
	if err := verifySQLiteVersion(db); err != nil {
		_ = db.Close()
		return nil, err
	}
	var tableName string
	if err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name='state_objects'`).Scan(&tableName); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("statecas: %q is not an initialized statecas SQLite database: %w", dbPath, err)
	}
	return &SQLiteStore{db: db}, nil
}

// verifySQLiteVersion enforces SQLite >= 3.51.3 (fixes the 16-year WAL-reset
// corruption bug in 3.7.0..3.51.2; shipped in modernc.org/sqlite >= v1.46.2).
func verifySQLiteVersion(db *sql.DB) error {
	var ver string
	if err := db.QueryRow(`SELECT sqlite_version()`).Scan(&ver); err != nil {
		return fmt.Errorf("statecas: query sqlite_version: %w", err)
	}
	parts := strings.Split(ver, ".")
	if len(parts) < 3 {
		return fmt.Errorf("statecas: unexpected sqlite_version %q", ver)
	}
	maj, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	pat, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil {
		return fmt.Errorf("statecas: parse sqlite_version %q", ver)
	}
	if maj < 3 || (maj == 3 && minor < 51) || (maj == 3 && minor == 51 && pat < 3) {
		return fmt.Errorf("statecas: sqlite %s is below minimum safe WAL version 3.51.3", ver)
	}
	return nil
}

// Version returns the embedded SQLite engine version string.
func (s *SQLiteStore) Version(ctx context.Context) (string, error) {
	var ver string
	err := s.db.QueryRowContext(ctx, `SELECT sqlite_version()`).Scan(&ver)
	return ver, err
}

// Backup writes a consistent point-in-time snapshot to destPath using SQLite's
// VACUUM INTO while concurrent readers and writers continue running.
func (s *SQLiteStore) Backup(ctx context.Context, destPath string) error {
	if err := os.MkdirAll(filepath.Dir(destPath), 0o700); err != nil {
		return err
	}
	_ = os.Remove(destPath)
	return retrySQLiteBusy(func() error {
		_, err := s.db.ExecContext(ctx, `VACUUM INTO ?`, destPath)
		return err
	})
}

// EncryptedBackup captures a consistent point-in-time SQLite snapshot via
// VACUUM INTO and writes an AEAD-encrypted SCV1 archive atomically to destPath
// with 0600 permissions, leaving no unencrypted snapshot on disk.
func (s *SQLiteStore) EncryptedBackup(ctx context.Context, destPath string, ring *KeyRing) error {
	if ring == nil {
		return errors.New("statecas: encrypted backup requires a key ring")
	}
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmpPlain := filepath.Join(dir, ".backup-plain-"+randomHex(8)+".db")
	defer os.Remove(tmpPlain)
	if err := s.Backup(ctx, tmpPlain); err != nil {
		return fmt.Errorf("statecas: vacuum backup: %w", err)
	}
	plain, err := os.ReadFile(tmpPlain)
	if err != nil {
		return fmt.Errorf("statecas: read backup snapshot: %w", err)
	}
	_ = os.Remove(tmpPlain)

	sealed, err := ring.Seal(sqliteBackupAAD, plain)
	if err != nil {
		return fmt.Errorf("statecas: seal backup: %w", err)
	}
	tmpEnc := filepath.Join(dir, ".backup-enc-"+randomHex(8)+".tmp")
	if err := os.WriteFile(tmpEnc, sealed, 0o600); err != nil {
		return fmt.Errorf("statecas: write encrypted backup: %w", err)
	}
	if err := os.Rename(tmpEnc, destPath); err != nil {
		_ = os.Remove(tmpEnc)
		return fmt.Errorf("statecas: commit encrypted backup: %w", err)
	}
	return nil
}

// RestoreEncryptedBackup decrypts an SCV1 encrypted SQLite backup into a fresh
// local directory, opens it in WAL mode, verifies PRAGMA integrity_check, and
// applies the mandatory post-restore global cutoff and credential disabling.
func RestoreEncryptedBackup(ctx context.Context, backupPath, targetDir string, ring *KeyRing) (*SQLiteStore, error) {
	st, _, err := RestoreEncryptedBackupWithOptions(ctx, backupPath, targetDir, ring, RestoreOptions{})
	return st, err
}

func (s *SQLiteStore) Close() error {
	return s.db.Close()
}

func isSQLiteConstraint(err error) bool {
	var se *sqlite.Error
	if errors.As(err, &se) {
		code := se.Code()
		return code == sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY ||
			code == sqlite3.SQLITE_CONSTRAINT_UNIQUE ||
			(code&0xff) == sqlite3.SQLITE_CONSTRAINT
	}
	return strings.Contains(err.Error(), "UNIQUE constraint failed")
}

func isSQLiteBusy(err error) bool {
	var se *sqlite.Error
	if errors.As(err, &se) {
		base := se.Code() & 0xff
		return base == sqlite3.SQLITE_BUSY || base == sqlite3.SQLITE_LOCKED
	}
	msg := err.Error()
	return strings.Contains(msg, "SQLITE_BUSY") || strings.Contains(msg, "database is locked")
}

func retrySQLiteBusy(fn func() error) error {
	if err := sqliteInjectedOutage(); err != nil {
		return err
	}
	var err error
	for attempt := range 25 {
		err = fn()
		if err == nil || !isSQLiteBusy(err) {
			return err
		}
		time.Sleep(time.Duration(2+attempt*2) * time.Millisecond)
	}
	return err
}

func (s *SQLiteStore) Get(ctx context.Context, key string) (*Object, error) {
	var ver string
	var data []byte
	var modNs int64
	err := retrySQLiteBusy(func() error {
		return s.db.QueryRowContext(ctx,
			`SELECT version, data, modified_at FROM state_objects WHERE key = ?`,
			key,
		).Scan(&ver, &data, &modNs)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &Object{
		Key:          key,
		Version:      ver,
		Data:         data,
		LastModified: time.Unix(0, modNs).UTC(),
	}, nil
}

func (s *SQLiteStore) Head(ctx context.Context, key string) (string, time.Time, error) {
	var ver string
	var modNs int64
	err := retrySQLiteBusy(func() error {
		return s.db.QueryRowContext(ctx,
			`SELECT version, modified_at FROM state_objects WHERE key = ?`,
			key,
		).Scan(&ver, &modNs)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return "", time.Time{}, ErrNotFound
	}
	if err != nil {
		return "", time.Time{}, err
	}
	return ver, time.Unix(0, modNs).UTC(), nil
}

func (s *SQLiteStore) PutIfNoneMatch(ctx context.Context, key string, data []byte) (string, error) {
	ver := newUniqueVersion()
	nowNs := time.Now().UTC().UnixNano()
	err := retrySQLiteBusy(func() error {
		_, err := s.db.ExecContext(ctx,
			`INSERT INTO state_objects (key, version, data, modified_at) VALUES (?, ?, ?, ?)`,
			key, ver, data, nowNs,
		)
		return err
	})
	if err != nil {
		if isSQLiteConstraint(err) {
			return "", ErrConflict
		}
		return "", err
	}
	return ver, nil
}

func (s *SQLiteStore) PutIfMatch(ctx context.Context, key, expectedVersion string, data []byte) (string, error) {
	if expectedVersion == "" {
		return "", ErrConflict
	}
	nextVer := newUniqueVersion()
	nowNs := time.Now().UTC().UnixNano()
	var updated int64
	err := retrySQLiteBusy(func() error {
		res, err := s.db.ExecContext(ctx,
			`UPDATE state_objects
			    SET version = ?, data = ?, modified_at = ?
			  WHERE key = ? AND version = ?`,
			nextVer, data, nowNs, key, expectedVersion,
		)
		if err != nil {
			return err
		}
		updated, err = res.RowsAffected()
		return err
	})
	if err != nil {
		return "", err
	}
	if updated == 0 {
		return "", ErrConflict
	}
	return nextVer, nil
}

func (s *SQLiteStore) DeleteIfMatch(ctx context.Context, key, expectedVersion string) error {
	if expectedVersion == "" {
		return ErrConflict
	}
	var deleted int64
	err := retrySQLiteBusy(func() error {
		res, err := s.db.ExecContext(ctx,
			`DELETE FROM state_objects WHERE key = ? AND version = ?`,
			key, expectedVersion,
		)
		if err != nil {
			return err
		}
		deleted, err = res.RowsAffected()
		return err
	})
	if err != nil {
		return err
	}
	if deleted == 0 {
		return ErrConflict
	}
	return nil
}

func rejectIncompatiblePebbleDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("statecas: inspect directory %q: %w", dir, err)
	}
	var pebbleMarkers []string
	for _, ent := range entries {
		name := ent.Name()
		if name == "CURRENT" || name == "LOCK" ||
			strings.HasPrefix(name, "MANIFEST-") ||
			strings.HasPrefix(name, "OPTIONS-") ||
			strings.HasSuffix(name, ".sst") ||
			strings.HasSuffix(name, ".log") {
			pebbleMarkers = append(pebbleMarkers, name)
		}
	}
	if len(pebbleMarkers) > 0 {
		return fmt.Errorf(
			"%w: directory %q contains Pebble files (%s); migrate explicitly before switching to SQLite",
			ErrIncompatibleStoreFormat, dir, strings.Join(pebbleMarkers, ", "),
		)
	}
	return nil
}

func (s *SQLiteStore) List(ctx context.Context, prefix, startAfter string, limit int) ([]ListEntry, error) {
	upper := prefixUpperBound(prefix)
	var query string
	var args []any

	switch {
	case prefix != "" && upper != "" && startAfter != "" && startAfter >= prefix:
		query = `SELECT key, version, modified_at FROM state_objects WHERE key > ? AND key < ? ORDER BY key ASC`
		args = []any{startAfter, upper}
	case prefix != "" && upper != "":
		query = `SELECT key, version, modified_at FROM state_objects WHERE key >= ? AND key < ? ORDER BY key ASC`
		args = []any{prefix, upper}
	case startAfter != "":
		query = `SELECT key, version, modified_at FROM state_objects WHERE key > ? ORDER BY key ASC`
		args = []any{startAfter}
	default:
		query = `SELECT key, version, modified_at FROM state_objects ORDER BY key ASC`
	}
	if limit > 0 {
		query += fmt.Sprintf(` LIMIT %d`, limit)
	}

	var entries []ListEntry
	err := retrySQLiteBusy(func() error {
		entries = entries[:0]
		rows, err := s.db.QueryContext(ctx, query, args...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k string
			var ver string
			var modNs int64
			if err := rows.Scan(&k, &ver, &modNs); err != nil {
				return err
			}
			entries = append(entries, ListEntry{
				Key:          k,
				Version:      ver,
				LastModified: time.Unix(0, modNs).UTC(),
			})
		}
		return rows.Err()
	})
	if err != nil {
		return nil, err
	}
	return entries, nil
}

func prefixUpperBound(prefix string) string {
	b := []byte(prefix)
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] < 0xff {
			b[i]++
			return string(b[:i+1])
		}
	}
	return ""
}
