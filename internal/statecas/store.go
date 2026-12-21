// Package statecas implements Pomerium Core's compare-and-swap state layer
// across unified SQLite (file:// WAL; memory:// in tests only) and object
// storage (s3://, gs://).
package statecas

import (
	"bytes"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/pomerium/pomerium/pkg/cryptutil"
)

var (
	// ErrNotFound indicates the object does not exist.
	ErrNotFound = errors.New("statecas: object not found")
	// ErrConflict indicates a conditional write precondition failed (412, 409,
	// or 404 on PutIfMatch for a missing/deleted key).
	ErrConflict = errors.New("statecas: precondition failed")
	// ErrAmbiguous indicates the write outcome is unknown (timeout, 5xx, lost
	// response); callers must re-read to reconcile rather than assuming failure.
	ErrAmbiguous = errors.New("statecas: ambiguous write outcome")
	// ErrRateLimited indicates the storage backend throttled the request
	// (for example, GCS or R2 HTTP 429 on rapid writes to one object key).
	ErrRateLimited = errors.New("statecas: rate limited")
	// ErrIncompatibleStoreFormat indicates the target storage directory or
	// database contains populated state from another format (for example,
	// legacy Pebble files or legacy Databroker tables) and must be migrated
	// explicitly rather than silently initializing an empty store beside it.
	ErrIncompatibleStoreFormat = errors.New("statecas: incompatible existing store format")
)

// Object is a versioned immutable value read from the store.
type Object struct {
	Key          string
	Version      string
	Data         []byte
	LastModified time.Time
}

// ListEntry is a summary item returned by List.
type ListEntry struct {
	Key          string
	Version      string
	LastModified time.Time
}

// Store is Pomerium Core's minimal compare-and-swap storage contract plus Close.
type Store interface {
	Get(ctx context.Context, key string) (*Object, error)
	Head(ctx context.Context, key string) (version string, modTime time.Time, err error)
	PutIfNoneMatch(ctx context.Context, key string, data []byte) (version string, err error)
	PutIfMatch(ctx context.Context, key string, expectedVersion string, data []byte) (version string, err error)
	DeleteIfMatch(ctx context.Context, key string, expectedVersion string) error
	List(ctx context.Context, prefix, startAfter string, limit int) ([]ListEntry, error)
	Close() error
}

// OpenOptions configures Open.
type OpenOptions struct {
	// Prefix namespaces keys inside a shared object bucket (ignored by SQLite).
	Prefix string
	// EncryptionKey enables symmetric 256-bit AEAD (XChaCha20-Poly1305) encryption
	// of every object value, binding the object key and key ID as AAD.
	EncryptionKey []byte
	// EncryptionKeyID identifies EncryptionKey in the versioned envelope.
	// When empty, a deterministic 16-hex-char fingerprint of EncryptionKey is used.
	EncryptionKeyID string
	// FallbackKeys maps retired key IDs to 256-bit keys for zero-downtime key
	// rotation reads.
	FallbackKeys map[string][]byte
}

// DeriveKeyID returns a deterministic, non-secret 16-hex-char identifier for a key.
func DeriveKeyID(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:8])
}

// Open constructs a Store from a customer DSN:
//   - "memory://"           -> unified SQLite in-memory store (tests only)
//   - "file:///path"        -> unified SQLite WAL on local disk
//   - "s3://...", "gs://..." -> BlobStore via providers.OpenBucket
func Open(ctx context.Context, dsn string, opts OpenOptions) (Store, error) {
	var (
		base         Store
		err          error
		isRemoteBlob bool
	)

	trimmed := strings.TrimSpace(dsn)
	switch {
	case strings.HasPrefix(trimmed, "file://"):
		rest := strings.TrimPrefix(trimmed, "file://")
		if pathPart, _, _ := strings.Cut(rest, "?"); strings.TrimSpace(pathPart) == "" {
			return nil, errors.New("statecas: file:// DSN requires a non-empty file path")
		}
		base, err = OpenSQLite(trimmed)
	default:
		u, perr := url.Parse(trimmed)
		if perr != nil {
			return nil, fmt.Errorf("statecas: parse DSN: %w", perr)
		}
		switch u.Scheme {
		case "s3", "gs":
			if strings.TrimSpace(u.Host) == "" {
				return nil, fmt.Errorf("statecas: %s:// DSN requires a bucket name", u.Scheme)
			}
			isRemoteBlob = true
			base, err = OpenBlob(ctx, trimmed, opts.Prefix)
		default:
			return nil, fmt.Errorf("statecas: unsupported DSN %q (supported schemes: file://, gs://, s3://)", trimmed)
		}
	}
	if err != nil {
		return nil, err
	}

	out := base
	if len(opts.EncryptionKey) > 0 {
		ring, rerr := NewKeyRing(opts.EncryptionKeyID, opts.EncryptionKey, opts.FallbackKeys)
		if rerr != nil {
			_ = base.Close()
			return nil, fmt.Errorf("statecas: init encryption key ring: %w", rerr)
		}
		out = WrapEncrypted(base, ring)
	}

	if isRemoteBlob {
		// Two contenders exercise conditional create and replace at startup.
		// Reserve the larger contention workload for the conformance suite.
		if _, perr := RunPreflight(ctx, out, "_preflight", 2); perr != nil {
			_ = out.Close()
			return nil, fmt.Errorf("statecas: bucket failed CAS startup preflight: %w", perr)
		}
	}
	return out, nil
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = io.ReadFull(rand.Reader, b)
	return fmt.Sprintf("%x", b)
}

var envelopeMagic = []byte("SCV1")

// KeyRing manages a primary AEAD cipher with an explicit key ID plus optional
// fallback ciphers for zero-downtime key rotation.
type KeyRing struct {
	primaryID   string
	primary     cipher.AEAD
	byID        map[string]cipher.AEAD
	fallbackSeq []cipher.AEAD
}

// NewKeyRing creates a KeyRing with a primary key (auto-fingerprinted if id is
// empty) and optional fallback keys keyed by ID.
func NewKeyRing(primaryID string, primaryKey []byte, fallbacks map[string][]byte) (*KeyRing, error) {
	if len(primaryKey) == 0 {
		return nil, errors.New("primary encryption key required")
	}
	if primaryID == "" {
		primaryID = DeriveKeyID(primaryKey)
	}
	if len(primaryID) > 64 {
		return nil, fmt.Errorf("encryption key ID %q exceeds 64 bytes", primaryID)
	}
	primary, err := cryptutil.NewAEADCipher(primaryKey)
	if err != nil {
		return nil, err
	}
	ring := &KeyRing{
		primaryID: primaryID,
		primary:   primary,
		byID:      map[string]cipher.AEAD{primaryID: primary},
	}
	for id, raw := range fallbacks {
		if id == "" {
			id = DeriveKeyID(raw)
		}
		aead, aerr := cryptutil.NewAEADCipher(raw)
		if aerr != nil {
			return nil, fmt.Errorf("fallback key %q: %w", id, aerr)
		}
		if _, exists := ring.byID[id]; !exists {
			ring.byID[id] = aead
		}
		ring.fallbackSeq = append(ring.fallbackSeq, aead)
	}
	return ring, nil
}

// PrimaryKeyID returns the key ID stamped onto newly sealed envelopes.
func (r *KeyRing) PrimaryKeyID() string { return r.primaryID }

// Seal encrypts plaintext under the primary key using the SCV1 envelope:
// [4-byte "SCV1"][1-byte kidLen][kid][nonce][ciphertext], binding contextAAD + kid.
func (r *KeyRing) Seal(contextAAD string, plaintext []byte) ([]byte, error) {
	nonce := make([]byte, r.primary.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	kidBytes := []byte(r.primaryID)
	aad := make([]byte, 0, len(contextAAD)+1+len(kidBytes))
	aad = append(aad, contextAAD...)
	aad = append(aad, 0)
	aad = append(aad, kidBytes...)

	headerLen := len(envelopeMagic) + 1 + len(kidBytes)
	out := make([]byte, headerLen+len(nonce), headerLen+len(nonce)+len(plaintext)+r.primary.Overhead())
	copy(out, envelopeMagic)
	out[len(envelopeMagic)] = byte(len(kidBytes))
	copy(out[len(envelopeMagic)+1:], kidBytes)
	copy(out[headerLen:], nonce)
	return r.primary.Seal(out, nonce, plaintext, aad), nil
}

// EnvelopeKeyID inspects raw ciphertext and returns the SCV1 key ID, or ("", false)
// for legacy unversioned envelopes.
func EnvelopeKeyID(ciphertext []byte) (string, bool) {
	if len(ciphertext) < len(envelopeMagic)+2 || !bytes.Equal(ciphertext[:len(envelopeMagic)], envelopeMagic) {
		return "", false
	}
	kidLen := int(ciphertext[len(envelopeMagic)])
	if kidLen == 0 || len(ciphertext) < len(envelopeMagic)+1+kidLen {
		return "", false
	}
	return string(ciphertext[len(envelopeMagic)+1 : len(envelopeMagic)+1+kidLen]), true
}

// Open decrypts either an SCV1 envelope (selecting the key by key ID) or a
// legacy unprefixed [nonce][ciphertext] envelope using primary or fallback keys.
func (r *KeyRing) Open(contextAAD string, ciphertext []byte) ([]byte, string, error) {
	if kid, ok := EnvelopeKeyID(ciphertext); ok {
		aead, found := r.byID[kid]
		if !found {
			return nil, kid, fmt.Errorf("statecas: unknown encryption key ID %q for %q", kid, contextAAD)
		}
		headerLen := len(envelopeMagic) + 1 + len(kid)
		ns := aead.NonceSize()
		if len(ciphertext) < headerLen+ns {
			return nil, kid, fmt.Errorf("statecas: truncated SCV1 envelope for %q", contextAAD)
		}
		aad := make([]byte, 0, len(contextAAD)+1+len(kid))
		aad = append(aad, contextAAD...)
		aad = append(aad, 0)
		aad = append(aad, kid...)
		pt, err := aead.Open(nil, ciphertext[headerLen:headerLen+ns], ciphertext[headerLen+ns:], aad)
		return pt, kid, err
	}

	// Legacy unprefixed envelope fallback: try primary then fallbacks.
	candidates := append([]cipher.AEAD{r.primary}, r.fallbackSeq...)
	for _, aead := range candidates {
		ns := aead.NonceSize()
		if len(ciphertext) < ns {
			continue
		}
		if pt, err := aead.Open(nil, ciphertext[:ns], ciphertext[ns:], []byte(contextAAD)); err == nil {
			return pt, "", nil
		}
	}
	return nil, "", fmt.Errorf("statecas: decryption failed for %q", contextAAD)
}

// EncryptedStore wraps any Store with a KeyRing. The random per-write nonce
// also guarantees unique ciphertext bytes and distinct S3/R2 ETags even when
// logical plaintext is unchanged.
type EncryptedStore struct {
	Store
	ring *KeyRing
}

// WrapEncrypted wraps base with ring.
func WrapEncrypted(base Store, ring *KeyRing) *EncryptedStore {
	return &EncryptedStore{Store: base, ring: ring}
}

// PrimaryKeyID returns the active key ID used for writes.
func (e *EncryptedStore) PrimaryKeyID() string { return e.ring.PrimaryKeyID() }

// MinMutationInterval forwards the underlying store's per-key mutation spacing
// so startup preflight and pacing honor hosted object-store quotas.
func (e *EncryptedStore) MinMutationInterval() time.Duration {
	if p, ok := e.Store.(interface{ MinMutationInterval() time.Duration }); ok {
		return p.MinMutationInterval()
	}
	return 0
}

func (e *EncryptedStore) Get(ctx context.Context, key string) (*Object, error) {
	obj, err := e.Store.Get(ctx, key)
	if err != nil {
		return nil, err
	}
	pt, _, err := e.ring.Open(key, obj.Data)
	if err != nil {
		return nil, err
	}
	cp := *obj
	cp.Data = pt
	return &cp, nil
}

func (e *EncryptedStore) PutIfNoneMatch(ctx context.Context, key string, data []byte) (string, error) {
	ct, err := e.ring.Seal(key, data)
	if err != nil {
		return "", err
	}
	return e.Store.PutIfNoneMatch(ctx, key, ct)
}

func (e *EncryptedStore) PutIfMatch(ctx context.Context, key, expectedVersion string, data []byte) (string, error) {
	ct, err := e.ring.Seal(key, data)
	if err != nil {
		return "", err
	}
	return e.Store.PutIfMatch(ctx, key, expectedVersion, ct)
}

// RotatePrefix rewrites all objects under prefix sealed with a non-primary key
// ID onto the primary key ID. Writers MUST be stopped before calling
// RotatePrefix: any concurrent modification or deletion aborts rotation with an
// error, and a post-rotation verification pass returns an error if any object
// still uses an old or non-primary key (S6 / B7).
func (e *EncryptedStore) RotatePrefix(ctx context.Context, prefix string) (rotated, skipped int, err error) {
	primaryID := e.ring.PrimaryKeyID()
	var keys []string
	var cursor string
	for {
		entries, lerr := e.Store.List(ctx, prefix, cursor, 256)
		if lerr != nil {
			return 0, 0, lerr
		}
		for _, entry := range entries {
			cursor = entry.Key
			keys = append(keys, entry.Key)
		}
		if len(entries) < 256 {
			break
		}
	}

	for _, key := range keys {
		rawObj, gerr := e.Store.Get(ctx, key)
		if errors.Is(gerr, ErrNotFound) {
			return rotated, skipped, fmt.Errorf("rotate %q: object disappeared during rotation (stop all writers and retry)", key)
		}
		if gerr != nil {
			return rotated, skipped, fmt.Errorf("rotate get %q: %w", key, gerr)
		}
		if kid, ok := EnvelopeKeyID(rawObj.Data); ok && kid == primaryID {
			skipped++
			continue
		}
		pt, _, oerr := e.ring.Open(key, rawObj.Data)
		if oerr != nil {
			return rotated, skipped, fmt.Errorf("rotate open %q: %w", key, oerr)
		}
		ct, serr := e.ring.Seal(key, pt)
		if serr != nil {
			return rotated, skipped, serr
		}
		if _, perr := e.Store.PutIfMatch(ctx, key, rawObj.Version, ct); errors.Is(perr, ErrConflict) {
			return rotated, skipped, fmt.Errorf("rotate put %q: concurrent write detected (stop all writers and retry): %w", key, perr)
		} else if perr != nil {
			return rotated, skipped, fmt.Errorf("rotate put %q: %w", key, perr)
		}
		rotated++
	}

	if prefix == "" {
		if uerr := UpdateDeploymentPrimaryKeyID(ctx, e, primaryID); uerr != nil {
			return rotated, skipped, fmt.Errorf("update deployment primary key id: %w", uerr)
		}
	}

	// Post-rotation verification: confirm ZERO objects under prefix still carry
	// an old or non-primary key ID.
	cursor = ""
	for {
		entries, lerr := e.Store.List(ctx, prefix, cursor, 256)
		if lerr != nil {
			return rotated, skipped, fmt.Errorf("rotate verify list: %w", lerr)
		}
		for _, entry := range entries {
			cursor = entry.Key
			rawObj, gerr := e.Store.Get(ctx, entry.Key)
			if gerr != nil {
				return rotated, skipped, fmt.Errorf("rotate verify get %q: %w", entry.Key, gerr)
			}
			kid, ok := EnvelopeKeyID(rawObj.Data)
			if !ok || kid != primaryID {
				return rotated, skipped, fmt.Errorf("rotate verify %q: object still encrypted with key %q (expected %q)", entry.Key, kid, primaryID)
			}
		}
		if len(entries) < 256 {
			break
		}
	}
	return rotated, skipped, nil
}

// IsLocalStore reports whether s is backed by a local SQLiteStore (unwrapping
// EncryptedStore if present).
func IsLocalStore(s Store) bool {
	if enc, ok := s.(*EncryptedStore); ok {
		s = enc.Store
	}
	_, ok := s.(*SQLiteStore)
	return ok
}

// ExpiringEnvelope is the minimal header inspected by SweepExpired to garbage-
// collect expired or past-retention tombstoned objects safely.
type ExpiringEnvelope struct {
	Status                GrantStatus `json:"status,omitempty"`
	RecordExpiresAt       time.Time   `json:"record_expires_at,omitempty"`
	DeletedAt             *time.Time  `json:"deleted_at,omitempty"`
	LegacyRecordExpiresAt time.Time   `json:"RecordExpiresAt,omitempty"`
	LegacyDeletedAt       *time.Time  `json:"DeletedAt,omitempty"`
}

// SweepExpired scans a prefix and deletes only objects whose explicit
// RecordExpiresAt (or DeletedAt + tombstoneRetention) has passed, using
// conditional DeleteIfMatch so a concurrent replacement is never deleted.
func SweepExpired(ctx context.Context, store Store, prefix string, now time.Time, tombstoneRetention time.Duration) (swept int, err error) {
	entries, err := store.List(ctx, prefix, "", 0)
	if err != nil {
		return 0, err
	}
	for _, e := range entries {
		obj, gerr := store.Get(ctx, e.Key)
		if errors.Is(gerr, ErrNotFound) {
			continue
		}
		if gerr != nil {
			return swept, fmt.Errorf("sweep get %q: %w", e.Key, gerr)
		}
		var env ExpiringEnvelope
		if uerr := json.Unmarshal(obj.Data, &env); uerr != nil {
			continue
		}
		recExp := env.RecordExpiresAt
		if recExp.IsZero() {
			recExp = env.LegacyRecordExpiresAt
		}
		delAt := env.DeletedAt
		if delAt == nil {
			delAt = env.LegacyDeletedAt
		}
		expired := !recExp.IsZero() && !recExp.After(now)
		tombstoneOld := delAt != nil && now.Sub(*delAt) >= tombstoneRetention
		if expired || tombstoneOld {
			if derr := store.DeleteIfMatch(ctx, e.Key, obj.Version); derr != nil {
				if errors.Is(derr, ErrConflict) || errors.Is(derr, ErrNotFound) {
					continue
				}
				return swept, fmt.Errorf("sweep conditional delete %q: %w", e.Key, derr)
			}
			swept++
		}
	}
	return swept, nil
}
