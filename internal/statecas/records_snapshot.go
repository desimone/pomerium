package statecas

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/protoutil"
)

const (
	// DirectoryEvidenceMaxAge is the fixed maximum age from SourceTime that
	// directory user/group snapshots remain usable for authorization and
	// trusted headers. Re-reading the same snapshot never renews this limit.
	DirectoryEvidenceMaxAge = 10 * time.Minute
	// MaxSnapshotFutureSkew is the maximum amount a snapshot's SourceTime may
	// lie ahead of the local clock on publish or delete.
	MaxSnapshotFutureSkew = 1 * time.Minute
)

var (
	// ErrStaleSnapshotSource indicates a publish or delete carries a SourceTime
	// older than the currently stored snapshot.
	ErrStaleSnapshotSource = errors.New("statecas: snapshot source_time is older than stored snapshot")
	// ErrFutureSnapshotSource indicates a publish or delete carries a SourceTime
	// more than MaxSnapshotFutureSkew ahead of the local clock.
	ErrFutureSnapshotSource = errors.New("statecas: snapshot source_time is too far in the future")
	// ErrConflictingSnapshotSource indicates a publish or delete has the same
	// SourceTime as the stored snapshot but different content or delete state.
	ErrConflictingSnapshotSource = errors.New("statecas: snapshot has equal source_time with different content")
	// ErrEvidenceExpired indicates directory data exceeded DirectoryEvidenceMaxAge
	// from its SourceTime.
	ErrEvidenceExpired = errors.New("statecas: directory evidence expired past source_time limit")
	// ErrRecordTypeMissing indicates no active snapshot has been published for
	// the requested record type (distinct from ErrNotFound on an active/empty
	// snapshot and from a failed lookup).
	ErrRecordTypeMissing = errors.New("statecas: record type snapshot not published")
)

// IsDirectoryRecordType reports whether recordType is subject to the
// 10-minute directory evidence age limit.
func IsDirectoryRecordType(recordType string) bool {
	return recordType == "pomerium.io/DirectoryUser" || recordType == "pomerium.io/DirectoryGroup"
}

// RecordSnapshot holds one atomically published versioned dataset for a single
// record type (for example pomerium.io/DirectoryUser, pomerium.io/DirectoryGroup,
// IP/CIDR feeds, or custom Rego get_databroker_record tables).
type RecordSnapshot struct {
	Type       string                     `json:"type"`
	Revision   uint64                     `json:"revision"`
	SourceTime time.Time                  `json:"source_time,omitzero"`
	UpdatedAt  time.Time                  `json:"updated_at"`
	DeletedAt  *time.Time                 `json:"deleted_at,omitempty"`
	CIDRField  string                     `json:"cidr_field,omitempty"`
	Records    map[string]json.RawMessage `json:"records"`
}

func (s *RecordSnapshot) evidenceDeadline(observedAt time.Time) time.Time {
	if s == nil || !IsDirectoryRecordType(s.Type) {
		return time.Time{}
	}
	ref := s.SourceTime
	if ref.IsZero() {
		ref = s.UpdatedAt
	}
	if ref.IsZero() {
		return time.Time{}
	}
	ref = ref.UTC()
	// Never count a negative age (SourceTime slightly ahead of local/write
	// clock) as extra lifetime past DirectoryEvidenceMaxAge.
	if !s.UpdatedAt.IsZero() && ref.After(s.UpdatedAt.UTC()) {
		ref = s.UpdatedAt.UTC()
	}
	if !observedAt.IsZero() && ref.After(observedAt.UTC()) {
		ref = observedAt.UTC()
	}
	return ref.Add(DirectoryEvidenceMaxAge)
}

type cidrEntry struct {
	prefix netip.Prefix
	id     string
	raw    json.RawMessage
}

type cachedRecordSnapshot struct {
	snap      *RecordSnapshot // nil means authoritatively known absent (ErrRecordTypeMissing)
	cidrs     []cidrEntry     // sorted longest-prefix-first for IP lookup
	checked   time.Time
	firstSeen time.Time
}

// RecordSnapshotStore publishes and caches encrypted, CAS-versioned record
// snapshots with exact-ID and IP/CIDR prefix indexes for self-hosted Core.
type RecordSnapshotStore struct {
	store       Store
	revocations *RevocationList
	Now         func() time.Time

	cacheMu sync.RWMutex
	cache   map[string]cachedRecordSnapshot
	reads   singleflight.Group
}

// NewRecordSnapshotStore creates a RecordSnapshotStore backed by store.
func NewRecordSnapshotStore(store Store, revocations *RevocationList) *RecordSnapshotStore {
	return &RecordSnapshotStore{
		store:       store,
		revocations: revocations,
		Now:         time.Now,
		cache:       make(map[string]cachedRecordSnapshot),
	}
}

func (r *RecordSnapshotStore) now() time.Time {
	if r != nil && r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func recordSnapshotKey(recordType string) string {
	sum := sha256.Sum256([]byte(recordType))
	return "records/snapshots/" + hex.EncodeToString(sum[:]) + ".enc"
}

func (r *RecordSnapshotStore) cacheTTL() time.Duration {
	if r.revocations != nil && r.revocations.MaxStaleness > 0 {
		return r.revocations.MaxStaleness
	}
	return 30 * time.Second
}

func canonicalJSON(raw json.RawMessage) ([]byte, error) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return json.Marshal(v)
}

func snapshotContentEqual(existing RecordSnapshot, cidrField string, records map[string]json.RawMessage) bool {
	if strings.TrimSpace(existing.CIDRField) != strings.TrimSpace(cidrField) {
		return false
	}
	if len(existing.Records) != len(records) {
		return false
	}
	for k, wantRaw := range records {
		gotRaw, ok := existing.Records[k]
		if !ok {
			return false
		}
		if bytes.Equal(bytes.TrimSpace(gotRaw), bytes.TrimSpace(wantRaw)) {
			continue
		}
		cb1, err1 := canonicalJSON(gotRaw)
		cb2, err2 := canonicalJSON(wantRaw)
		if err1 != nil || err2 != nil || !bytes.Equal(cb1, cb2) {
			return false
		}
	}
	return true
}

// Publish atomically writes a complete snapshot for recordType via CAS,
// enforcing monotonic SourceTime ordering:
//   - sourceTime older than stored SourceTime is rejected (ErrStaleSnapshotSource)
//   - equal sourceTime with identical content succeeds without a write
//   - equal sourceTime with different content is rejected (ErrConflictingSnapshotSource)
//   - undecodable stored snapshots return an error instead of resetting revision
func (r *RecordSnapshotStore) Publish(ctx context.Context, recordType string, records map[string]json.RawMessage, cidrField string, sourceTime time.Time) (uint64, error) {
	if r.store == nil {
		return 0, errors.New("statecas: record snapshot store not configured")
	}
	recordType = strings.TrimSpace(recordType)
	if recordType == "" {
		return 0, errors.New("statecas: record type is required")
	}
	if sourceTime.IsZero() {
		return 0, errors.New("statecas: source_time is required")
	}
	sourceTime = sourceTime.UTC()
	if now := r.now().UTC(); sourceTime.After(now.Add(MaxSnapshotFutureSkew)) {
		return 0, fmt.Errorf("%w: got %s > now+%s (%s)",
			ErrFutureSnapshotSource, sourceTime.Format(time.RFC3339Nano), MaxSnapshotFutureSkew, now.Add(MaxSnapshotFutureSkew).Format(time.RFC3339Nano))
	}
	trimmedCIDR := strings.TrimSpace(cidrField)
	key := recordSnapshotKey(recordType)
	for range 6 {
		start := r.now()
		var prevRev uint64
		var prevVersion string
		obj, err := r.store.Get(ctx, key)
		if err == nil {
			var existing RecordSnapshot
			if uerr := json.Unmarshal(obj.Data, &existing); uerr != nil {
				return 0, fmt.Errorf("decode record snapshot %s: %w", key, uerr)
			}
			if !existing.SourceTime.IsZero() {
				if sourceTime.Before(existing.SourceTime) {
					return 0, fmt.Errorf("%w: got %s < stored %s", ErrStaleSnapshotSource, sourceTime.Format(time.RFC3339Nano), existing.SourceTime.Format(time.RFC3339Nano))
				}
				if sourceTime.Equal(existing.SourceTime) {
					if existing.DeletedAt == nil && snapshotContentEqual(existing, trimmedCIDR, records) {
						return existing.Revision, nil
					}
					return 0, fmt.Errorf("%w: %s at %s", ErrConflictingSnapshotSource, recordType, sourceTime.Format(time.RFC3339Nano))
				}
			}
			prevRev = existing.Revision
			prevVersion = obj.Version
		} else if !errors.Is(err, ErrNotFound) {
			return 0, err
		}
		snap := &RecordSnapshot{
			Type:       recordType,
			Revision:   prevRev + 1,
			SourceTime: sourceTime,
			UpdatedAt:  r.now().UTC(),
			CIDRField:  trimmedCIDR,
			Records:    records,
		}
		data, merr := json.Marshal(snap)
		if merr != nil {
			return 0, merr
		}
		if prevVersion == "" {
			_, err = r.store.PutIfNoneMatch(ctx, key, data)
		} else {
			_, err = r.store.PutIfMatch(ctx, key, prevVersion, data)
		}
		if errors.Is(err, ErrConflict) {
			continue
		}
		if err != nil {
			return 0, err
		}
		r.cacheMu.Lock()
		r.cache[recordType] = cachedRecordSnapshot{
			snap:      snap,
			cidrs:     buildCIDRIndex(snap),
			checked:   start,
			firstSeen: start,
		}
		r.cacheMu.Unlock()
		return snap.Revision, nil
	}
	return 0, fmt.Errorf("publish record snapshot %s: %w", recordType, ErrConflict)
}

// DeleteType tombstones a record type snapshot via CAS following the same
// SourceTime ordering rules as Publish.
func (r *RecordSnapshotStore) DeleteType(ctx context.Context, recordType string, sourceTime time.Time) error {
	if r.store == nil {
		return errors.New("statecas: record snapshot store not configured")
	}
	recordType = strings.TrimSpace(recordType)
	if recordType == "" {
		return errors.New("statecas: record type is required")
	}
	if sourceTime.IsZero() {
		return errors.New("statecas: source_time is required")
	}
	sourceTime = sourceTime.UTC()
	if now := r.now().UTC(); sourceTime.After(now.Add(MaxSnapshotFutureSkew)) {
		return fmt.Errorf("%w: got %s > now+%s (%s)",
			ErrFutureSnapshotSource, sourceTime.Format(time.RFC3339Nano), MaxSnapshotFutureSkew, now.Add(MaxSnapshotFutureSkew).Format(time.RFC3339Nano))
	}
	key := recordSnapshotKey(recordType)
	for range 6 {
		start := r.now()
		var prevRev uint64
		var prevVersion string
		obj, err := r.store.Get(ctx, key)
		if err == nil {
			var existing RecordSnapshot
			if uerr := json.Unmarshal(obj.Data, &existing); uerr != nil {
				return fmt.Errorf("decode record snapshot %s: %w", key, uerr)
			}
			if !existing.SourceTime.IsZero() {
				if sourceTime.Before(existing.SourceTime) {
					return fmt.Errorf("%w: got %s < stored %s", ErrStaleSnapshotSource, sourceTime.Format(time.RFC3339Nano), existing.SourceTime.Format(time.RFC3339Nano))
				}
				if sourceTime.Equal(existing.SourceTime) {
					if existing.DeletedAt != nil {
						return nil
					}
					return fmt.Errorf("%w: %s delete at %s conflicts with active snapshot", ErrConflictingSnapshotSource, recordType, sourceTime.Format(time.RFC3339Nano))
				}
			}
			prevRev = existing.Revision
			prevVersion = obj.Version
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		now := r.now().UTC()
		snap := &RecordSnapshot{
			Type:       recordType,
			Revision:   prevRev + 1,
			SourceTime: sourceTime,
			UpdatedAt:  now,
			DeletedAt:  &now,
		}
		data, merr := json.Marshal(snap)
		if merr != nil {
			return merr
		}
		if prevVersion == "" {
			_, err = r.store.PutIfNoneMatch(ctx, key, data)
		} else {
			_, err = r.store.PutIfMatch(ctx, key, prevVersion, data)
		}
		if errors.Is(err, ErrConflict) {
			continue
		}
		if err != nil {
			return err
		}
		r.cacheMu.Lock()
		r.cache[recordType] = cachedRecordSnapshot{snap: nil, checked: start}
		r.cacheMu.Unlock()
		return nil
	}
	return ErrConflict
}

// ListAllTypes returns all stored record snapshots including deleted-type
// tombstones. Returns an error if any snapshot fails to decode.
func (r *RecordSnapshotStore) ListAllTypes(ctx context.Context) ([]RecordSnapshot, error) {
	if r.store == nil {
		return nil, errors.New("statecas: record snapshot store not configured")
	}
	var out []RecordSnapshot
	var cursor string
	for {
		entries, err := r.store.List(ctx, "records/snapshots/", cursor, 256)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			cursor = e.Key
			obj, err := r.store.Get(ctx, e.Key)
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			var snap RecordSnapshot
			if uerr := json.Unmarshal(obj.Data, &snap); uerr != nil {
				return nil, fmt.Errorf("decode record snapshot %s: %w", e.Key, uerr)
			}
			out = append(out, RecordSnapshot{
				Type:       snap.Type,
				Revision:   snap.Revision,
				SourceTime: snap.SourceTime,
				UpdatedAt:  snap.UpdatedAt,
				DeletedAt:  snap.DeletedAt,
				CIDRField:  snap.CIDRField,
				Records:    snap.Records,
			})
		}
		if len(entries) < 256 {
			break
		}
	}
	return out, nil
}

// ListTypes returns metadata for all active (non-deleted) published record
// snapshots. Returns an error if any stored snapshot fails to decode.
func (r *RecordSnapshotStore) ListTypes(ctx context.Context) ([]RecordSnapshot, error) {
	all, err := r.ListAllTypes(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]RecordSnapshot, 0, len(all))
	for _, snap := range all {
		if snap.DeletedAt != nil {
			continue
		}
		out = append(out, snap)
	}
	return out, nil
}

func (r *RecordSnapshotStore) load(ctx context.Context, recordType string) (cachedRecordSnapshot, error) {
	if r.revocations != nil && !r.revocations.Ready() {
		return cachedRecordSnapshot{}, ErrRevocationNotReady
	}
	ttl := r.cacheTTL()
	now := r.now()
	r.cacheMu.RLock()
	if ent, ok := r.cache[recordType]; ok && now.Sub(ent.checked) < ttl {
		exp := ent.snap.evidenceDeadline(ent.firstSeen)
		if exp.IsZero() || now.UTC().Before(exp) {
			r.cacheMu.RUnlock()
			return ent, nil
		}
	}
	r.cacheMu.RUnlock()

	val, err, _ := r.reads.Do(recordType, func() (any, error) {
		start := r.now()
		obj, err := r.store.Get(ctx, recordSnapshotKey(recordType))
		if errors.Is(err, ErrNotFound) {
			ent := cachedRecordSnapshot{snap: nil, checked: start}
			r.cacheMu.Lock()
			r.cache[recordType] = ent
			r.cacheMu.Unlock()
			return ent, nil
		}
		if err != nil {
			return cachedRecordSnapshot{}, err
		}
		var snap RecordSnapshot
		if err := json.Unmarshal(obj.Data, &snap); err != nil {
			return cachedRecordSnapshot{}, err
		}
		if snap.DeletedAt != nil {
			ent := cachedRecordSnapshot{snap: nil, checked: start}
			r.cacheMu.Lock()
			r.cache[recordType] = ent
			r.cacheMu.Unlock()
			return ent, nil
		}
		r.cacheMu.Lock()
		firstSeen := start
		if prev, ok := r.cache[recordType]; ok && prev.snap != nil &&
			prev.snap.Revision == snap.Revision && prev.snap.SourceTime.Equal(snap.SourceTime) &&
			!prev.firstSeen.IsZero() && prev.firstSeen.Before(firstSeen) {
			firstSeen = prev.firstSeen
		}
		ent := cachedRecordSnapshot{
			snap:      &snap,
			cidrs:     buildCIDRIndex(&snap),
			checked:   start,
			firstSeen: firstSeen,
		}
		r.cache[recordType] = ent
		r.cacheMu.Unlock()
		return ent, nil
	})
	if err != nil {
		return cachedRecordSnapshot{}, err
	}
	ent := val.(cachedRecordSnapshot)
	if exp := ent.snap.evidenceDeadline(ent.firstSeen); !exp.IsZero() && !r.now().UTC().Before(exp) {
		return cachedRecordSnapshot{}, fmt.Errorf("%w: %s source_time=%s (limit %v)",
			ErrEvidenceExpired, recordType, ent.snap.SourceTime.Format(time.RFC3339), DirectoryEvidenceMaxAge)
	}
	return ent, nil
}

// Lookup resolves a single record by exact ID or (when idOrIP parses as an IP
// address) by longest-prefix CIDR match. Returns:
//   - ErrRecordTypeMissing when the record type snapshot has not been published (or was deleted)
//   - ErrNotFound when the snapshot exists (including an empty set) and idOrIP is absent
//   - a non-nil error (e.g. ErrEvidenceExpired, ErrRevocationNotReady, store error) on lookup failure
func (r *RecordSnapshotStore) Lookup(ctx context.Context, recordType, idOrIP string) (*databroker.Record, error) {
	if r == nil || r.store == nil {
		return nil, ErrRecordTypeMissing
	}
	if recordType == "" || idOrIP == "" {
		return nil, ErrNotFound
	}
	ent, err := r.load(ctx, recordType)
	if err != nil {
		return nil, err
	}
	if ent.snap == nil {
		return nil, ErrRecordTypeMissing
	}
	if raw, ok := ent.snap.Records[idOrIP]; ok {
		return jsonToDataBrokerRecord(recordType, idOrIP, raw)
	}
	if len(ent.cidrs) > 0 {
		if addr, perr := netip.ParseAddr(idOrIP); perr == nil {
			addr = addr.Unmap()
			for _, ce := range ent.cidrs {
				if ce.prefix.Contains(addr) {
					return jsonToDataBrokerRecord(recordType, ce.id, ce.raw)
				}
			}
		}
	}
	return nil, ErrNotFound
}

// LookupJSON unmarshals a single record by exact ID into dst.
func (r *RecordSnapshotStore) LookupJSON(ctx context.Context, recordType, id string, dst any) error {
	if r == nil || r.store == nil {
		return ErrRecordTypeMissing
	}
	if recordType == "" || id == "" {
		return ErrNotFound
	}
	ent, err := r.load(ctx, recordType)
	if err != nil {
		return err
	}
	if ent.snap == nil {
		return ErrRecordTypeMissing
	}
	raw, ok := ent.snap.Records[id]
	if !ok {
		return ErrNotFound
	}
	return json.Unmarshal(raw, dst)
}

// Deadline returns the earliest expiry bound across local cache TTL and
// directory evidence SourceTime limit so assertions depending on directory or
// custom records never outlive their freshness bound.
func (r *RecordSnapshotStore) Deadline(recordType string) time.Time {
	if r == nil {
		return time.Time{}
	}
	ttl := r.cacheTTL()
	r.cacheMu.RLock()
	defer r.cacheMu.RUnlock()
	ent, ok := r.cache[recordType]
	if !ok || ent.checked.IsZero() {
		return time.Time{}
	}
	deadline := ent.checked.Add(ttl).UTC()
	if ev := ent.snap.evidenceDeadline(ent.firstSeen); !ev.IsZero() && ev.Before(deadline) {
		deadline = ev
	}
	return deadline
}

func jsonToDataBrokerRecord(recordType, id string, raw json.RawMessage) (*databroker.Record, error) {
	st := new(structpb.Struct)
	if err := protojson.Unmarshal(raw, st); err != nil {
		return nil, fmt.Errorf("statecas: decode record %s/%s: %w", recordType, id, err)
	}
	return &databroker.Record{
		Type: recordType,
		Id:   id,
		Data: protoutil.NewAny(st),
	}, nil
}

func buildCIDRIndex(snap *RecordSnapshot) []cidrEntry {
	if snap == nil || len(snap.Records) == 0 {
		return nil
	}
	var out []cidrEntry
	addPrefix := func(rawPrefix, id string, raw json.RawMessage) {
		rawPrefix = strings.TrimSpace(rawPrefix)
		if rawPrefix == "" {
			return
		}
		if p, err := netip.ParsePrefix(rawPrefix); err == nil {
			out = append(out, cidrEntry{prefix: p.Masked(), id: id, raw: raw})
		} else if a, aerr := netip.ParseAddr(rawPrefix); aerr == nil {
			a = a.Unmap()
			out = append(out, cidrEntry{prefix: netip.PrefixFrom(a, a.BitLen()), id: id, raw: raw})
		}
	}
	addFieldVal := func(val any, id string, raw json.RawMessage) {
		switch v := val.(type) {
		case string:
			addPrefix(v, id, raw)
		case []any:
			for _, elem := range v {
				if s, ok := elem.(string); ok {
					addPrefix(s, id, raw)
				}
			}
		}
	}
	for id, raw := range snap.Records {
		// Support CIDR directly as record ID (e.g. "10.99.0.0/16")
		if strings.Contains(id, "/") {
			addPrefix(id, id, raw)
		}
		var obj map[string]any
		if json.Unmarshal(raw, &obj) == nil {
			if snap.CIDRField != "" {
				addFieldVal(obj[snap.CIDRField], id, raw)
			}
			// S7 (B8): always index legacy nested "$index.cidr" values as well.
			if idx, ok := obj["$index"].(map[string]any); ok {
				addFieldVal(idx["cidr"], id, raw)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].prefix.Bits() > out[j].prefix.Bits()
	})
	return out
}
