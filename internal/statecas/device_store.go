package statecas

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/pkg/encoding/base58"
	"github.com/pomerium/pomerium/pkg/grpc/device"
	"github.com/pomerium/webauthn"
)

// ErrCredentialOwnerConflict is returned when a WebAuthn credential ID is
// already registered to a different owner.
var ErrCredentialOwnerConflict = errors.New("statecas: device credential already owned by another user")

var (
	// ErrDeviceEnrollmentAlreadyUsed is returned when an enrollment token has
	// already been claimed or completed by a different device credential.
	ErrDeviceEnrollmentAlreadyUsed = errors.New("statecas: device enrollment already claimed by another credential")
	// ErrDeviceEnrollmentWrongType is returned when an enrollment's device type
	// does not match the registration request.
	ErrDeviceEnrollmentWrongType = errors.New("statecas: device enrollment type mismatch")
	// ErrDeviceEnrollmentWrongUser is returned when an enrollment belongs to a
	// different user than the authenticated requester.
	ErrDeviceEnrollmentWrongUser = errors.New("statecas: device enrollment user mismatch")
)

type cachedDeviceEntry struct {
	data    []byte
	checked time.Time
}

type userDeviceIndex struct {
	UserID        string   `json:"user_id"`
	CredentialIDs []string `json:"credential_ids"`
}

// DeviceStore stores WebAuthn device types, enrollments, credentials, unique
// credential owners, and per-user device lists in a statecas.Store with bounded
// local caching for authorization hot-path reads.
type DeviceStore struct {
	store       Store
	revocations *RevocationList

	cacheMu sync.RWMutex
	cache   map[string]cachedDeviceEntry
	reads   singleflight.Group
}

var _ webauthn.CredentialStorage = (*DeviceStore)(nil)

// NewDeviceStore creates a DeviceStore backed by store.
func NewDeviceStore(store Store, revocations *RevocationList) *DeviceStore {
	return &DeviceStore{
		store:       store,
		revocations: revocations,
		cache:       make(map[string]cachedDeviceEntry),
	}
}

func (d *DeviceStore) cacheTTL() time.Duration {
	if d.revocations != nil && d.revocations.MaxStaleness > 0 {
		return d.revocations.MaxStaleness
	}
	return 30 * time.Second
}

func deviceHashKey(kind, id string) string {
	sum := sha256.Sum256([]byte(id))
	return fmt.Sprintf("devices/%s/%s.enc", kind, hex.EncodeToString(sum[:]))
}

func deviceCredentialKey(id string) string { return deviceHashKey("creds", id) }
func deviceEnrollmentKey(id string) string { return deviceHashKey("enrollments", id) }
func deviceTypeKey(id string) string       { return deviceHashKey("types", id) }
func deviceOwnerKey(credID []byte) string  { return deviceHashKey("owner-creds", base58.Encode(credID)) }
func deviceUserKey(userID string) string   { return deviceHashKey("users", userID) }

func (d *DeviceStore) cachedGet(ctx context.Context, key string) ([]byte, error) {
	if d.revocations != nil && !d.revocations.Ready() {
		return nil, ErrRevocationNotReady
	}
	ttl := d.cacheTTL()
	d.cacheMu.RLock()
	if ent, ok := d.cache[key]; ok && time.Since(ent.checked) < ttl {
		data := bytes.Clone(ent.data)
		d.cacheMu.RUnlock()
		return data, nil
	}
	d.cacheMu.RUnlock()

	val, err, _ := d.reads.Do(key, func() (any, error) {
		start := time.Now()
		obj, err := d.store.Get(ctx, key)
		if err != nil {
			return nil, err
		}
		d.cacheMu.Lock()
		d.cache[key] = cachedDeviceEntry{
			data:    bytes.Clone(obj.Data),
			checked: start,
		}
		d.cacheMu.Unlock()
		return bytes.Clone(obj.Data), nil
	})
	if err != nil {
		return nil, err
	}
	return val.([]byte), nil
}

func (d *DeviceStore) putCached(ctx context.Context, key string, data []byte) error {
	for range 6 {
		start := time.Now()
		obj, err := d.store.Get(ctx, key)
		if errors.Is(err, ErrNotFound) {
			_, err = d.store.PutIfNoneMatch(ctx, key, data)
		} else if err == nil {
			_, err = d.store.PutIfMatch(ctx, key, obj.Version, data)
		}
		if errors.Is(err, ErrConflict) {
			continue
		}
		if err != nil {
			return err
		}
		d.cacheMu.Lock()
		d.cache[key] = cachedDeviceEntry{
			data:    bytes.Clone(data),
			checked: start,
		}
		d.cacheMu.Unlock()
		return nil
	}
	return fmt.Errorf("put device object %s: %w", key, ErrConflict)
}

func (d *DeviceStore) deleteCached(ctx context.Context, key string) ([]byte, error) {
	for range 6 {
		obj, err := d.store.Get(ctx, key)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				d.cacheMu.Lock()
				delete(d.cache, key)
				d.cacheMu.Unlock()
			}
			return nil, err
		}
		err = d.store.DeleteIfMatch(ctx, key, obj.Version)
		if errors.Is(err, ErrConflict) {
			continue
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		d.cacheMu.Lock()
		delete(d.cache, key)
		d.cacheMu.Unlock()
		return obj.Data, nil
	}
	return nil, fmt.Errorf("delete device object %s: %w", key, ErrConflict)
}

// GetCredential implements webauthn.CredentialStorage for unique credential ownership.
func (d *DeviceStore) GetCredential(ctx context.Context, credentialID []byte) (*webauthn.Credential, error) {
	obj, err := d.store.Get(ctx, deviceOwnerKey(credentialID))
	if errors.Is(err, ErrNotFound) {
		return nil, webauthn.ErrCredentialNotFound
	}
	if err != nil {
		return nil, err
	}
	var rec device.OwnerCredentialRecord
	if err := proto.Unmarshal(obj.Data, &rec); err != nil {
		return nil, err
	}
	return &webauthn.Credential{
		ID:        rec.GetId(),
		OwnerID:   rec.GetOwnerId(),
		PublicKey: rec.GetPublicKey(),
	}, nil
}

// SetCredential implements webauthn.CredentialStorage, enforcing unique credential ownership.
func (d *DeviceStore) SetCredential(ctx context.Context, cred *webauthn.Credential) error {
	if cred == nil || len(cred.ID) == 0 {
		return errors.New("statecas: credential ID required")
	}
	key := deviceOwnerKey(cred.ID)
	rec := &device.OwnerCredentialRecord{
		Id:        cred.ID,
		OwnerId:   cred.OwnerID,
		PublicKey: cred.PublicKey,
	}
	data, err := proto.Marshal(rec)
	if err != nil {
		return err
	}
	for range 6 {
		obj, err := d.store.Get(ctx, key)
		if errors.Is(err, ErrNotFound) {
			_, err = d.store.PutIfNoneMatch(ctx, key, data)
			if errors.Is(err, ErrConflict) {
				continue
			}
			return err
		}
		if err != nil {
			return err
		}
		var existing device.OwnerCredentialRecord
		if uerr := proto.Unmarshal(obj.Data, &existing); uerr != nil {
			return uerr
		}
		if !bytes.Equal(existing.GetOwnerId(), cred.OwnerID) {
			return ErrCredentialOwnerConflict
		}
		_, err = d.store.PutIfMatch(ctx, key, obj.Version, data)
		if errors.Is(err, ErrConflict) {
			continue
		}
		return err
	}
	return fmt.Errorf("set owner credential: %w", ErrConflict)
}

// GetDeviceType loads a stored device.Type, returning ErrNotFound when absent.
func (d *DeviceStore) GetDeviceType(ctx context.Context, id string) (*device.Type, error) {
	data, err := d.cachedGet(ctx, deviceTypeKey(id))
	if err != nil {
		return nil, err
	}
	var dt device.Type
	if err := proto.Unmarshal(data, &dt); err != nil {
		return nil, err
	}
	return &dt, nil
}

// PutDeviceType persists a device.Type.
func (d *DeviceStore) PutDeviceType(ctx context.Context, dt *device.Type) error {
	if dt == nil || dt.GetId() == "" {
		return errors.New("statecas: device type ID required")
	}
	data, err := proto.Marshal(dt)
	if err != nil {
		return err
	}
	return d.putCached(ctx, deviceTypeKey(dt.GetId()), data)
}

// DeleteDeviceType deletes a stored custom device.Type.
func (d *DeviceStore) DeleteDeviceType(ctx context.Context, id string) error {
	if id == "" {
		return errors.New("statecas: device type ID required")
	}
	_, err := d.deleteCached(ctx, deviceTypeKey(id))
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

// ListDeviceTypes returns all custom device.Type records stored in statecas.
func (d *DeviceStore) ListDeviceTypes(ctx context.Context) ([]*device.Type, error) {
	var out []*device.Type
	var cursor string
	for {
		entries, err := d.store.List(ctx, "devices/types/", cursor, 256)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			cursor = e.Key
			obj, err := d.store.Get(ctx, e.Key)
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			var dt device.Type
			if uerr := proto.Unmarshal(obj.Data, &dt); uerr != nil {
				continue
			}
			out = append(out, &dt)
		}
		if len(entries) < 256 {
			break
		}
	}
	return out, nil
}

// DisableAllApprovals clears ApprovedBy on every approved device.Enrollment via
// CAS (used on restore so device approvals revoked after the backup cannot
// silently return). Returns the sorted list of disabled enrollment IDs.
func (d *DeviceStore) DisableAllApprovals(ctx context.Context) ([]string, error) {
	if d.store == nil {
		return nil, errors.New("statecas: device store not configured")
	}
	var disabled []string
	var cursor string
	for {
		entries, err := d.store.List(ctx, "devices/enrollments/", cursor, 256)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			cursor = e.Key
			for range 6 {
				start := time.Now()
				obj, gerr := d.store.Get(ctx, e.Key)
				if errors.Is(gerr, ErrNotFound) {
					break
				}
				if gerr != nil {
					return nil, gerr
				}
				var enr device.Enrollment
				if uerr := proto.Unmarshal(obj.Data, &enr); uerr != nil {
					return nil, uerr
				}
				if enr.GetApprovedBy() == "" {
					break
				}
				enr.ApprovedBy = ""
				data, merr := proto.Marshal(&enr)
				if merr != nil {
					return nil, merr
				}
				if _, perr := d.store.PutIfMatch(ctx, e.Key, obj.Version, data); perr != nil {
					if errors.Is(perr, ErrConflict) {
						continue
					}
					return nil, perr
				}
				d.cacheMu.Lock()
				d.cache[e.Key] = cachedDeviceEntry{data: bytes.Clone(data), checked: start}
				d.cacheMu.Unlock()
				disabled = append(disabled, enr.GetId())
				break
			}
		}
		if len(entries) < 256 {
			break
		}
	}
	slices.Sort(disabled)
	return disabled, nil
}

// ApproveDeviceEnrollment marks an existing device.Enrollment as approved by
// approvedBy using PutIfMatch.
func (d *DeviceStore) ApproveDeviceEnrollment(ctx context.Context, enrollmentID, approvedBy string) (*device.Enrollment, error) {
	if enrollmentID == "" || approvedBy == "" {
		return nil, errors.New("statecas: enrollment_id and approved_by required")
	}
	key := deviceEnrollmentKey(enrollmentID)
	for range 6 {
		start := time.Now()
		obj, err := d.store.Get(ctx, key)
		if err != nil {
			return nil, err
		}
		var enr device.Enrollment
		if err := proto.Unmarshal(obj.Data, &enr); err != nil {
			return nil, err
		}
		enr.ApprovedBy = approvedBy
		data, err := proto.Marshal(&enr)
		if err != nil {
			return nil, err
		}
		if _, err := d.store.PutIfMatch(ctx, key, obj.Version, data); err != nil {
			if errors.Is(err, ErrConflict) {
				continue
			}
			return nil, err
		}
		d.cacheMu.Lock()
		d.cache[key] = cachedDeviceEntry{data: bytes.Clone(data), checked: start}
		d.cacheMu.Unlock()
		return &enr, nil
	}
	return nil, fmt.Errorf("approve device enrollment %s: %w", enrollmentID, ErrConflict)
}

// RevokeDeviceCredential revokes a device credential and its enrollment while
// preserving the unique OwnerCredentialRecord so another user cannot hijack
// the revoked credential ID.
func (d *DeviceStore) RevokeDeviceCredential(ctx context.Context, userID, credID string) error {
	if credID == "" {
		return errors.New("statecas: device credential ID required")
	}
	data, err := d.deleteCached(ctx, deviceCredentialKey(credID))
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if len(data) > 0 {
		var cred device.Credential
		if uerr := proto.Unmarshal(data, &cred); uerr == nil {
			if cred.GetEnrollmentId() != "" {
				_, derr := d.deleteCached(ctx, deviceEnrollmentKey(cred.GetEnrollmentId()))
				if derr != nil && !errors.Is(derr, ErrNotFound) {
					return derr
				}
			}
			if userID == "" {
				userID = cred.GetUserId()
			}
		}
	}
	if userID != "" {
		if err := d.RemoveUserDeviceCredentialID(ctx, userID, credID); err != nil {
			return err
		}
	}
	return nil
}

// GetDeviceCredential loads a device.Credential, using bounded local caching.
func (d *DeviceStore) GetDeviceCredential(ctx context.Context, id string) (*device.Credential, error) {
	data, err := d.cachedGet(ctx, deviceCredentialKey(id))
	if err != nil {
		return nil, err
	}
	var cred device.Credential
	if err := proto.Unmarshal(data, &cred); err != nil {
		return nil, err
	}
	return &cred, nil
}

// PutDeviceCredential persists a device.Credential.
func (d *DeviceStore) PutDeviceCredential(ctx context.Context, cred *device.Credential) error {
	if cred == nil || cred.GetId() == "" {
		return errors.New("statecas: device credential ID required")
	}
	data, err := proto.Marshal(cred)
	if err != nil {
		return err
	}
	return d.putCached(ctx, deviceCredentialKey(cred.GetId()), data)
}

// DeleteDeviceCredential removes a device.Credential and its unique owner record.
func (d *DeviceStore) DeleteDeviceCredential(ctx context.Context, id string) (*device.Credential, error) {
	data, err := d.deleteCached(ctx, deviceCredentialKey(id))
	if err != nil {
		return nil, err
	}
	var cred device.Credential
	if err := proto.Unmarshal(data, &cred); err != nil {
		return nil, err
	}
	if rawID := cred.GetWebauthn().GetId(); len(rawID) > 0 {
		_, _ = d.deleteCached(ctx, deviceOwnerKey(rawID))
	}
	return &cred, nil
}

// GetDeviceEnrollment loads a device.Enrollment, using bounded local caching.
func (d *DeviceStore) GetDeviceEnrollment(ctx context.Context, id string) (*device.Enrollment, error) {
	data, err := d.cachedGet(ctx, deviceEnrollmentKey(id))
	if err != nil {
		return nil, err
	}
	var enr device.Enrollment
	if err := proto.Unmarshal(data, &enr); err != nil {
		return nil, err
	}
	return &enr, nil
}

// PutDeviceEnrollment persists a device.Enrollment.
func (d *DeviceStore) PutDeviceEnrollment(ctx context.Context, enr *device.Enrollment) error {
	if enr == nil || enr.GetId() == "" {
		return errors.New("statecas: device enrollment ID required")
	}
	data, err := proto.Marshal(enr)
	if err != nil {
		return err
	}
	return d.putCached(ctx, deviceEnrollmentKey(enr.GetId()), data)
}

// ClaimDeviceEnrollment atomically claims an existing device.Enrollment for
// credentialID via CAS on the enrollment object's version before any device
// credential or user index is written. A retry with the same credentialID
// succeeds idempotently; a claim by a different credentialID fails with
// ErrDeviceEnrollmentAlreadyUsed.
func (d *DeviceStore) ClaimDeviceEnrollment(ctx context.Context, enrollmentID, deviceTypeID, userID, credentialID string) (*device.Enrollment, error) {
	if enrollmentID == "" || credentialID == "" {
		return nil, errors.New("statecas: enrollment_id and credential_id required")
	}
	key := deviceEnrollmentKey(enrollmentID)
	for range 6 {
		start := time.Now()
		obj, err := d.store.Get(ctx, key)
		if err != nil {
			return nil, err
		}
		var enr device.Enrollment
		if err := proto.Unmarshal(obj.Data, &enr); err != nil {
			return nil, err
		}
		if enr.GetTypeId() != deviceTypeID {
			return nil, ErrDeviceEnrollmentWrongType
		}
		if enr.GetUserId() != userID {
			return nil, ErrDeviceEnrollmentWrongUser
		}
		if existing := enr.GetCredentialId(); existing != "" {
			if existing != credentialID {
				return nil, ErrDeviceEnrollmentAlreadyUsed
			}
			// Already claimed by this exact credential; continue idempotently.
			return &enr, nil
		}
		if enr.GetEnrolledAt().IsValid() {
			return nil, ErrDeviceEnrollmentAlreadyUsed
		}
		enr.CredentialId = credentialID
		data, err := proto.Marshal(&enr)
		if err != nil {
			return nil, err
		}
		if _, err := d.store.PutIfMatch(ctx, key, obj.Version, data); err != nil {
			if errors.Is(err, ErrConflict) {
				continue
			}
			return nil, err
		}
		d.cacheMu.Lock()
		d.cache[key] = cachedDeviceEntry{data: bytes.Clone(data), checked: start}
		d.cacheMu.Unlock()
		return &enr, nil
	}
	return nil, fmt.Errorf("claim device enrollment %s: %w", enrollmentID, ErrConflict)
}

// FinalizeDeviceEnrollment conditionally stamps EnrolledAt, UserAgent, and
// IpAddress on an enrollment already claimed by credentialID via CAS.
func (d *DeviceStore) FinalizeDeviceEnrollment(ctx context.Context, enrollmentID, credentialID, userAgent, ipAddress string) (*device.Enrollment, error) {
	if enrollmentID == "" || credentialID == "" {
		return nil, errors.New("statecas: enrollment_id and credential_id required")
	}
	key := deviceEnrollmentKey(enrollmentID)
	for range 6 {
		start := time.Now()
		obj, err := d.store.Get(ctx, key)
		if err != nil {
			return nil, err
		}
		var enr device.Enrollment
		if err := proto.Unmarshal(obj.Data, &enr); err != nil {
			return nil, err
		}
		if existing := enr.GetCredentialId(); existing != "" && existing != credentialID {
			return nil, ErrDeviceEnrollmentAlreadyUsed
		}
		if enr.GetEnrolledAt().IsValid() && enr.GetCredentialId() == credentialID {
			return &enr, nil
		}
		enr.CredentialId = credentialID
		enr.EnrolledAt = timestamppb.Now()
		enr.UserAgent = userAgent
		enr.IpAddress = ipAddress
		data, err := proto.Marshal(&enr)
		if err != nil {
			return nil, err
		}
		if _, err := d.store.PutIfMatch(ctx, key, obj.Version, data); err != nil {
			if errors.Is(err, ErrConflict) {
				continue
			}
			return nil, err
		}
		d.cacheMu.Lock()
		d.cache[key] = cachedDeviceEntry{data: bytes.Clone(data), checked: start}
		d.cacheMu.Unlock()
		return &enr, nil
	}
	return nil, fmt.Errorf("finalize device enrollment %s: %w", enrollmentID, ErrConflict)
}

// DeleteDeviceEnrollment removes a device.Enrollment.
func (d *DeviceStore) DeleteDeviceEnrollment(ctx context.Context, id string) (*device.Enrollment, error) {
	data, err := d.deleteCached(ctx, deviceEnrollmentKey(id))
	if err != nil {
		return nil, err
	}
	var enr device.Enrollment
	if err := proto.Unmarshal(data, &enr); err != nil {
		return nil, err
	}
	return &enr, nil
}

// GetUserDeviceCredentialIDs returns the authoritative list of enrolled device
// credential IDs for userID.
func (d *DeviceStore) GetUserDeviceCredentialIDs(ctx context.Context, userID string) ([]string, error) {
	if userID == "" {
		return nil, nil
	}
	obj, err := d.store.Get(ctx, deviceUserKey(userID))
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var idx userDeviceIndex
	if err := json.Unmarshal(obj.Data, &idx); err != nil {
		return nil, err
	}
	return slices.Clone(idx.CredentialIDs), nil
}

// AddUserDeviceCredentialID conditionally adds credID to userID's device list.
func (d *DeviceStore) AddUserDeviceCredentialID(ctx context.Context, userID, credID string) error {
	if userID == "" || credID == "" {
		return nil
	}
	key := deviceUserKey(userID)
	for range 6 {
		obj, err := d.store.Get(ctx, key)
		var idx userDeviceIndex
		var version string
		if errors.Is(err, ErrNotFound) {
			idx = userDeviceIndex{UserID: userID}
		} else if err != nil {
			return err
		} else {
			if err := json.Unmarshal(obj.Data, &idx); err != nil {
				return err
			}
			version = obj.Version
		}
		if slices.Contains(idx.CredentialIDs, credID) {
			return nil
		}
		idx.CredentialIDs = append(idx.CredentialIDs, credID)
		data, err := json.Marshal(idx)
		if err != nil {
			return err
		}
		if version == "" {
			_, err = d.store.PutIfNoneMatch(ctx, key, data)
		} else {
			_, err = d.store.PutIfMatch(ctx, key, version, data)
		}
		if errors.Is(err, ErrConflict) {
			continue
		}
		return err
	}
	return fmt.Errorf("add user device credential: %w", ErrConflict)
}

// RemoveUserDeviceCredentialID conditionally removes credID from userID's device list.
func (d *DeviceStore) RemoveUserDeviceCredentialID(ctx context.Context, userID, credID string) error {
	if userID == "" || credID == "" {
		return nil
	}
	key := deviceUserKey(userID)
	for range 6 {
		obj, err := d.store.Get(ctx, key)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		var idx userDeviceIndex
		if err := json.Unmarshal(obj.Data, &idx); err != nil {
			return err
		}
		if !slices.Contains(idx.CredentialIDs, credID) {
			return nil
		}
		idx.CredentialIDs = slices.DeleteFunc(idx.CredentialIDs, func(s string) bool { return s == credID })
		data, err := json.Marshal(idx)
		if err != nil {
			return err
		}
		_, err = d.store.PutIfMatch(ctx, key, obj.Version, data)
		if errors.Is(err, ErrConflict) {
			continue
		}
		return err
	}
	return fmt.Errorf("remove user device credential: %w", ErrConflict)
}
