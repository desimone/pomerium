package statecas

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/pomerium/pomerium/pkg/grpc/session"
)

// SSHBindingStore owns persistent SSH IdentityBinding and live SessionBinding
// records keyed by protocol key ID, allowing active SSH streams to revalidate
// on deadline or revocation changes without DataBroker watches.
type SSHBindingStore struct {
	Store Store
	Now   func() time.Time
}

type sshBindingDoc struct {
	BindingPB       []byte     `json:"binding_pb"`
	RecordExpiresAt time.Time  `json:"record_expires_at,omitempty"`
	DeletedAt       *time.Time `json:"deleted_at,omitempty"`
}

func sshSessionBindingKey(bindingID string) string {
	return "ssh/session_bindings/" + bindingID + ".json"
}
func sshIdentityBindingKey(bindingID string) string {
	return "ssh/identity_bindings/" + bindingID + ".json"
}
func sshSessionIndexKey(sessionID string) string {
	return "ssh/by_session/" + sessionID + ".json"
}

type sshSessionIndexDoc struct {
	BindingIDs []string `json:"binding_ids"`
}

func (s *SSHBindingStore) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *SSHBindingStore) upsertKey(ctx context.Context, key string, data []byte) error {
	for range 6 {
		obj, gerr := s.Store.Get(ctx, key)
		if errors.Is(gerr, ErrNotFound) {
			if _, perr := s.Store.PutIfNoneMatch(ctx, key, data); errors.Is(perr, ErrConflict) {
				continue
			} else {
				return perr
			}
		}
		if gerr != nil {
			return gerr
		}
		if _, perr := s.Store.PutIfMatch(ctx, key, obj.Version, data); errors.Is(perr, ErrConflict) {
			continue
		} else {
			return perr
		}
	}
	return ErrConflict
}

func (s *SSHBindingStore) PutSessionBinding(ctx context.Context, bindingID string, sb *session.SessionBinding) error {
	if s.Store == nil {
		return errors.New("statecas: ssh binding store not configured")
	}
	raw, err := proto.Marshal(sb)
	if err != nil {
		return err
	}
	doc := sshBindingDoc{BindingPB: raw}
	if sb.GetExpiresAt() != nil {
		doc.RecordExpiresAt = sb.GetExpiresAt().AsTime().UTC()
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	if err := s.upsertKey(ctx, sshSessionBindingKey(bindingID), data); err != nil {
		return err
	}
	if sid := sb.GetSessionId(); sid != "" {
		return s.addSessionIndex(ctx, sid, bindingID)
	}
	return nil
}

func (s *SSHBindingStore) addSessionIndex(ctx context.Context, sessionID, bindingID string) error {
	key := sshSessionIndexKey(sessionID)
	for range 6 {
		var doc sshSessionIndexDoc
		var version string
		obj, err := s.Store.Get(ctx, key)
		if err == nil {
			if uerr := json.Unmarshal(obj.Data, &doc); uerr != nil {
				return uerr
			}
			version = obj.Version
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		if slices.Contains(doc.BindingIDs, bindingID) {
			return nil
		}
		doc.BindingIDs = append(doc.BindingIDs, bindingID)
		data, err := json.Marshal(doc)
		if err != nil {
			return err
		}
		if version == "" {
			_, err = s.Store.PutIfNoneMatch(ctx, key, data)
		} else {
			_, err = s.Store.PutIfMatch(ctx, key, version, data)
		}
		if errors.Is(err, ErrConflict) {
			continue
		}
		return err
	}
	return ErrConflict
}

// RevokeSessionBindingsBySession revokes all SSH session bindings associated
// with sessionID using the O(1) per-session index key (zero bucket LIST calls).
func (s *SSHBindingStore) RevokeSessionBindingsBySession(ctx context.Context, sessionID string) error {
	if s.Store == nil || sessionID == "" {
		return nil
	}
	key := sshSessionIndexKey(sessionID)
	obj, err := s.Store.Get(ctx, key)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	var doc sshSessionIndexDoc
	if err := json.Unmarshal(obj.Data, &doc); err != nil {
		return err
	}
	for _, bindingID := range doc.BindingIDs {
		if err := s.RevokeSessionBinding(ctx, bindingID); err != nil {
			return err
		}
	}
	if derr := s.Store.DeleteIfMatch(ctx, key, obj.Version); derr != nil && !errors.Is(derr, ErrNotFound) && !errors.Is(derr, ErrConflict) {
		return derr
	}
	return nil
}

func (s *SSHBindingStore) GetSessionBinding(ctx context.Context, bindingID string) (*session.SessionBinding, error) {
	if s.Store == nil {
		return nil, errors.New("statecas: ssh binding store not configured")
	}
	obj, err := s.Store.Get(ctx, sshSessionBindingKey(bindingID))
	if err != nil {
		return nil, err
	}
	var doc sshBindingDoc
	if err := json.Unmarshal(obj.Data, &doc); err != nil {
		return nil, err
	}
	if doc.DeletedAt != nil || (!doc.RecordExpiresAt.IsZero() && !doc.RecordExpiresAt.After(s.now())) {
		return nil, ErrSessionRevoked
	}
	sb := new(session.SessionBinding)
	if err := proto.Unmarshal(doc.BindingPB, sb); err != nil {
		return nil, err
	}
	return sb, nil
}

func (s *SSHBindingStore) RevokeSessionBinding(ctx context.Context, bindingID string) error {
	if s.Store == nil {
		return errors.New("statecas: ssh binding store not configured")
	}
	k := sshSessionBindingKey(bindingID)
	for range 6 {
		obj, err := s.Store.Get(ctx, k)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		var doc sshBindingDoc
		if err := json.Unmarshal(obj.Data, &doc); err != nil {
			return err
		}
		if doc.DeletedAt != nil {
			return nil
		}
		now := s.now().UTC()
		doc.DeletedAt = &now
		data, err := json.Marshal(doc)
		if err != nil {
			return err
		}
		if _, perr := s.Store.PutIfMatch(ctx, k, obj.Version, data); errors.Is(perr, ErrConflict) {
			continue
		} else {
			return perr
		}
	}
	return ErrConflict
}

func (s *SSHBindingStore) PutIdentityBinding(ctx context.Context, bindingID string, ib *session.IdentityBinding) error {
	if s.Store == nil {
		return errors.New("statecas: ssh binding store not configured")
	}
	raw, err := proto.Marshal(ib)
	if err != nil {
		return err
	}
	doc := sshBindingDoc{BindingPB: raw}
	data, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return s.upsertKey(ctx, sshIdentityBindingKey(bindingID), data)
}

func (s *SSHBindingStore) GetIdentityBinding(ctx context.Context, bindingID string) (*session.IdentityBinding, error) {
	if s.Store == nil {
		return nil, errors.New("statecas: ssh binding store not configured")
	}
	obj, err := s.Store.Get(ctx, sshIdentityBindingKey(bindingID))
	if err != nil {
		return nil, err
	}
	var doc sshBindingDoc
	if err := json.Unmarshal(obj.Data, &doc); err != nil {
		return nil, err
	}
	if doc.DeletedAt != nil {
		return nil, ErrSessionRevoked
	}
	ib := new(session.IdentityBinding)
	if err := proto.Unmarshal(doc.BindingPB, ib); err != nil {
		return nil, err
	}
	return ib, nil
}

// RevokeIdentityBinding tombstones an SSH identity binding so neither live
// lookups nor re-imports can revive it, and rollback deletes it in legacy.
func (s *SSHBindingStore) RevokeIdentityBinding(ctx context.Context, bindingID string) error {
	if s.Store == nil {
		return errors.New("statecas: ssh binding store not configured")
	}
	k := sshIdentityBindingKey(bindingID)
	for range 6 {
		obj, err := s.Store.Get(ctx, k)
		if errors.Is(err, ErrNotFound) {
			now := s.now().UTC()
			data, merr := json.Marshal(sshBindingDoc{DeletedAt: &now})
			if merr != nil {
				return merr
			}
			if _, perr := s.Store.PutIfNoneMatch(ctx, k, data); errors.Is(perr, ErrConflict) {
				continue
			} else {
				return perr
			}
		}
		if err != nil {
			return err
		}
		var doc sshBindingDoc
		if err := json.Unmarshal(obj.Data, &doc); err != nil {
			return err
		}
		if doc.DeletedAt != nil {
			return nil
		}
		now := s.now().UTC()
		doc.DeletedAt = &now
		data, err := json.Marshal(doc)
		if err != nil {
			return err
		}
		if _, perr := s.Store.PutIfMatch(ctx, k, obj.Version, data); errors.Is(perr, ErrConflict) {
			continue
		} else {
			return perr
		}
	}
	return ErrConflict
}

// SSHSessionBindingEntry represents a stored SSH session binding including
// tombstoned revocations for migration and rollback.
type SSHSessionBindingEntry struct {
	ID      string
	Binding *session.SessionBinding
	Revoked bool
}

// SSHIdentityBindingEntry represents a stored SSH identity binding including
// tombstoned revocations for migration and rollback.
type SSHIdentityBindingEntry struct {
	ID      string
	Binding *session.IdentityBinding
	Revoked bool
}

// ListAll enumerates all SSH session bindings and identity bindings (both
// active and revoked/tombstoned).
func (s *SSHBindingStore) ListAll(ctx context.Context) ([]SSHSessionBindingEntry, []SSHIdentityBindingEntry, error) {
	if s.Store == nil {
		return nil, nil, errors.New("statecas: ssh binding store not configured")
	}
	var sessionsOut []SSHSessionBindingEntry
	var cursor string
	for {
		entries, err := s.Store.List(ctx, "ssh/session_bindings/", cursor, 256)
		if err != nil {
			return nil, nil, err
		}
		for _, e := range entries {
			cursor = e.Key
			if !strings.HasPrefix(e.Key, "ssh/session_bindings/") || !strings.HasSuffix(e.Key, ".json") {
				continue
			}
			id := e.Key[len("ssh/session_bindings/") : len(e.Key)-len(".json")]
			obj, err := s.Store.Get(ctx, e.Key)
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, nil, err
			}
			var doc sshBindingDoc
			if err := json.Unmarshal(obj.Data, &doc); err != nil {
				return nil, nil, err
			}
			entry := SSHSessionBindingEntry{ID: id, Revoked: doc.DeletedAt != nil}
			if len(doc.BindingPB) > 0 {
				sb := new(session.SessionBinding)
				if err := proto.Unmarshal(doc.BindingPB, sb); err == nil {
					entry.Binding = sb
				}
			}
			sessionsOut = append(sessionsOut, entry)
		}
		if len(entries) < 256 {
			break
		}
	}

	var identitiesOut []SSHIdentityBindingEntry
	cursor = ""
	for {
		entries, err := s.Store.List(ctx, "ssh/identity_bindings/", cursor, 256)
		if err != nil {
			return nil, nil, err
		}
		for _, e := range entries {
			cursor = e.Key
			if !strings.HasPrefix(e.Key, "ssh/identity_bindings/") || !strings.HasSuffix(e.Key, ".json") {
				continue
			}
			id := e.Key[len("ssh/identity_bindings/") : len(e.Key)-len(".json")]
			obj, err := s.Store.Get(ctx, e.Key)
			if errors.Is(err, ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, nil, err
			}
			var doc sshBindingDoc
			if err := json.Unmarshal(obj.Data, &doc); err != nil {
				return nil, nil, err
			}
			entry := SSHIdentityBindingEntry{ID: id, Revoked: doc.DeletedAt != nil}
			if len(doc.BindingPB) > 0 {
				ib := new(session.IdentityBinding)
				if err := proto.Unmarshal(doc.BindingPB, ib); err == nil {
					entry.Binding = ib
				}
			}
			identitiesOut = append(identitiesOut, entry)
		}
		if len(entries) < 256 {
			break
		}
	}
	return sessionsOut, identitiesOut, nil
}
