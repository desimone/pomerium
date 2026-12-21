package statecas

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/pomerium/pomerium/pkg/grpc/user"
)

// ServiceAccountStore manages user.ServiceAccount records directly in
// statecas.Store (service_accounts/<id>.json) using conditional writes.
type ServiceAccountStore struct {
	Store Store
	Now   func() time.Time
}

type serviceAccountDoc struct {
	Record          []byte     `json:"record"`
	RecordExpiresAt time.Time  `json:"record_expires_at,omitempty"`
	Disabled        bool       `json:"disabled,omitempty"`
	DeletedAt       *time.Time `json:"deleted_at,omitempty"`
}

func serviceAccountKey(id string) string { return "service_accounts/" + id + ".json" }

func (s *ServiceAccountStore) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Issue creates a new service account via PutIfNoneMatch.
func (s *ServiceAccountStore) Issue(ctx context.Context, sa *user.ServiceAccount) error {
	if s.Store == nil {
		return errors.New("statecas: service account store not configured")
	}
	if strings.TrimSpace(sa.GetId()) == "" || strings.TrimSpace(sa.GetUserId()) == "" {
		return errors.New("statecas: service account id and user_id required")
	}
	rawPB, err := proto.Marshal(sa)
	if err != nil {
		return err
	}
	doc := serviceAccountDoc{Record: rawPB}
	if sa.GetExpiresAt() != nil {
		doc.RecordExpiresAt = sa.GetExpiresAt().AsTime().UTC()
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	_, err = s.Store.PutIfNoneMatch(ctx, serviceAccountKey(sa.Id), data)
	return err
}

// Get loads an active, non-expired, non-revoked service account.
func (s *ServiceAccountStore) Get(ctx context.Context, id string) (*user.ServiceAccount, string, error) {
	if s.Store == nil {
		return nil, "", errors.New("statecas: service account store not configured")
	}
	obj, err := s.Store.Get(ctx, serviceAccountKey(id))
	if err != nil {
		return nil, "", err
	}
	var doc serviceAccountDoc
	if err := json.Unmarshal(obj.Data, &doc); err != nil {
		return nil, "", err
	}
	if doc.DeletedAt != nil || doc.Disabled {
		return nil, "", ErrSessionRevoked
	}
	if !doc.RecordExpiresAt.IsZero() && !doc.RecordExpiresAt.After(s.now()) {
		return nil, "", ErrSessionRevoked
	}
	sa := new(user.ServiceAccount)
	if err := proto.Unmarshal(doc.Record, sa); err != nil {
		return nil, "", err
	}
	if sa.Validate() != nil {
		return nil, "", ErrSessionRevoked
	}
	return sa, obj.Version, nil
}

// Rotate atomically issues a replacement service account and revokes the old one.
func (s *ServiceAccountStore) Rotate(ctx context.Context, oldID string, replacement *user.ServiceAccount) error {
	if err := s.Issue(ctx, replacement); err != nil {
		return err
	}
	return s.Revoke(ctx, oldID)
}

// DisableAll disables every active service account via CAS (used on restore so
// accounts revoked after the backup cannot silently return). Returns the sorted
// list of disabled service account IDs.
func (s *ServiceAccountStore) DisableAll(ctx context.Context) ([]string, error) {
	if s.Store == nil {
		return nil, errors.New("statecas: service account store not configured")
	}
	var disabled []string
	var cursor string
	for {
		entries, err := s.Store.List(ctx, "service_accounts/", cursor, 256)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			cursor = e.Key
			if !strings.HasPrefix(e.Key, "service_accounts/") || !strings.HasSuffix(e.Key, ".json") {
				continue
			}
			id := e.Key[len("service_accounts/") : len(e.Key)-len(".json")]
			changed, err := s.setDisabled(ctx, id, true)
			if errors.Is(err, ErrNotFound) || errors.Is(err, ErrSessionRevoked) {
				continue
			}
			if err != nil {
				return nil, err
			}
			if changed {
				disabled = append(disabled, id)
			}
		}
		if len(entries) < 256 {
			break
		}
	}
	return disabled, nil
}

// Enable re-enables a non-deleted, non-expired service account that was
// disabled by a restore cutoff.
func (s *ServiceAccountStore) Enable(ctx context.Context, id string) error {
	if s.Store == nil {
		return errors.New("statecas: service account store not configured")
	}
	_, err := s.setDisabled(ctx, id, false)
	return err
}

func (s *ServiceAccountStore) setDisabled(ctx context.Context, id string, disabled bool) (bool, error) {
	for range 6 {
		obj, err := s.Store.Get(ctx, serviceAccountKey(id))
		if err != nil {
			return false, err
		}
		var doc serviceAccountDoc
		if err := json.Unmarshal(obj.Data, &doc); err != nil {
			return false, err
		}
		if doc.DeletedAt != nil {
			return false, ErrSessionRevoked
		}
		if !doc.RecordExpiresAt.IsZero() && !doc.RecordExpiresAt.After(s.now()) {
			return false, ErrSessionRevoked
		}
		if doc.Disabled == disabled {
			return disabled, nil
		}
		doc.Disabled = disabled
		data, err := json.Marshal(doc)
		if err != nil {
			return false, err
		}
		_, err = s.Store.PutIfMatch(ctx, serviceAccountKey(id), obj.Version, data)
		if errors.Is(err, ErrConflict) {
			continue
		}
		return err == nil, err
	}
	return false, ErrConflict
}

// Revoke writes a terminal tombstone on the service account so replay cannot succeed.
func (s *ServiceAccountStore) Revoke(ctx context.Context, id string) error {
	if s.Store == nil {
		return errors.New("statecas: service account store not configured")
	}
	for range 6 {
		obj, err := s.Store.Get(ctx, serviceAccountKey(id))
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		var doc serviceAccountDoc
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
		_, err = s.Store.PutIfMatch(ctx, serviceAccountKey(id), obj.Version, data)
		if errors.Is(err, ErrConflict) {
			continue
		}
		return err
	}
	return ErrConflict
}

// List returns all active, non-expired service accounts.
func (s *ServiceAccountStore) List(ctx context.Context) ([]*user.ServiceAccount, error) {
	if s.Store == nil {
		return nil, errors.New("statecas: service account store not configured")
	}
	var out []*user.ServiceAccount
	var cursor string
	for {
		entries, err := s.Store.List(ctx, "service_accounts/", cursor, 256)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			cursor = e.Key
			if !strings.HasPrefix(e.Key, "service_accounts/") || !strings.HasSuffix(e.Key, ".json") {
				continue
			}
			id := e.Key[len("service_accounts/") : len(e.Key)-len(".json")]
			sa, _, err := s.Get(ctx, id)
			if errors.Is(err, ErrNotFound) || errors.Is(err, ErrSessionRevoked) {
				continue
			}
			if err != nil {
				return nil, err
			}
			out = append(out, sa)
		}
		if len(entries) < 256 {
			break
		}
	}
	return out, nil
}
