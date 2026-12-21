package statecas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"
)

// ApprovalState tracks the lifecycle of a single-use cross-replica approval.
type ApprovalState string

const (
	ApprovalPending  ApprovalState = "pending"
	ApprovalApproved ApprovalState = "approved"
	ApprovalDenied   ApprovalState = "denied"
	ApprovalConsumed ApprovalState = "consumed"
	ApprovalCanceled ApprovalState = "canceled"
)

var (
	ErrApprovalDenied          = errors.New("statecas: approval denied")
	ErrApprovalExpired         = errors.New("statecas: approval expired")
	ErrSelfApprovalForbidden   = errors.New("statecas: four-eyes policy forbids self-approval")
	ErrApprovalBindingMismatch = errors.New("statecas: approval requester or action mismatch")
)

// ApprovalRecord is persisted at approvals/<id>.json and mutated strictly via
// PutIfNoneMatch (create) and PutIfMatch (decide, single-use consume, cancel).
type ApprovalRecord struct {
	ID             string            `json:"id"`
	Requester      string            `json:"requester"`
	RequesterEmail string            `json:"requester_email,omitempty"`
	SessionID      string            `json:"session_id,omitempty"`
	Protocol       string            `json:"protocol,omitempty"`
	RouteID        string            `json:"route_id,omitempty"`
	ClusterID      string            `json:"cluster_id,omitempty"`
	Action         string            `json:"action"`
	State          ApprovalState     `json:"state"`
	Approver       string            `json:"approver,omitempty"`
	ApproverEmail  string            `json:"approver_email,omitempty"`
	Reason         string            `json:"reason,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty"`
	ConsumedBy     string            `json:"consumed_by,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	ApprovedAt     time.Time         `json:"approved_at,omitempty"`
	ConsumedAt     time.Time         `json:"consumed_at,omitempty"`
	ExpiresAt      time.Time         `json:"expires_at"`
}

// ApprovalDecision carries an operator's requester-and-action-bound four-eyes
// decision.
type ApprovalDecision struct {
	ID            string
	Requester     string
	Action        string
	Approver      string
	ApproverEmail string
	Approve       bool
	Reason        string
	Metadata      map[string]string
}

// ApprovalCoordinator implements leaderless cross-replica four-eyes approvals
// using PutIfNoneMatch, Get, and PutIfMatch.
type ApprovalCoordinator struct {
	ReplicaID    string
	Store        Store
	PollInterval time.Duration
	Now          func() time.Time
}

func (a *ApprovalCoordinator) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func approvalKey(id string) string { return fmt.Sprintf("approvals/%s.json", id) }

func isSelfApproval(rec ApprovalRecord, approver, approverEmail string) bool {
	if approver == "" || approver == rec.Requester {
		return true
	}
	return rec.RequesterEmail != "" && approverEmail != "" && strings.EqualFold(rec.RequesterEmail, approverEmail)
}

func (a *ApprovalCoordinator) read(ctx context.Context, id string) (ApprovalRecord, string, error) {
	if a.Store == nil {
		return ApprovalRecord{}, "", errors.New("statecas: approval store not configured")
	}
	obj, err := a.Store.Get(ctx, approvalKey(id))
	if err != nil {
		return ApprovalRecord{}, "", err
	}
	var rec ApprovalRecord
	if err := json.Unmarshal(obj.Data, &rec); err != nil {
		return ApprovalRecord{}, "", err
	}
	return rec, obj.Version, nil
}

// Create persists a requester-and-action-bound pending approval using
// PutIfNoneMatch.
func (a *ApprovalCoordinator) Create(ctx context.Context, rec ApprovalRecord) error {
	if a.Store == nil {
		return errors.New("statecas: approval store not configured")
	}
	if strings.TrimSpace(rec.ID) == "" || strings.TrimSpace(rec.Requester) == "" || strings.TrimSpace(rec.Action) == "" {
		return errors.New("statecas: approval requires non-empty id, requester, and action")
	}
	now := a.now().UTC()
	if !rec.ExpiresAt.After(now) {
		return errors.New("statecas: approval expiry must be in the future")
	}
	rec.State = ApprovalPending
	rec.CreatedAt = now
	rec.ExpiresAt = rec.ExpiresAt.UTC()
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	_, err = a.Store.PutIfNoneMatch(ctx, approvalKey(rec.ID), raw)
	return err
}

// Get reads the current authoritative approval record by ID.
func (a *ApprovalCoordinator) Get(ctx context.Context, id string) (ApprovalRecord, error) {
	rec, _, err := a.read(ctx, id)
	return rec, err
}

// ListPending returns non-expired pending approval records from the store.
func (a *ApprovalCoordinator) ListPending(ctx context.Context) ([]ApprovalRecord, error) {
	if a.Store == nil {
		return nil, errors.New("statecas: approval store not configured")
	}
	now := a.now().UTC()
	var out []ApprovalRecord
	var cursor string
	for {
		entries, err := a.Store.List(ctx, "approvals/", cursor, 256)
		if err != nil {
			return nil, err
		}
		for _, entry := range entries {
			cursor = entry.Key
			obj, err := a.Store.Get(ctx, entry.Key)
			if err != nil {
				if errors.Is(err, ErrNotFound) {
					continue
				}
				return nil, err
			}
			var rec ApprovalRecord
			if err := json.Unmarshal(obj.Data, &rec); err != nil {
				continue
			}
			if rec.State == ApprovalPending && rec.ExpiresAt.After(now) {
				out = append(out, rec)
			}
		}
		if len(entries) < 256 {
			break
		}
	}
	return out, nil
}

// Decide commits an operator approval or denial bound to the exact requester
// and action via PutIfMatch, rejecting self-approval, binding mismatches,
// expiry, and already-decided records.
func (a *ApprovalCoordinator) Decide(ctx context.Context, d ApprovalDecision) (ApprovalRecord, error) {
	if strings.TrimSpace(d.ID) == "" || strings.TrimSpace(d.Approver) == "" {
		return ApprovalRecord{}, errors.New("statecas: decision requires non-empty id and approver")
	}
	rec, version, err := a.read(ctx, d.ID)
	if err != nil {
		return ApprovalRecord{}, err
	}
	if rec.State != ApprovalPending {
		return rec, fmt.Errorf("%w: approval %s already in terminal state %s", ErrConflict, d.ID, rec.State)
	}
	now := a.now().UTC()
	if !rec.ExpiresAt.After(now) {
		return rec, fmt.Errorf("%w: approval %s", ErrApprovalExpired, d.ID)
	}
	if d.Requester == "" || d.Action == "" || d.Requester != rec.Requester || d.Action != rec.Action {
		return rec, fmt.Errorf("%w: expected requester=%q action=%q", ErrApprovalBindingMismatch, rec.Requester, rec.Action)
	}
	if isSelfApproval(rec, d.Approver, d.ApproverEmail) {
		return rec, ErrSelfApprovalForbidden
	}
	if d.Approve {
		rec.State = ApprovalApproved
	} else {
		rec.State = ApprovalDenied
	}
	rec.Approver = d.Approver
	rec.ApproverEmail = d.ApproverEmail
	rec.Reason = d.Reason
	if len(d.Metadata) > 0 {
		rec.Metadata = maps.Clone(d.Metadata)
	}
	rec.ApprovedAt = now
	raw, err := json.Marshal(rec)
	if err != nil {
		return ApprovalRecord{}, err
	}
	if _, err := a.Store.PutIfMatch(ctx, approvalKey(d.ID), version, raw); err != nil {
		return ApprovalRecord{}, err
	}
	return rec, nil
}

// CancelIfPending transitions a pending approval to canceled via PutIfMatch so
// an abandoned waiting stream cannot be approved later.
func (a *ApprovalCoordinator) CancelIfPending(ctx context.Context, id, reason string) error {
	if a.Store == nil || id == "" {
		return nil
	}
	rec, version, err := a.read(ctx, id)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	if rec.State != ApprovalPending || !rec.ExpiresAt.After(a.now().UTC()) {
		return nil
	}
	rec.State = ApprovalCanceled
	rec.Reason = reason
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	_, err = a.Store.PutIfMatch(ctx, approvalKey(id), version, raw)
	if errors.Is(err, ErrConflict) {
		return nil
	}
	return err
}

// WaitAndConsumeSingleUse waits for a requester-and-action-bound approval to
// reach a terminal decision, verifies requester/action/four-eyes invariants,
// and atomically consumes an approved record exactly once via PutIfMatch.
func (a *ApprovalCoordinator) WaitAndConsumeSingleUse(ctx context.Context, id, expectedRequester, expectedAction, consumerID string) (ApprovalRecord, error) {
	poll := a.PollInterval
	if poll <= 0 {
		poll = 25 * time.Millisecond
	}
	for {
		opCtx, opCancel := context.WithTimeout(ctx, 2*time.Second)
		rec, version, err := a.read(opCtx, id)
		opCancel()
		if err != nil {
			if ctx.Err() != nil {
				return ApprovalRecord{}, ctx.Err()
			}
			return ApprovalRecord{}, err
		}
		if expectedRequester == "" || expectedAction == "" || rec.Requester != expectedRequester || rec.Action != expectedAction {
			return rec, ErrApprovalBindingMismatch
		}
		now := a.now().UTC()
		if !rec.ExpiresAt.After(now) {
			return rec, ErrApprovalExpired
		}
		switch rec.State {
		case ApprovalPending:
			select {
			case <-ctx.Done():
				return ApprovalRecord{}, ctx.Err()
			case <-time.After(poll):
			}
		case ApprovalDenied, ApprovalCanceled:
			return rec, ErrApprovalDenied
		case ApprovalConsumed:
			return rec, fmt.Errorf("%w: already consumed by %s", ErrConflict, rec.ConsumedBy)
		case ApprovalApproved:
			if isSelfApproval(rec, rec.Approver, rec.ApproverEmail) {
				return rec, ErrSelfApprovalForbidden
			}
			rec.State = ApprovalConsumed
			rec.ConsumedBy = consumerID
			rec.ConsumedAt = now
			raw, err := json.Marshal(rec)
			if err != nil {
				return ApprovalRecord{}, err
			}
			putCtx, putCancel := context.WithTimeout(ctx, 2*time.Second)
			_, putErr := a.Store.PutIfMatch(putCtx, approvalKey(id), version, raw)
			putCancel()
			if putErr == nil {
				return rec, nil
			}
			if errors.Is(putErr, ErrConflict) {
				continue
			}
			return ApprovalRecord{}, putErr
		default:
			return rec, fmt.Errorf("statecas: unknown approval state %q", rec.State)
		}
	}
}
