package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/httputil"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/endpoints"
)

type approvalOperatorIdentity struct {
	UserID string
	Email  string
}

type approvalDecideRequest struct {
	Decision  string            `json:"decision"`
	Requester string            `json:"requester"`
	Action    string            `json:"action"`
	Reason    string            `json:"reason,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

func (p *Proxy) handleApprovalsAPI(w http.ResponseWriter, r *http.Request) error {
	if p.stateStore == nil {
		return httputil.NewError(http.StatusNotImplemented, errors.New("state storage is not enabled"))
	}
	op, err := p.authenticateApprovalOperator(r.Context(), r, p.currentConfig.Load().Options)
	if err != nil {
		return err
	}

	coord := &statecas.ApprovalCoordinator{ReplicaID: p.replicaID, Store: p.stateStore}
	rel := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, endpoints.PathPomeriumAPIApprovals), "/")

	switch {
	case rel == "":
		if r.Method != http.MethodGet {
			return httputil.NewError(http.StatusMethodNotAllowed, errors.New(http.StatusText(http.StatusMethodNotAllowed)))
		}
		opCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		items, err := coord.ListPending(opCtx)
		cancel()
		if err != nil {
			return httputil.NewError(http.StatusServiceUnavailable, err)
		}
		return writeJSONResponse(w, http.StatusOK, map[string]any{"approvals": items})

	case strings.HasSuffix(rel, "/decide"):
		if r.Method != http.MethodPost {
			return httputil.NewError(http.StatusMethodNotAllowed, errors.New(http.StatusText(http.StatusMethodNotAllowed)))
		}
		id := strings.TrimSuffix(rel, "/decide")
		if !isValidApprovalID(id) {
			return httputil.NewError(http.StatusBadRequest, errors.New("invalid approval id"))
		}
		if ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))); !strings.HasPrefix(ct, "application/json") {
			return httputil.NewError(http.StatusUnsupportedMediaType, errors.New("content-type must be application/json"))
		}
		var req approvalDecideRequest
		dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			return httputil.NewError(http.StatusBadRequest, err)
		}
		decision := strings.ToLower(strings.TrimSpace(req.Decision))
		if decision != "approve" && decision != "deny" {
			return httputil.NewError(http.StatusBadRequest, errors.New("decision must be approve or deny"))
		}

		opCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		rec, err := coord.Decide(opCtx, statecas.ApprovalDecision{
			ID:            id,
			Requester:     strings.TrimSpace(req.Requester),
			Action:        strings.TrimSpace(req.Action),
			Approver:      op.UserID,
			ApproverEmail: op.Email,
			Approve:       decision == "approve",
			Reason:        strings.TrimSpace(req.Reason),
			Metadata:      req.Metadata,
		})
		cancel()

		audit := log.FromRequest(r).Info().
			Str("approval_id", id).
			Str("approver", op.UserID).
			Str("approver_email", op.Email).
			Str("requester", req.Requester).
			Str("action", req.Action).
			Str("decision", decision)
		if err != nil {
			audit.Err(err).Msg("operator four-eyes approval decision rejected")
			return approvalDecisionHTTPError(err)
		}
		audit.Str("state", string(rec.State)).Msg("operator four-eyes approval decision committed")
		return writeJSONResponse(w, http.StatusOK, rec)

	default:
		if r.Method != http.MethodGet {
			return httputil.NewError(http.StatusMethodNotAllowed, errors.New(http.StatusText(http.StatusMethodNotAllowed)))
		}
		if !isValidApprovalID(rel) {
			return httputil.NewError(http.StatusBadRequest, errors.New("invalid approval id"))
		}
		opCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		rec, err := coord.Get(opCtx, rel)
		cancel()
		if err != nil {
			return approvalDecisionHTTPError(err)
		}
		return writeJSONResponse(w, http.StatusOK, rec)
	}
}

func approvalDecisionHTTPError(err error) error {
	switch {
	case errors.Is(err, statecas.ErrNotFound):
		return httputil.NewError(http.StatusNotFound, err)
	case errors.Is(err, statecas.ErrSelfApprovalForbidden):
		return httputil.NewError(http.StatusForbidden, err)
	case errors.Is(err, statecas.ErrApprovalBindingMismatch):
		return httputil.NewError(http.StatusBadRequest, err)
	case errors.Is(err, statecas.ErrApprovalExpired):
		return httputil.NewError(http.StatusGone, err)
	case errors.Is(err, statecas.ErrConflict):
		return httputil.NewError(http.StatusConflict, err)
	default:
		return httputil.NewError(http.StatusServiceUnavailable, err)
	}
}

func (p *Proxy) authenticateApprovalOperator(ctx context.Context, r *http.Request, opts *config.Options) (approvalOperatorIdentity, error) {
	state := p.state.Load()
	if state == nil || state.sessionStore == nil {
		return approvalOperatorIdentity{}, httputil.NewError(http.StatusServiceUnavailable, errors.New("session store unavailable"))
	}
	handle, err := state.sessionStore.ReadSessionHandleAndCheckIDP(r)
	if err != nil || handle == nil {
		return approvalOperatorIdentity{}, httputil.NewError(http.StatusUnauthorized, errors.New("authentication required"))
	}

	var op approvalOperatorIdentity
	switch {
	case p.sessions != nil && handle.DatabrokerServerVersion != nil:
		sCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		view, err := p.sessions.Get(sCtx, handle)
		cancel()
		if err != nil {
			if errors.Is(err, statecas.ErrNotFound) || errors.Is(err, statecas.ErrSessionRevoked) || errors.Is(err, statecas.ErrReauthRequired) {
				return approvalOperatorIdentity{}, httputil.NewError(http.StatusUnauthorized, errors.New("session invalid or revoked"))
			}
			return approvalOperatorIdentity{}, httputil.NewError(http.StatusServiceUnavailable, errors.New("session state unavailable"))
		}
		op = approvalOperatorIdentity{UserID: view.Session.GetUserId(), Email: view.Email()}
	case handle.DatabrokerServerVersion == nil:
		saCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		sa, _, err := (&statecas.ServiceAccountStore{Store: p.stateStore}).Get(saCtx, handle.Id)
		cancel()
		if err != nil {
			if errors.Is(err, statecas.ErrNotFound) || errors.Is(err, statecas.ErrSessionRevoked) {
				return approvalOperatorIdentity{}, httputil.NewError(http.StatusUnauthorized, errors.New("service account invalid or revoked"))
			}
			return approvalOperatorIdentity{}, httputil.NewError(http.StatusServiceUnavailable, errors.New("service account state unavailable"))
		}
		if (handle.UserId != "" && sa.GetUserId() != handle.UserId) || sa.Validate() != nil {
			return approvalOperatorIdentity{}, httputil.NewError(http.StatusUnauthorized, errors.New("service account expired or invalid"))
		}
		if p.revocations != nil {
			if rerr := p.revocations.Check(sa.GetId(), sa.GetUserId(), "", "", sa.GetIssuedAt().AsTime()); rerr != nil {
				if errors.Is(rerr, statecas.ErrSessionRevoked) {
					return approvalOperatorIdentity{}, httputil.NewError(http.StatusUnauthorized, errors.New("service account revoked"))
				}
				return approvalOperatorIdentity{}, httputil.NewError(http.StatusServiceUnavailable, errors.New("revocation status unavailable"))
			}
		}
		op.UserID = sa.GetUserId()
	default:
		return approvalOperatorIdentity{}, httputil.NewError(http.StatusUnauthorized, errors.New("session verification unavailable"))
	}

	if op.UserID == "" {
		return approvalOperatorIdentity{}, httputil.NewError(http.StatusUnauthorized, errors.New("missing operator identity"))
	}
	if !isAuthorizedApprovalOperator(opts.StateApprovalOperators, op) {
		log.FromRequest(r).Warn().
			Str("user_id", op.UserID).
			Str("email", op.Email).
			Msg("unauthorized four-eyes approval operator rejected")
		return approvalOperatorIdentity{}, httputil.NewError(http.StatusForbidden, errors.New("caller is not an authorized approval operator"))
	}
	return op, nil
}

func isAuthorizedApprovalOperator(allowed []string, op approvalOperatorIdentity) bool {
	for _, entry := range allowed {
		entry = strings.TrimSpace(entry)
		if entry != "" && (entry == op.UserID || (op.Email != "" && strings.EqualFold(entry, op.Email))) {
			return true
		}
	}
	return false
}

func isValidApprovalID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}
	for _, r := range id {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func writeJSONResponse(w http.ResponseWriter, statusCode int, payload any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return httputil.NewError(http.StatusInternalServerError, err)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_, _ = w.Write(b)
	return nil
}
