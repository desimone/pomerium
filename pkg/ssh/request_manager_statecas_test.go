package ssh_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/ssh"
)

func TestStateCASStreamAccessRequestManager_ApproveDenyExpireRevokeAndSingleUse(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	store, err := statecas.OpenSQLite("memory://")
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })

	mgr := ssh.NewStateCASStreamAccessRequestManager(store, nil, "replica-a")
	runCtx, stopMgr := context.WithCancel(ctx)
	mgrDone := make(chan error, 1)
	go func() { mgrDone <- mgr.Run(runCtx) }()
	t.Cleanup(func() {
		stopMgr()
		<-mgrDone
	})

	coordB := &statecas.ApprovalCoordinator{
		ReplicaID:    "replica-b",
		Store:        store,
		PollInterval: 15 * time.Millisecond,
	}

	t.Run("bound approval, single-use, no self-approval, binding check", func(t *testing.T) {
		params := &session.StreamAccessRequestParams{
			Protocol:  session.ProtocolSSH,
			SessionId: "sess-req-1",
			UserId:    "user-casey",
			StreamId:  0xabc1,
			ClusterId: "cluster-bastion",
			RouteId:   "route-bastion-4eyes",
		}
		reqID := fmt.Sprintf("%x", params.StreamId)
		action := ssh.FormatStreamAccessAction(params.Protocol, params.RouteId)

		type out struct {
			reply ssh.AccessRequestReply
			err   error
		}
		done := make(chan out, 1)
		go func() {
			r, err := mgr.DoRequest(ctx, 5*time.Second, params)
			done <- out{reply: r, err: err}
		}()

		require.Eventually(t, func() bool {
			rec, gerr := coordB.Get(ctx, reqID)
			return gerr == nil && rec.State == statecas.ApprovalPending
		}, 2*time.Second, 15*time.Millisecond)

		// Self-approval must be rejected.
		_, err := coordB.Decide(ctx, statecas.ApprovalDecision{
			ID:        reqID,
			Requester: params.UserId,
			Action:    action,
			Approver:  params.UserId,
			Approve:   true,
		})
		require.ErrorIs(t, err, statecas.ErrSelfApprovalForbidden)

		// Mismatched requester or action must be rejected.
		_, err = coordB.Decide(ctx, statecas.ApprovalDecision{
			ID:        reqID,
			Requester: "other-user",
			Action:    action,
			Approver:  "user-approver",
			Approve:   true,
		})
		require.ErrorIs(t, err, statecas.ErrApprovalBindingMismatch)

		_, err = coordB.Decide(ctx, statecas.ApprovalDecision{
			ID:        reqID,
			Requester: params.UserId,
			Action:    "ssh:other-route",
			Approver:  "user-approver",
			Approve:   true,
		})
		require.ErrorIs(t, err, statecas.ErrApprovalBindingMismatch)

		// Distinct approver with exact requester and action succeeds.
		_, err = coordB.Decide(ctx, statecas.ApprovalDecision{
			ID:            reqID,
			Requester:     params.UserId,
			Action:        action,
			Approver:      "user-approver",
			ApproverEmail: "approver@example.test",
			Approve:       true,
			Metadata:      map[string]string{"ticket": "CHG-101"},
		})
		require.NoError(t, err)

		res := <-done
		require.NoError(t, res.err)
		assert.True(t, res.reply.Approved)
		assert.Equal(t, "CHG-101", res.reply.Metadata["ticket"])

		// Record must now be consumed and single-use replay must fail with ErrConflict.
		rec, err := coordB.Get(ctx, reqID)
		require.NoError(t, err)
		assert.Equal(t, statecas.ApprovalConsumed, rec.State)

		_, err = coordB.WaitAndConsumeSingleUse(ctx, reqID, params.UserId, action, "replica-c:replay")
		require.ErrorIs(t, err, statecas.ErrConflict)

		_, err = coordB.Decide(ctx, statecas.ApprovalDecision{
			ID:        reqID,
			Requester: params.UserId,
			Action:    action,
			Approver:  "user-approver",
			Approve:   true,
		})
		require.ErrorIs(t, err, statecas.ErrConflict)
	})

	t.Run("denial rejects waiting stream", func(t *testing.T) {
		params := &session.StreamAccessRequestParams{
			Protocol:  session.ProtocolSSH,
			SessionId: "sess-req-2",
			UserId:    "user-casey",
			StreamId:  0xabc2,
			ClusterId: "cluster-bastion",
			RouteId:   "route-bastion-4eyes",
		}
		reqID := fmt.Sprintf("%x", params.StreamId)
		action := ssh.FormatStreamAccessAction(params.Protocol, params.RouteId)

		type out struct {
			reply ssh.AccessRequestReply
			err   error
		}
		done := make(chan out, 1)
		go func() {
			r, err := mgr.DoRequest(ctx, 5*time.Second, params)
			done <- out{reply: r, err: err}
		}()

		require.Eventually(t, func() bool {
			rec, gerr := coordB.Get(ctx, reqID)
			return gerr == nil && rec.State == statecas.ApprovalPending
		}, 2*time.Second, 15*time.Millisecond)

		_, err := coordB.Decide(ctx, statecas.ApprovalDecision{
			ID:        reqID,
			Requester: params.UserId,
			Action:    action,
			Approver:  "user-approver",
			Approve:   false,
			Reason:    "not authorized for window",
		})
		require.NoError(t, err)

		res := <-done
		require.NoError(t, res.err)
		assert.False(t, res.reply.Approved)
	})

	t.Run("expiry rejects waiting stream and blocks late approval", func(t *testing.T) {
		params := &session.StreamAccessRequestParams{
			Protocol:  session.ProtocolSSH,
			SessionId: "sess-req-3",
			UserId:    "user-casey",
			StreamId:  0xabc3,
			ClusterId: "cluster-bastion",
			RouteId:   "route-bastion-4eyes",
		}
		reqID := fmt.Sprintf("%x", params.StreamId)
		action := ssh.FormatStreamAccessAction(params.Protocol, params.RouteId)

		_, err := mgr.DoRequest(ctx, 120*time.Millisecond, params)
		require.Error(t, err)
		assert.Equal(t, codes.DeadlineExceeded, status.Code(err))

		_, err = coordB.Decide(ctx, statecas.ApprovalDecision{
			ID:        reqID,
			Requester: params.UserId,
			Action:    action,
			Approver:  "user-approver",
			Approve:   true,
		})
		require.ErrorIs(t, err, statecas.ErrApprovalExpired)
	})

	t.Run("session revocation cancels waiting stream and marks canceled", func(t *testing.T) {
		params := &session.StreamAccessRequestParams{
			Protocol:  session.ProtocolSSH,
			SessionId: "sess-req-revoked",
			UserId:    "user-casey",
			StreamId:  0xabc4,
			ClusterId: "cluster-bastion",
			RouteId:   "route-bastion-4eyes",
		}
		reqID := fmt.Sprintf("%x", params.StreamId)
		action := ssh.FormatStreamAccessAction(params.Protocol, params.RouteId)

		type out struct {
			reply ssh.AccessRequestReply
			err   error
		}
		done := make(chan out, 1)
		go func() {
			r, err := mgr.DoRequest(ctx, 5*time.Second, params)
			done <- out{reply: r, err: err}
		}()

		require.Eventually(t, func() bool {
			rec, gerr := coordB.Get(ctx, reqID)
			return gerr == nil && rec.State == statecas.ApprovalPending
		}, 2*time.Second, 15*time.Millisecond)

		mgr.OnSessionRevoked(ctx, params.SessionId)

		res := <-done
		require.NoError(t, res.err)
		assert.False(t, res.reply.Approved)

		_, err := coordB.Decide(ctx, statecas.ApprovalDecision{
			ID:        reqID,
			Requester: params.UserId,
			Action:    action,
			Approver:  "user-approver",
			Approve:   true,
		})
		require.ErrorIs(t, err, statecas.ErrConflict)
	})
}
