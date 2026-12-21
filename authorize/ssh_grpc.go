package authorize

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/sync/errgroup"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	extensions_ssh "github.com/pomerium/envoy-custom/api/extensions/filters/network/ssh"
	"github.com/pomerium/pomerium/authorize/evaluator"
	"github.com/pomerium/pomerium/config"
	"github.com/pomerium/pomerium/internal/log"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/ssh"
	"github.com/pomerium/pomerium/pkg/storage"
)

func (a *Authorize) ManageStream(stream extensions_ssh.StreamManagement_ManageStreamServer) error {
	event, err := stream.Recv()
	if err != nil {
		return err
	}
	// first message should be a downstream connected event
	downstream := event.GetEvent().GetDownstreamConnected()
	if downstream == nil {
		return status.Errorf(codes.Internal, "first message was not a downstream connected event")
	}

	handler := a.ssh.NewStreamHandler(downstream)
	defer handler.Close()

	eg, ctx := errgroup.WithContext(stream.Context())

	eg.Go(func() error {
		for {
			req, err := stream.Recv()
			if err != nil {
				if errors.Is(err, io.EOF) {
					return nil
				}
				return err
			}
			handler.ReadC() <- req
		}
	})

	eg.Go(func() error {
		for {
			select {
			case <-ctx.Done():
				return nil
			case msg, ok := <-handler.WriteC():
				if !ok {
					// StreamHandler.close() called, no more messages to send
					return nil
				}
				if err := stream.Send(msg); err != nil {
					if errors.Is(err, io.EOF) {
						return nil
					}
					return err
				}
			}
		}
	})

	return handler.Run(ctx)
}

func (a *Authorize) ServeChannel(stream extensions_ssh.StreamManagement_ServeChannelServer) error {
	metadata, err := stream.Recv()
	if err != nil {
		return err
	}
	// first message contains metadata
	var typedMd extensions_ssh.FilterMetadata
	if md := metadata.GetMetadata(); md != nil {
		if err := md.GetTypedFilterMetadata()["com.pomerium.ssh"].UnmarshalTo(&typedMd); err != nil {
			return err
		}
	} else {
		return status.Errorf(codes.Internal, "first message was not metadata")
	}
	handler := a.ssh.LookupStream(typedMd.GetStreamId())
	if handler == nil || !handler.IsExpectingInternalChannel() {
		return status.Errorf(codes.InvalidArgument, "stream not found")
	}

	return handler.ServeChannel(stream, &typedMd)
}

func (a *Authorize) resolveSSHSessionStateCAS(ctx context.Context, sessionBindingID string) (*session.SessionBinding, *session.Session, error) {
	if a.stateStore == nil || a.sessions == nil {
		return nil, nil, status.Error(codes.FailedPrecondition, "statecas SSH store not configured")
	}
	bCtx, bCancel := context.WithTimeout(ctx, 2*time.Second)
	sb, err := (&statecas.SSHBindingStore{Store: a.stateStore}).GetSessionBinding(bCtx, sessionBindingID)
	bCancel()
	if err != nil {
		if errors.Is(err, statecas.ErrNotFound) || errors.Is(err, statecas.ErrSessionRevoked) {
			return nil, nil, status.Error(codes.NotFound, err.Error())
		}
		return nil, nil, status.Errorf(codes.Unavailable, "ssh session binding unavailable: %v", err)
	}
	if sb.GetProtocol() != "" && sb.GetProtocol() != session.ProtocolSSH {
		return nil, nil, status.Error(codes.Internal, "invalid protocol")
	}
	sCtx, sCancel := context.WithTimeout(ctx, 2*time.Second)
	view, err := a.sessions.ByID(sCtx, sb.GetSessionId(), 1)
	sCancel()
	if err != nil {
		if errors.Is(err, statecas.ErrNotFound) || errors.Is(err, statecas.ErrSessionRevoked) || errors.Is(err, statecas.ErrReauthRequired) {
			return nil, nil, status.Error(codes.NotFound, err.Error())
		}
		return nil, nil, status.Errorf(codes.Unavailable, "ssh session unavailable: %v", err)
	}
	return sb, view.Session, nil
}

func (a *Authorize) withSSHSessionQuerier(
	ctx context.Context,
	req ssh.AuthRequest,
	evalreq *evaluator.Request,
) (context.Context, sessionOrServiceAccount, bool, error) {
	if a.sessions == nil || a.stateStore == nil {
		return a.withQuerierForCheckRequest(ctx), nil, false, nil
	}
	emptyQuerier := func() context.Context {
		return storage.WithQuerier(ctx, &evaluator.SnapshotQuerier{Devices: a.devices, Records: a.records})
	}
	if req.SessionBindingID == "" || req.SessionID == "" {
		evalreq.Session.ID = ""
		return emptyQuerier(), nil, true, nil
	}

	bCtx, bCancel := context.WithTimeout(ctx, 2*time.Second)
	sb, berr := (&statecas.SSHBindingStore{Store: a.stateStore}).GetSessionBinding(bCtx, req.SessionBindingID)
	bCancel()
	if berr != nil {
		if errors.Is(berr, statecas.ErrNotFound) || errors.Is(berr, statecas.ErrSessionRevoked) {
			evalreq.Session.ID = ""
			return emptyQuerier(), nil, true, nil
		}
		return ctx, nil, true, fmt.Errorf("ssh session binding lookup failed: %w", berr)
	}
	if sb.GetSessionId() != req.SessionID {
		evalreq.Session.ID = ""
		return emptyQuerier(), nil, true, nil
	}

	sCtx, sCancel := context.WithTimeout(ctx, 2*time.Second)
	view, serr := a.sessions.ByID(sCtx, req.SessionID, 1)
	sCancel()
	if serr != nil {
		if errors.Is(serr, statecas.ErrNotFound) || errors.Is(serr, statecas.ErrSessionRevoked) || errors.Is(serr, statecas.ErrReauthRequired) {
			evalreq.Session.ID = ""
			return emptyQuerier(), nil, true, nil
		}
		return ctx, nil, true, fmt.Errorf("ssh session lookup failed: %w", serr)
	}

	return storage.WithQuerier(ctx, &evaluator.SnapshotQuerier{
		Session:         view.Session,
		User:            view.User,
		SessionDeadline: view.Deadline,
		Devices:         a.devices,
		Records:         a.records,
	}), view.Session, true, nil
}

func (a *Authorize) EvaluateSSH(ctx context.Context, streamID uint64, req ssh.AuthRequest, initialAuthComplete bool) (*evaluator.Result, error) {
	evalreq := baseEvaluatorRequestFromSSHRequest(req)

	var (
		stateCASSess sessionOrServiceAccount
		usedStateCAS bool
		err          error
	)
	ctx, stateCASSess, usedStateCAS, err = a.withSSHSessionQuerier(ctx, req, evalreq)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("EvaluateSSH: fail-closed statecas lookup error")
		return nil, err
	}

	state := a.state.Load()
	if req.Hostname == "" {
		evalreq.IsInternal = true
	} else {
		evalreq.Policy = state.cfg.Options.GetRouteForSSHHostname(req.Hostname)
	}

	res, err := state.evaluator.Evaluate(ctx, evalreq)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("EvaluateSSH: error during OPA evaluation")
		return nil, err
	}

	allowed := res.Allow.Value && !res.Deny.Value

	// Note: the stream is not considered authenticated until it passes evaluation
	// with a valid session ID and session binding ID.
	if allowed && !initialAuthComplete &&
		req.SessionBindingID != "" && req.SessionID != "" {
		if err := a.ssh.OnStreamAuthenticated(ctx, streamID, req); err != nil {
			log.Ctx(ctx).Error().Err(err).Msg("failed to set session id for stream")
			return nil, err
		}
	}

	skipLogging := req.LogOnlyIfDenied && allowed
	if !skipLogging {
		if usedStateCAS {
			a.logAuthorizeCheck(ctx, zerolog.InfoLevel, evalreq, res, stateCASSess)
		} else {
			a.fetchSessionAndLogAuthorizeCheck(ctx, zerolog.InfoLevel, req.SessionID, evalreq, res)
		}
	}

	return res, nil
}

func (a *Authorize) EvaluateUpstreamTunnel(ctx context.Context, req ssh.AuthRequest, route *config.Policy) (*evaluator.Result, error) {
	evalreq := baseEvaluatorRequestFromSSHRequest(req)
	evalreq.Policy = route
	evalreq.SSH.EvalMode = evaluator.EvalModeReverseTunnel

	var (
		stateCASSess sessionOrServiceAccount
		usedStateCAS bool
		err          error
	)
	ctx, stateCASSess, usedStateCAS, err = a.withSSHSessionQuerier(ctx, req, evalreq)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("EvaluateUpstreamTunnel: fail-closed statecas lookup error")
		return nil, err
	}

	res, err := a.state.Load().evaluator.Evaluate(ctx, evalreq)
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Msg("EvaluateUpstreamTunnel: error during OPA evaluation")
		return nil, err
	}

	if usedStateCAS {
		a.logAuthorizeCheck(ctx, zerolog.DebugLevel, evalreq, res, stateCASSess)
	} else {
		a.fetchSessionAndLogAuthorizeCheck(ctx, zerolog.DebugLevel, req.SessionID, evalreq, res)
	}

	return res, nil
}

func (a *Authorize) InvalidateCacheForRecords(ctx context.Context, records ...*databroker.Record) {
	if st := a.state.Load(); st != nil && st.cfg != nil && st.cfg.Options.LegacyDataBrokerDisabled() {
		return
	}
	storage.InvalidateCacheForDataBrokerRecords(a.withQuerierForCheckRequest(ctx), records...)
}

func (a *Authorize) fetchSessionAndLogAuthorizeCheck(
	ctx context.Context,
	level zerolog.Level,
	sessionID string,
	evalreq *evaluator.Request,
	res *evaluator.Result,
) {
	s, _ := a.getDataBrokerSessionOrServiceAccount(ctx, sessionID, 0)
	a.logAuthorizeCheck(ctx, level, evalreq, res, s)
}

func baseEvaluatorRequestFromSSHRequest(req ssh.AuthRequest) *evaluator.Request {
	sessionID := ""
	// this checks to make sure if the binding ID was never set,
	// then the criteria will return un-authenticated
	if req.SessionBindingID != "" && req.SessionID != "" {
		sessionID = req.SessionID
	}

	return &evaluator.Request{
		HTTP: evaluator.RequestHTTP{
			Hostname: req.Hostname,
			IP:       req.SourceAddress,
		},
		SSH: evaluator.RequestSSH{
			Username:              req.Username,
			PublicKey:             []byte(req.PublicKey),
			AccessRequestApproved: req.AccessRequestApproved,
		},
		Session: evaluator.RequestSession{
			ID: sessionID,
		},
	}
}
