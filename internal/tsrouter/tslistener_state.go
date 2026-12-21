package tsrouter

import (
	"context"
	"errors"
	"fmt"

	"go.opentelemetry.io/otel/attribute"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"
	"tailscale.com/ipn"

	"github.com/pomerium/pomerium/internal/statecas"
	databrokerpb "github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/protoutil"
)

// StateDataBrokerRecordType is the record type for tailscale device state.
const StateDataBrokerRecordType = "tailscale.com/ipn/state"

type tsListenerStateStore struct {
	ctx              context.Context
	listener         *tsListener
	dataBrokerClient databrokerpb.DataBrokerServiceClient
}

func newTSListenerStateStore(
	ctx context.Context,
	listener *tsListener,
	dataBrokerClient databrokerpb.DataBrokerServiceClient,
) ipn.StateStore {
	return &tsListenerStateStore{
		ctx:              ctx,
		listener:         listener,
		dataBrokerClient: dataBrokerClient,
	}
}

func (store *tsListenerStateStore) ReadState(id ipn.StateKey) ([]byte, error) {
	ctx, op := store.listener.telemetry.Start(store.ctx, "ReadState",
		attribute.String("state-key", string(id)))
	defer op.Complete()

	res, err := store.dataBrokerClient.Get(ctx, &databrokerpb.GetRequest{
		Type: StateDataBrokerRecordType,
		Id:   store.listener.Settings.Hostname.Value + "/" + string(id),
	})
	if status.Code(err) == codes.NotFound {
		// ipn has a special error type for not found
		return nil, ipn.ErrStateNotExist
	} else if err != nil {
		return nil, op.Failure(fmt.Errorf("error reading tailscale state from databroker: %w", err))
	}

	var data wrapperspb.BytesValue
	err = res.GetRecord().GetData().UnmarshalTo(&data)
	if err != nil {
		return nil, op.Failure(fmt.Errorf("error reading tailscale state from databroker, unexpected data type %T: %w",
			res.GetRecord().GetData(), err))
	}

	return data.GetValue(), nil
}

func (store *tsListenerStateStore) WriteState(id ipn.StateKey, bs []byte) error {
	ctx, op := store.listener.telemetry.Start(store.ctx, "WriteState",
		attribute.String("state-key", string(id)))
	defer op.Complete()

	record := &databrokerpb.Record{
		Type: StateDataBrokerRecordType,
		Id:   store.listener.Settings.Hostname.Value + "/" + string(id),
		Data: protoutil.NewAnyBytes(bs),
	}
	if len(bs) == 0 {
		record.DeletedAt = timestamppb.Now()
	}

	_, err := store.dataBrokerClient.Put(ctx, &databrokerpb.PutRequest{
		Records: []*databrokerpb.Record{record},
	})
	if err != nil {
		return op.Failure(fmt.Errorf("error writing tailscale state to databroker: %w", err))
	}
	return nil
}

type stateCASTSListenerStateStore struct {
	ctx      context.Context
	hostname string
	store    statecas.Store
}

func newStateCASTSListenerStateStore(ctx context.Context, listener *tsListener, store statecas.Store) ipn.StateStore {
	return &stateCASTSListenerStateStore{
		ctx:      ctx,
		hostname: listener.Settings.Hostname.Value,
		store:    store,
	}
}

func (s *stateCASTSListenerStateStore) key(id ipn.StateKey) string {
	return fmt.Sprintf("tailscale/%s/%s.enc", s.hostname, string(id))
}

func (s *stateCASTSListenerStateStore) ReadState(id ipn.StateKey) ([]byte, error) {
	obj, err := s.store.Get(s.ctx, s.key(id))
	if errors.Is(err, statecas.ErrNotFound) {
		return nil, ipn.ErrStateNotExist
	}
	if err != nil {
		return nil, fmt.Errorf("error reading tailscale state from statecas: %w", err)
	}
	return append([]byte(nil), obj.Data...), nil
}

func (s *stateCASTSListenerStateStore) WriteState(id ipn.StateKey, bs []byte) error {
	k := s.key(id)
	for range 6 {
		obj, err := s.store.Get(s.ctx, k)
		if len(bs) == 0 {
			if errors.Is(err, statecas.ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			if derr := s.store.DeleteIfMatch(s.ctx, k, obj.Version); errors.Is(derr, statecas.ErrConflict) {
				continue
			} else if derr != nil && !errors.Is(derr, statecas.ErrNotFound) {
				return derr
			}
			return nil
		}
		if errors.Is(err, statecas.ErrNotFound) {
			if _, perr := s.store.PutIfNoneMatch(s.ctx, k, bs); errors.Is(perr, statecas.ErrConflict) {
				continue
			} else {
				return perr
			}
		}
		if err != nil {
			return err
		}
		if _, perr := s.store.PutIfMatch(s.ctx, k, obj.Version, bs); errors.Is(perr, statecas.ErrConflict) {
			continue
		} else {
			return perr
		}
	}
	return fmt.Errorf("error writing tailscale state %s: %w", id, statecas.ErrConflict)
}
