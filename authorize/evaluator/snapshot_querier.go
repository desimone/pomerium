package evaluator

import (
	"context"
	"errors"
	"fmt"
	"time"

	"google.golang.org/grpc"

	authzstore "github.com/pomerium/pomerium/authorize/internal/store"
	"github.com/pomerium/pomerium/internal/statecas"
	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/storage"
)

// SnapshotQuerier implements storage.Querier for request-scoped statecas
// browser sessions without any DataBroker RPC.
type SnapshotQuerier struct {
	SessionDeadline time.Time
	Session         *session.Session
	ServiceAccount  *user.ServiceAccount
	User            *user.User
	Devices         *statecas.DeviceStore
	Records         *statecas.RecordSnapshotStore
}

var _ storage.Querier = (*SnapshotQuerier)(nil)

// InvalidateCache is a no-op for request-scoped queriers.
func (q *SnapshotQuerier) InvalidateCache(_ context.Context, _ *databroker.QueryRequest) {}

// Stop is a no-op for request-scoped queriers.
func (q *SnapshotQuerier) Stop() {}

// Deadline returns the earliest expiration bound for this request's session.
func (q *SnapshotQuerier) Deadline(usesGroups bool) time.Time {
	var earliest time.Time
	consider := func(t time.Time) {
		if t.IsZero() {
			return
		}
		if earliest.IsZero() || t.Before(earliest) {
			earliest = t
		}
	}
	consider(q.SessionDeadline)
	if exp := q.Session.GetExpiresAt(); exp != nil {
		consider(exp.AsTime().UTC())
	}
	if exp := q.ServiceAccount.GetExpiresAt(); exp != nil {
		consider(exp.AsTime().UTC())
	}
	if usesGroups && q.Records != nil {
		consider(q.Records.Deadline("pomerium.io/DirectoryUser"))
		consider(q.Records.Deadline("pomerium.io/DirectoryGroup"))
	}
	return earliest
}

// Query serves session.Session and user.User records directly from local
// memory without any DataBroker RPC, failing closed on unsupported types.
func (q *SnapshotQuerier) Query(ctx context.Context, req *databroker.QueryRequest, _ ...grpc.CallOption) (*databroker.QueryResponse, error) {
	id := extractQueryID(req)
	switch req.GetType() {
	case "type.googleapis.com/session.Session":
		if q.Session == nil || q.Session.GetId() != id {
			return &databroker.QueryResponse{}, nil
		}
		return &databroker.QueryResponse{
			Records: []*databroker.Record{databroker.NewRecord(q.Session)},
		}, nil
	case "type.googleapis.com/user.ServiceAccount":
		if q.ServiceAccount == nil || q.ServiceAccount.GetId() != id {
			return &databroker.QueryResponse{}, nil
		}
		return &databroker.QueryResponse{
			Records: []*databroker.Record{databroker.NewRecord(q.ServiceAccount)},
		}, nil
	case "type.googleapis.com/user.User":
		if q.User == nil || q.User.GetId() != id {
			return &databroker.QueryResponse{}, nil
		}
		return &databroker.QueryResponse{
			Records: []*databroker.Record{databroker.NewRecord(q.User)},
		}, nil
	case "type.googleapis.com/pomerium.device.Credential":
		if q.Devices == nil || id == "" {
			return &databroker.QueryResponse{}, nil
		}
		cred, err := q.Devices.GetDeviceCredential(ctx, id)
		if errors.Is(err, statecas.ErrNotFound) {
			return &databroker.QueryResponse{}, nil
		}
		if err != nil {
			return nil, err
		}
		return &databroker.QueryResponse{
			Records: []*databroker.Record{databroker.NewRecord(cred)},
		}, nil
	case "type.googleapis.com/pomerium.device.Enrollment":
		if q.Devices == nil || id == "" {
			return &databroker.QueryResponse{}, nil
		}
		enr, err := q.Devices.GetDeviceEnrollment(ctx, id)
		if errors.Is(err, statecas.ErrNotFound) {
			return &databroker.QueryResponse{}, nil
		}
		if err != nil {
			return nil, err
		}
		return &databroker.QueryResponse{
			Records: []*databroker.Record{databroker.NewRecord(enr)},
		}, nil
	default:
		isDir := statecas.IsDirectoryRecordType(req.GetType())
		if q.Records == nil || id == "" || req.GetType() == "" {
			if isDir {
				return &databroker.QueryResponse{}, nil
			}
			return nil, fmt.Errorf("%w: unsupported record type %s in statecas browser querier", authzstore.ErrFailClosedLookup, req.GetType())
		}
		rec, err := q.Records.Lookup(ctx, req.GetType(), id)
		if errors.Is(err, statecas.ErrRecordTypeMissing) || errors.Is(err, statecas.ErrNotFound) {
			return &databroker.QueryResponse{}, nil
		}
		if err != nil {
			return nil, fmt.Errorf("%w: record lookup %s: %w", authzstore.ErrFailClosedLookup, req.GetType(), err)
		}
		return &databroker.QueryResponse{Records: []*databroker.Record{rec}}, nil
	}
}

func extractQueryID(req *databroker.QueryRequest) string {
	fields := req.GetFilter().GetFields()
	if id := fields["id"].GetStringValue(); id != "" {
		return id
	}
	if id := fields["$eq"].GetStructValue().GetFields()["id"].GetStringValue(); id != "" {
		return id
	}
	for _, elem := range fields["$or"].GetListValue().GetValues() {
		if id := elem.GetStructValue().GetFields()["id"].GetStringValue(); id != "" {
			return id
		}
	}
	return ""
}
