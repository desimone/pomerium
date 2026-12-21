package statecas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type leaseDoc struct {
	HolderID  string    `json:"holder_id"`
	ExpiresAt time.Time `json:"expires_at"`
	Acquired  time.Time `json:"acquired_at"`
}

// CASLease implements an exclusive leaderless lease over statecas.Store using
// PutIfNoneMatch (initial acquire), PutIfMatch (renewal and expired takeover),
// and DeleteIfMatch (graceful release).
type CASLease struct {
	Store         Store
	Name          string
	HolderID      string
	TTL           time.Duration
	RetryInterval time.Duration
	Now           func() time.Time
}

func (l *CASLease) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

func (l *CASLease) key() string {
	safe := strings.ReplaceAll(strings.TrimSpace(l.Name), "/", "_")
	return "leases/" + safe + ".json"
}

func (l *CASLease) ttl() time.Duration {
	if l.TTL > 0 {
		return l.TTL
	}
	return 30 * time.Second
}

func (l *CASLease) retryInterval() time.Duration {
	if l.RetryInterval > 0 {
		return l.RetryInterval
	}
	r := l.ttl() / 6
	if r < 100*time.Millisecond {
		r = 100 * time.Millisecond
	}
	if r > 2*time.Second {
		r = 2 * time.Second
	}
	return r
}

// TryAcquire attempts to acquire (or take over an expired) lease once,
// returning the acquired store version when this holder owns the lease.
func (l *CASLease) TryAcquire(ctx context.Context) (string, bool, error) {
	if l.Store == nil || strings.TrimSpace(l.Name) == "" || strings.TrimSpace(l.HolderID) == "" {
		return "", false, errors.New("statecas: lease requires store, name, and holder_id")
	}
	key := l.key()
	now := l.now().UTC()
	doc := leaseDoc{
		HolderID:  l.HolderID,
		Acquired:  now,
		ExpiresAt: now.Add(l.ttl()),
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return "", false, err
	}

	obj, err := l.Store.Get(ctx, key)
	if errors.Is(err, ErrNotFound) {
		ver, perr := l.Store.PutIfNoneMatch(ctx, key, data)
		if errors.Is(perr, ErrConflict) {
			return "", false, nil
		}
		if perr != nil {
			return "", false, perr
		}
		return ver, true, nil
	}
	if err != nil {
		return "", false, err
	}

	var cur leaseDoc
	if uerr := json.Unmarshal(obj.Data, &cur); uerr == nil {
		if cur.HolderID != l.HolderID && cur.ExpiresAt.After(now) {
			return "", false, nil
		}
	}
	ver, perr := l.Store.PutIfMatch(ctx, key, obj.Version, data)
	if errors.Is(perr, ErrConflict) {
		return "", false, nil
	}
	if perr != nil {
		return "", false, perr
	}
	return ver, true, nil
}

// Renew extends an already-held lease using PutIfMatch on its current version.
func (l *CASLease) Renew(ctx context.Context, version string) (string, error) {
	now := l.now().UTC()
	doc := leaseDoc{
		HolderID:  l.HolderID,
		Acquired:  now,
		ExpiresAt: now.Add(l.ttl()),
	}
	data, err := json.Marshal(doc)
	if err != nil {
		return "", err
	}
	return l.Store.PutIfMatch(ctx, l.key(), version, data)
}

// Release deletes the lease object if still held at version.
func (l *CASLease) Release(ctx context.Context, version string) error {
	if version == "" || l.Store == nil {
		return nil
	}
	err := l.Store.DeleteIfMatch(ctx, l.key(), version)
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrConflict) {
		return nil
	}
	return err
}

// Run blocks until ctx is canceled, acquiring the exclusive lease and running
// handler with a lease-scoped context that is canceled immediately if renewal
// fails or the lease is lost.
func (l *CASLease) Run(ctx context.Context, handler func(context.Context) error) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		opCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		ver, ok, err := l.TryAcquire(opCtx)
		cancel()
		if err != nil || !ok {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(l.retryInterval()):
			}
			continue
		}

		leaseCtx, leaseCancel := context.WithCancelCause(ctx)
		handlerDone := make(chan error, 1)
		go func() {
			handlerDone <- handler(leaseCtx)
		}()

		renewInterval := l.ttl() / 3
		if renewInterval < 50*time.Millisecond {
			renewInterval = 50 * time.Millisecond
		}
		ticker := time.NewTicker(renewInterval)
		curVer := ver
		var handlerErr error
		loop := true
		for loop {
			select {
			case <-ctx.Done():
				leaseCancel(ctx.Err())
				handlerErr = <-handlerDone
				loop = false
			case handlerErr = <-handlerDone:
				leaseCancel(nil)
				loop = false
			case <-ticker.C:
				rCtx, rCancel := context.WithTimeout(ctx, 5*time.Second)
				nextVer, rerr := l.Renew(rCtx, curVer)
				rCancel()
				if rerr != nil {
					leaseCancel(fmt.Errorf("statecas: lost lease %s: %w", l.Name, rerr))
					handlerErr = <-handlerDone
					curVer = ""
					loop = false
				} else {
					curVer = nextVer
				}
			}
		}
		ticker.Stop()
		leaseCancel(nil)

		if curVer != "" {
			relCtx, relCancel := context.WithTimeout(context.Background(), 2*time.Second)
			_ = l.Release(relCtx, curVer)
			relCancel()
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if handlerErr != nil && !errors.Is(handlerErr, context.Canceled) {
			return handlerErr
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(l.retryInterval()):
		}
	}
}
