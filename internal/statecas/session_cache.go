package statecas

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"
	"golang.org/x/sync/singleflight"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/pomerium/pomerium/pkg/grpc/databroker"
	"github.com/pomerium/pomerium/pkg/grpc/session"
	"github.com/pomerium/pomerium/pkg/grpc/user"
	"github.com/pomerium/pomerium/pkg/grpcutil"
	"github.com/pomerium/pomerium/pkg/protoutil"
	"github.com/pomerium/pomerium/pkg/storage"
)

// SessionCacheStats reports non-secret cache counters for `pomerium inspect -o json`
// and warm-path verification.
type SessionCacheStats struct {
	WarmHits      int64 `json:"warm_hits"`
	DirectReads   int64 `json:"direct_reads"`
	StaleDiscards int64 `json:"stale_discards"`
	Conflicts     int64 `json:"conflicts"`
	Denials       int64 `json:"denials"`
}

const (
	idleRemoteRingSlots = 10
	idleSlotMinWriteGap = 1100 * time.Millisecond
)

type idleSlot struct {
	version   string
	lastWrite time.Time
}

type idleGate struct {
	want     atomic.Int64
	mu       sync.Mutex
	durable  int64
	slots    [idleRemoteRingSlots]idleSlot
	nextSlot int
}

// SessionCache is a disposable SQLite projection of authoritative encrypted
// session objects. `checked` is process-monotonic elapsed time since open.
// A per-key revision floor is retained across cache eviction so a delayed read
// can never resurrect an older revision after a row is evicted.
type SessionCache struct {
	store       Store
	isLocal     bool
	local       *sql.DB
	started     time.Time
	revocations *RevocationList
	epoch       string
	handleEpoch uint64
	replicaTag  string
	reads       singleflight.Group

	floorMu  sync.Mutex
	revFloor map[string]uint64

	idleGates sync.Map // sid -> *idleGate

	retentionMu       sync.Mutex
	strictIdleTimeout time.Duration
	sessionTTL        time.Duration
	retentionChanged  chan struct{}

	sweepMu         sync.Mutex
	idleSweepCursor string

	warmHits      atomic.Int64
	directReads   atomic.Int64
	staleDiscards atomic.Int64
	conflicts     atomic.Int64
	denials       atomic.Int64
}

type sessionDocument struct {
	Epoch               string
	Revision            uint64
	LastOpID            string
	GrantRef            string `json:",omitempty"`
	Session, User       []byte
	RecordExpiresAt     time.Time
	LastAccessedAt      time.Time  `json:",omitempty"`
	UserInfoRefreshedAt time.Time  `json:",omitempty"`
	DeletedAt           *time.Time `json:",omitempty"`
}

type SessionView struct {
	Session             *session.Session
	User                *user.User
	Revision            uint64
	Deadline            time.Time
	LastAccessedAt      time.Time
	UserInfoRefreshedAt time.Time
	GrantRef            string
	version             string
}

// Email returns the user's primary email from the cached User record or session
// claims.
func (v *SessionView) Email() string {
	if v == nil {
		return ""
	}
	if email := v.User.GetEmail(); email != "" {
		return email
	}
	if vals := v.Session.GetClaims()["email"].GetValues(); len(vals) > 0 {
		return vals[0].GetStringValue()
	}
	return ""
}

func NewSessionCache(ctx context.Context, rev *RevocationList) (*SessionCache, error) {
	epoch := rev.Epoch()
	if len(epoch) != 32 {
		return nil, errors.New("session cache requires an initialized deployment")
	}
	handleEpoch, err := strconv.ParseUint(epoch[:16], 16, 64)
	if err != nil {
		return nil, err
	}
	db, err := OpenSQLiteDB("memory://")
	if err != nil {
		return nil, err
	}
	if _, err = db.ExecContext(ctx, `CREATE TABLE sessions (
 sid TEXT PRIMARY KEY, rev INTEGER NOT NULL, version TEXT NOT NULL, checked INTEGER NOT NULL, body BLOB NOT NULL
 )`); err != nil {
		db.Close()
		return nil, err
	}
	started := time.Now()
	sc := &SessionCache{
		store:            rev.Store,
		isLocal:          IsLocalStore(rev.Store),
		local:            db,
		started:          started,
		revocations:      rev,
		epoch:            epoch,
		handleEpoch:      handleEpoch,
		replicaTag:       randomHex(4),
		revFloor:         map[string]uint64{},
		retentionChanged: make(chan struct{}, 1),
	}
	go sc.runBackgroundMaintenance(ctx, db, started, rev.MaxStaleness, sc.isLocal)
	return sc, nil
}

// IsLocal reports whether the backing authoritative store is local SQLite
// (rather than a shared remote object bucket with 1-write/sec key quotas).
func (c *SessionCache) IsLocal() bool {
	return c != nil && c.isLocal
}

// MinMutationInterval reports the per-object write spacing required by the
// backing store (1.1s on remote object stores, 0 on local SQLite).
func (c *SessionCache) MinMutationInterval() time.Duration {
	if c == nil || c.store == nil {
		return 0
	}
	if p, ok := c.store.(interface{ MinMutationInterval() time.Duration }); ok {
		return p.MinMutationInterval()
	}
	return 0
}

// ConfigureRetention sets the strict idle timeout and session TTL used by the
// background retention sweepers. Requests never perform full-store scans.
func (c *SessionCache) ConfigureRetention(strictIdleTimeout, sessionTTL time.Duration) {
	c.retentionMu.Lock()
	changed := c.strictIdleTimeout != strictIdleTimeout || c.sessionTTL != sessionTTL
	c.strictIdleTimeout = strictIdleTimeout
	c.sessionTTL = sessionTTL
	c.retentionMu.Unlock()
	if changed {
		select {
		case c.retentionChanged <- struct{}{}:
		default:
		}
	}
}

func idleSweepInterval(idleTimeout time.Duration) time.Duration {
	if idleTimeout <= 0 {
		return 0
	}
	d := idleTimeout / 2
	if d < 2*time.Second {
		d = 2 * time.Second
	}
	if d > time.Minute {
		d = time.Minute
	}
	return d
}

func localStoreSweepInterval(sessionTTL time.Duration) time.Duration {
	if sessionTTL <= 0 {
		return time.Minute
	}
	d := sessionTTL / 2
	if d < 5*time.Second {
		d = 5 * time.Second
	}
	if d > 5*time.Minute {
		d = 5 * time.Minute
	}
	return d
}

func (c *SessionCache) runBackgroundMaintenance(ctx context.Context, db *sql.DB, started time.Time, maxStaleness time.Duration, isLocal bool) {
	defer db.Close()
	localEvict := time.NewTicker(max(time.Minute, maxStaleness))
	defer localEvict.Stop()

	var idleTimer *time.Timer
	var idleCh <-chan time.Time
	resetIdleTimer := func() {
		if idleTimer != nil {
			idleTimer.Stop()
			idleTimer = nil
			idleCh = nil
		}
		c.retentionMu.Lock()
		t := c.strictIdleTimeout
		c.retentionMu.Unlock()
		if iv := idleSweepInterval(t); iv > 0 {
			jitter := time.Duration(rand.Int64N(int64(250 * time.Millisecond)))
			idleTimer = time.NewTimer(iv + jitter)
			idleCh = idleTimer.C
		}
	}

	var storeTimer *time.Timer
	var storeCh <-chan time.Time
	resetStoreTimer := func() {
		if storeTimer != nil {
			storeTimer.Stop()
			storeTimer = nil
			storeCh = nil
		}
		if !isLocal {
			return
		}
		c.retentionMu.Lock()
		ttl := c.sessionTTL
		c.retentionMu.Unlock()
		if ttl <= 0 {
			return
		}
		storeTimer = time.NewTimer(localStoreSweepInterval(ttl))
		storeCh = storeTimer.C
	}

	resetIdleTimer()
	resetStoreTimer()
	defer func() {
		if idleTimer != nil {
			idleTimer.Stop()
		}
		if storeTimer != nil {
			storeTimer.Stop()
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-localEvict.C:
			_, _ = c.EvictOlderThan(ctx, now.Sub(started)-2*maxStaleness)
			c.idleGates.Clear()
		case <-c.retentionChanged:
			resetIdleTimer()
			resetStoreTimer()
		case <-idleCh:
			_, _ = c.SweepExpiredIdle(ctx, time.Now().UTC(), 1200*time.Millisecond)
			resetIdleTimer()
		case <-storeCh:
			now := time.Now().UTC()
			_, _ = SweepExpired(ctx, c.store, "sessions/", now, 24*time.Hour)
			_, _ = SweepExpired(ctx, c.store, "grants/", now, 24*time.Hour)
			resetStoreTimer()
		}
	}
}

// Epoch returns the initialized deployment epoch for this cache.
func (c *SessionCache) Epoch() string { return c.epoch }

// Stats returns a snapshot of cache counters.
func (c *SessionCache) Stats() SessionCacheStats {
	return SessionCacheStats{
		WarmHits:      c.warmHits.Load(),
		DirectReads:   c.directReads.Load(),
		StaleDiscards: c.staleDiscards.Load(),
		Conflicts:     c.conflicts.Load(),
		Denials:       c.denials.Load(),
	}
}

// EvictOlderThan removes cached SQLite rows older than maxAgeTick while
// retaining each evicted key's revision floor in memory so in-flight older
// reads cannot repopulate stale revisions.
func (c *SessionCache) EvictOlderThan(ctx context.Context, cutoffTick time.Duration) (int64, error) {
	res, err := c.local.ExecContext(ctx, "DELETE FROM sessions WHERE checked < ?", cutoffTick)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func (c *SessionCache) localRead(ctx context.Context, id string) (*Object, time.Time, error) {
	var tick int64
	obj := new(Object)
	err := c.local.QueryRowContext(ctx, "SELECT version,checked,body FROM sessions WHERE sid=?", id).Scan(&obj.Version, &tick, &obj.Data)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, time.Time{}, nil
	}
	return obj, c.started.Add(time.Duration(tick)), err
}

// Publish the body and validation time together. A delayed GET cannot replace a
// newer local commit (even after eviction), extend its lifetime, or change a
// provider version at equal revision.
func (c *SessionCache) publish(ctx context.Context, id string, obj *Object, checked time.Time) error {
	var doc sessionDocument
	if err := json.Unmarshal(obj.Data, &doc); err != nil {
		return err
	}
	if doc.Epoch != c.epoch || doc.Revision == 0 || obj.Version == "" {
		return errors.New("invalid session generation")
	}

	c.floorMu.Lock()
	floor := c.revFloor[id]
	if doc.Revision < floor {
		c.floorMu.Unlock()
		c.staleDiscards.Add(1)
		return nil
	}
	if doc.Revision > floor {
		c.revFloor[id] = doc.Revision
	}
	c.floorMu.Unlock()

	res, err := c.local.ExecContext(ctx, `INSERT INTO sessions VALUES(?,?,?,?,?)
 ON CONFLICT(sid) DO UPDATE SET rev=excluded.rev,version=excluded.version,checked=excluded.checked,body=excluded.body
 WHERE excluded.rev > sessions.rev OR
 (excluded.rev=sessions.rev AND excluded.version=sessions.version AND excluded.checked>=sessions.checked)`,
		id, doc.Revision, obj.Version, checked.Sub(c.started), obj.Data)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		var rev uint64
		var ver string
		if err := c.local.QueryRowContext(ctx, "SELECT rev,version FROM sessions WHERE sid=?", id).Scan(&rev, &ver); err != nil {
			return err
		}
		if rev == doc.Revision && ver != obj.Version {
			return errors.New("conflicting session revisions")
		}
		c.staleDiscards.Add(1)
	}
	return nil
}

// SessionObjectKey returns the authoritative bucket object key for a session ID.
func SessionObjectKey(id string) string { return "sessions/" + id + ".enc" }

// Get uses the signed handle's existing server and record version fields as
// deployment epoch and minimum session revision.
func (c *SessionCache) Get(ctx context.Context, h *session.Handle) (*SessionView, error) {
	if h.GetId() == "" || h.GetDatabrokerServerVersion() != c.handleEpoch || h.GetDatabrokerRecordVersion() == 0 {
		c.denials.Add(1)
		return nil, ErrSessionRevoked
	}
	v, err := c.ByID(ctx, h.Id, h.GetDatabrokerRecordVersion())
	if err == nil && (v.Session.UserId != h.UserId || v.Session.IdpId != h.IdentityProviderId) {
		c.denials.Add(1)
		return nil, ErrSessionRevoked
	}
	return v, err
}

// ByID reads a trusted reference from a verified MCP token or a checked handle.
// A warm hit performs zero remote bucket calls. On a miss, old revision, or
// expired local trust, callers coalesce via singleflight and recheck after
// joining so a flight started before a commit never fails or returns stale data.
func (c *SessionCache) ByID(ctx context.Context, id string, minRevision uint64) (*SessionView, error) {
	if err := c.revocations.CheckReady(); err != nil {
		c.denials.Add(1)
		return nil, err
	}
	for attempt := 0; ; attempt++ {
		obj, checked, err := c.localRead(ctx, id)
		if err != nil {
			return nil, err
		}
		if obj != nil && time.Since(checked) < c.revocations.MaxStaleness {
			var doc sessionDocument
			if err = json.Unmarshal(obj.Data, &doc); err != nil {
				return nil, err
			}
			if doc.DeletedAt != nil {
				c.denials.Add(1)
				return nil, ErrSessionRevoked
			}
			if !doc.RecordExpiresAt.After(time.Now()) {
				c.denials.Add(1)
				return nil, ErrSessionExpired
			}
			if doc.Revision >= minRevision {
				v := &SessionView{
					Session:             new(session.Session),
					User:                new(user.User),
					Revision:            doc.Revision,
					version:             obj.Version,
					Deadline:            checked.Add(c.revocations.MaxStaleness),
					LastAccessedAt:      doc.LastAccessedAt,
					UserInfoRefreshedAt: doc.UserInfoRefreshedAt,
					GrantRef:            doc.GrantRef,
				}
				if err = proto.Unmarshal(doc.Session, v.Session); err != nil {
					return nil, err
				}
				if err = proto.Unmarshal(doc.User, v.User); err != nil {
					return nil, err
				}
				s := v.Session
				if s.Id != id || s.UserId != v.User.Id {
					c.denials.Add(1)
					return nil, ErrSessionRevoked
				}
				if err = c.revocations.Check(s.Id, s.UserId, s.GetIdToken().GetIssuer(), s.GetIDPSessionID(), s.GetIssuedAt().AsTime()); err != nil {
					c.denials.Add(1)
					return nil, err
				}
				if attempt == 0 {
					c.warmHits.Add(1)
				}
				return v, nil
			}
		}
		if attempt == 2 {
			c.denials.Add(1)
			return nil, errors.New("authoritative session behind signed revision")
		}
		_, err, shared := c.reads.Do(id, func() (any, error) {
			c.directReads.Add(1)
			start := time.Now()
			remote, e := c.store.Get(ctx, SessionObjectKey(id))
			if e != nil {
				return nil, e
			}
			return nil, c.publish(ctx, id, remote, start)
		})
		if shared && attempt == 0 && errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				c.denials.Add(1)
			}
			return nil, err
		}
	}
}

func (c *SessionCache) Current(ctx context.Context, v *SessionView) bool {
	if !v.Deadline.After(time.Now()) || !v.Session.GetExpiresAt().AsTime().After(time.Now()) {
		return false
	}
	var rev uint64
	return c.local.QueryRowContext(ctx, "SELECT rev FROM sessions WHERE sid=?", v.Session.Id).Scan(&rev) == nil && rev == v.Revision
}

// Save stamps the handle only after the authoritative write commits. For a
// background refresh callers keep the old browser handle as a lower bound.
// Refresh forces an authoritative read of session id from the shared store
// (coalesced per key via singleflight), publishes it into the local SQLite
// projection, and returns the resulting SessionView. Used before performing
// remote IdP/UserInfo work so another replica's fresher commit is observed
// without a redundant provider call.
func (c *SessionCache) Refresh(ctx context.Context, id string) (*SessionView, error) {
	if err := c.revocations.CheckReady(); err != nil {
		return nil, err
	}
	_, err, _ := c.reads.Do("refresh:"+id, func() (any, error) {
		c.directReads.Add(1)
		start := time.Now()
		remote, e := c.store.Get(ctx, SessionObjectKey(id))
		if e != nil {
			return nil, e
		}
		return nil, c.publish(ctx, id, remote, start)
	})
	if err != nil {
		return nil, err
	}
	return c.ByID(ctx, id, 1)
}

// Upsert creates or updates a deterministic-ID session (such as an incoming
// IdP bearer or external JWT bearer session) via conditional CAS.
func (c *SessionCache) Upsert(ctx context.Context, v *SessionView) error {
	if err := c.revocations.CheckReady(); err != nil {
		return err
	}
	id := v.Session.GetId()
	for range 6 {
		next := &SessionView{
			Session: v.Session,
			User:    v.User,
		}
		if obj, err := c.store.Get(ctx, SessionObjectKey(id)); err == nil {
			var doc sessionDocument
			if json.Unmarshal(obj.Data, &doc) == nil {
				next.Revision = doc.Revision
				next.version = obj.Version
			}
		} else if !errors.Is(err, ErrNotFound) {
			return err
		}
		err := c.Save(ctx, nil, next)
		if errors.Is(err, ErrConflict) {
			continue
		}
		return err
	}
	return fmt.Errorf("upsert session %s: %w", id, ErrConflict)
}

// IncomingIDPTokenCallbacks returns getRecord/putRecords callbacks backed by
// this SessionCache for config.NewIncomingIDPTokenSessionCreator without any
// legacy DataBroker RPCs.
func (c *SessionCache) IncomingIDPTokenCallbacks() (
	getRecord func(ctx context.Context, recordType, recordID string) (*databroker.Record, error),
	putRecords func(ctx context.Context, records []*databroker.Record) error,
) {
	sessionType := grpcutil.GetTypeURL(new(session.Session))
	getRecord = func(ctx context.Context, recordType, recordID string) (*databroker.Record, error) {
		if recordType != sessionType {
			return nil, storage.ErrNotFound
		}
		v, err := c.ByID(ctx, recordID, 0)
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrSessionExpired) || errors.Is(err, ErrSessionRevoked) {
			return nil, storage.ErrNotFound
		}
		if err != nil {
			return nil, err
		}
		return &databroker.Record{
			Type: sessionType,
			Id:   recordID,
			Data: protoutil.NewAny(v.Session),
		}, nil
	}
	putRecords = func(ctx context.Context, records []*databroker.Record) error {
		var (
			sess *session.Session
			usr  *user.User
		)
		for _, rec := range records {
			if rec == nil || rec.GetData() == nil {
				continue
			}
			msg, err := rec.GetData().UnmarshalNew()
			if err != nil {
				return err
			}
			switch m := msg.(type) {
			case *session.Session:
				sess = m
			case *user.User:
				usr = m
			}
		}
		if sess == nil {
			return nil
		}
		if usr == nil {
			usr = &user.User{Id: sess.GetUserId()}
		}
		return c.Upsert(ctx, &SessionView{Session: sess, User: usr})
	}
	return getRecord, putRecords
}

func (c *SessionCache) Save(ctx context.Context, h *session.Handle, v *SessionView) error {
	if err := c.revocations.CheckReady(); err != nil {
		return err
	}
	lastAccess := v.LastAccessedAt
	if lastAccess.IsZero() {
		if v.Session.GetAccessedAt() != nil {
			lastAccess = v.Session.GetAccessedAt().AsTime().UTC()
		} else {
			lastAccess = time.Now().UTC()
		}
	}
	userInfoRefreshedAt := v.UserInfoRefreshedAt
	if userInfoRefreshedAt.IsZero() && v.Revision == 0 {
		if v.Session.GetIssuedAt() != nil {
			userInfoRefreshedAt = v.Session.GetIssuedAt().AsTime().UTC()
		} else {
			userInfoRefreshedAt = time.Now().UTC()
		}
	}
	grantRef := v.GrantRef
	if grantRef == "" && v.Session.GetOauthToken().GetRefreshToken() != "" {
		grantRef = BrowserGrantKey(v.Session.GetUserId(), v.Session.GetIdpId(), v.Session.GetId()).ID()
	}
	doc := sessionDocument{
		Epoch:               c.epoch,
		Revision:            v.Revision + 1,
		LastOpID:            randomHex(16),
		GrantRef:            grantRef,
		RecordExpiresAt:     v.Session.GetExpiresAt().AsTime(),
		LastAccessedAt:      lastAccess,
		UserInfoRefreshedAt: userInfoRefreshedAt,
	}
	var err error
	if doc.Session, err = proto.Marshal(v.Session); err != nil {
		return err
	}
	if doc.User, err = proto.Marshal(v.User); err != nil {
		return err
	}
	if err = c.write(ctx, v.Session.Id, v.version, doc); err != nil {
		return err
	}
	v.Revision = doc.Revision
	v.LastAccessedAt = lastAccess
	v.UserInfoRefreshedAt = userInfoRefreshedAt
	v.GrantRef = grantRef
	if h != nil {
		h.DatabrokerServerVersion = new(c.handleEpoch)
		h.DatabrokerRecordVersion = new(doc.Revision)
	}
	return nil
}

// Update performs a conditional read-modify-write on an existing session
// (for interactive mutations such as device binding, impersonation, UserInfo
// claim updates, or strict idle activity recording). On conflict it reloads the
// winner and reapplies mutateFn only if the session is still active and valid;
// a tombstoned session is never resurrected. If h is non-nil, its epoch and
// minimum revision are stamped after commit for cookie reissue.
func (c *SessionCache) Update(ctx context.Context, h *session.Handle, id string, mutateFn func(s *session.Session, u *user.User) error) (*SessionView, error) {
	if err := c.revocations.CheckReady(); err != nil {
		return nil, err
	}
	for range 6 {
		var (
			v   *SessionView
			err error
		)
		if h != nil {
			v, err = c.Get(ctx, h)
		} else {
			v, err = c.ByID(ctx, id, 1)
		}
		if err != nil {
			return nil, err
		}
		clonedSess := proto.CloneOf(v.Session)
		clonedUser := proto.CloneOf(v.User)
		if err := mutateFn(clonedSess, clonedUser); err != nil {
			return nil, err
		}
		next := &SessionView{
			Session:             clonedSess,
			User:                clonedUser,
			Revision:            v.Revision,
			LastAccessedAt:      v.LastAccessedAt,
			UserInfoRefreshedAt: v.UserInfoRefreshedAt,
			GrantRef:            v.GrantRef,
			version:             v.version,
		}
		if clonedSess.GetAccessedAt() != nil && clonedSess.GetAccessedAt().AsTime().After(next.LastAccessedAt) {
			next.LastAccessedAt = clonedSess.GetAccessedAt().AsTime().UTC()
		}
		err = c.Save(ctx, h, next)
		if errors.Is(err, ErrConflict) {
			continue
		}
		if err != nil {
			return nil, err
		}
		return c.ByID(ctx, id, next.Revision)
	}
	return nil, fmt.Errorf("update session: %w", ErrConflict)
}

var errIdleAlreadyFresh = errors.New("statecas: idle timestamp already fresh")

func strictIdleWriteInterval(idleTimeout time.Duration) time.Duration {
	// Persist activity directly into sessions/<sid>.enc frequently enough for
	// cross-replica continuity while keeping a safety margin above the
	// 1-write/sec per-key object-store limit for multi-second timeouts and
	// bounding write amplification on long timeouts.
	interval := min(idleTimeout/10, 30*time.Second)
	if interval < 1200*time.Millisecond && idleTimeout >= 4*time.Second {
		interval = 1200 * time.Millisecond
	}
	if interval <= 0 {
		interval = idleTimeout / 4
	}
	return interval
}

type idleActivityDocument struct {
	Epoch           string    `json:"epoch"`
	SessionID       string    `json:"sid"`
	AccessedAt      time.Time `json:"accessed_at"`
	RecordExpiresAt time.Time `json:"record_expires_at"`
}

func (c *SessionCache) idleEpochPrefix() string {
	return fmt.Sprintf("idle/%s/", c.epoch)
}

func (c *SessionCache) idleActivityPrefix(sid string) string {
	return fmt.Sprintf("idle/%s/%s/", c.epoch, sid)
}

// recordIdleActivity durably commits a real activity timestamp >= at via
// synchronous group-commit coalescing per session. Concurrent hits arriving
// while an activity PUT is in flight wait for a single coalesced PUT covering
// the maximum observed arrival time (never skipping real activity, never
// write-behind, never padding T, and every marker key is create-only
// PutIfNoneMatch).
func (c *SessionCache) recordIdleActivity(ctx context.Context, v *SessionView, idleTimeout time.Duration, lastSessionAccess, at time.Time) error {
	if !lastSessionAccess.IsZero() && !at.After(lastSessionAccess) {
		return nil
	}
	targetNs := at.UTC().UnixNano()
	if targetNs <= 0 {
		return nil
	}
	sid := v.Session.Id
	rawGate, _ := c.idleGates.LoadOrStore(sid, new(idleGate))
	g := rawGate.(*idleGate)
	for w := g.want.Load(); targetNs > w && !g.want.CompareAndSwap(w, targetNs); w = g.want.Load() {
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if g.durable >= targetNs {
		return nil
	}

	slotCount := 1
	if !c.isLocal {
		slotCount = idleRemoteRingSlots
	}
	slotIdx := g.nextSlot % slotCount
	slot := &g.slots[slotIdx]
	if !c.isLocal && !slot.lastWrite.IsZero() {
		if rem := idleSlotMinWriteGap - time.Since(slot.lastWrite); rem > 0 {
			timer := time.NewTimer(rem)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			if g.durable >= targetNs {
				return nil
			}
		}
	}

	commitNs := g.want.Load()
	commitAt := time.Unix(0, commitNs).UTC()
	expAt := commitAt.Add(idleTimeout)
	if sessExp := v.Session.GetExpiresAt().AsTime().UTC(); !sessExp.IsZero() && sessExp.Before(expAt) {
		expAt = sessExp
	}
	key := fmt.Sprintf("%sslot-%s-%02d.enc", c.idleActivityPrefix(sid), c.replicaTag, slotIdx)
	raw, err := json.Marshal(idleActivityDocument{
		Epoch:           c.epoch,
		SessionID:       sid,
		AccessedAt:      commitAt,
		RecordExpiresAt: expAt,
	})
	if err != nil {
		return err
	}

	var ver string
	if slot.version == "" {
		ver, err = c.store.PutIfNoneMatch(ctx, key, raw)
	} else {
		ver, err = c.store.PutIfMatch(ctx, key, slot.version, raw)
	}
	if errors.Is(err, ErrConflict) || errors.Is(err, ErrNotFound) {
		// Slot was swept or created concurrently; resync version once.
		if cur, gerr := c.store.Get(ctx, key); gerr == nil {
			ver, err = c.store.PutIfMatch(ctx, key, cur.Version, raw)
		} else if errors.Is(gerr, ErrNotFound) {
			ver, err = c.store.PutIfNoneMatch(ctx, key, raw)
		}
	}
	if errors.Is(err, ErrAmbiguous) {
		// Reconcile by verifying the persisted content actually reflects our
		// activity timestamp; never treat an unconfirmed write as durable.
		cur, gerr := c.store.Get(ctx, key)
		var observed idleActivityDocument
		if gerr == nil && json.Unmarshal(cur.Data, &observed) == nil &&
			observed.Epoch == c.epoch && observed.SessionID == sid && !observed.AccessedAt.Before(commitAt) {
			ver = cur.Version
			err = nil
		} else if errors.Is(gerr, ErrNotFound) {
			ver, err = c.store.PutIfNoneMatch(ctx, key, raw)
		} else if gerr == nil {
			ver, err = c.store.PutIfMatch(ctx, key, cur.Version, raw)
		}
	}
	if err != nil {
		return err
	}
	slot.version = ver
	slot.lastWrite = time.Now()
	g.nextSlot++
	if commitNs > g.durable {
		g.durable = commitNs
	}
	return nil
}

// SweepExpiredIdle deletes expired fixed-slot idle activity markers under
// idle/<epoch>/ in bounded pages via conditional DeleteIfMatch. A cursor
// persists across ticks so large deployments never starve later sessions.
// Designed exclusively for background retention — never called on request paths.
func (c *SessionCache) SweepExpiredIdle(ctx context.Context, now time.Time, minAge time.Duration) (int, error) {
	const (
		pageSize = 256
		maxPages = 4
	)
	c.sweepMu.Lock()
	defer c.sweepMu.Unlock()

	prefix := c.idleEpochPrefix()
	startAfter := c.idleSweepCursor
	swept := 0
	reachedEnd := false

	c.retentionMu.Lock()
	idleT := c.strictIdleTimeout
	c.retentionMu.Unlock()

	for range maxPages {
		entries, err := c.store.List(ctx, prefix, startAfter, pageSize)
		if err != nil {
			return swept, err
		}
		if len(entries) == 0 {
			reachedEnd = true
			break
		}
		// Bound parallel work per page. A serial GET and DELETE per expired
		// slot can take longer than the idle window on a remote bucket.
		group, pageCtx := errgroup.WithContext(ctx)
		group.SetLimit(8)
		var removed atomic.Int32
		for _, e := range entries {
			age := now.Sub(e.LastModified)
			if !e.LastModified.IsZero() && (age <= idleT || age < minAge) {
				continue
			}
			group.Go(func() error {
				version := e.Version
				if idleT > 0 && !e.LastModified.IsZero() && strings.HasPrefix(version, "gen:") {
					// GCS timestamps the commit after the activity. Allow the
					// same second of clock skew as latestIdleActivity, and
					// delete only the listed generation, never a replacement.
					if age <= max(idleT, minAge)+time.Second {
						return nil
					}
				} else {
					obj, err := c.store.Get(pageCtx, e.Key)
					if errors.Is(err, ErrNotFound) {
						return nil
					}
					if err != nil {
						return err
					}
					var doc idleActivityDocument
					if json.Unmarshal(obj.Data, &doc) != nil || doc.RecordExpiresAt.IsZero() ||
						!now.After(doc.RecordExpiresAt) || now.Sub(doc.AccessedAt) < minAge {
						return nil
					}
					version = obj.Version
				}
				err := c.store.DeleteIfMatch(pageCtx, e.Key, version)
				if errors.Is(err, ErrConflict) || errors.Is(err, ErrNotFound) {
					return nil
				}
				if err == nil {
					removed.Add(1)
				}
				return err
			})
		}
		err = group.Wait()
		swept += int(removed.Load())
		if err != nil {
			return swept, err
		}
		if len(entries) < pageSize {
			reachedEnd = true
			break
		}
		startAfter = entries[len(entries)-1].Key
	}
	if reachedEnd {
		c.idleSweepCursor = ""
	} else {
		c.idleSweepCursor = startAfter
	}
	return swept, nil
}

func (c *SessionCache) latestIdleActivity(ctx context.Context, sid string, now, sessExp time.Time) (time.Time, error) {
	prefix := c.idleActivityPrefix(sid)
	entries, err := c.store.List(ctx, prefix, "", 0)
	if err != nil {
		return time.Time{}, err
	}
	if len(entries) == 0 {
		return time.Time{}, nil
	}
	var latest time.Time
	for _, e := range entries {
		obj, gerr := c.store.Get(ctx, e.Key)
		if errors.Is(gerr, ErrNotFound) {
			continue
		}
		if gerr != nil {
			return time.Time{}, gerr
		}
		var doc idleActivityDocument
		if json.Unmarshal(obj.Data, &doc) != nil {
			continue
		}
		if doc.Epoch != c.epoch || doc.SessionID != sid || doc.AccessedAt.IsZero() {
			continue
		}
		at := doc.AccessedAt.UTC()
		if at.After(now.Add(time.Second)) {
			continue
		}
		if at.After(now) {
			at = now
		}
		if !sessExp.IsZero() && at.After(sessExp) {
			continue
		}
		if at.After(latest) {
			latest = at
		}
	}
	return latest, nil
}

// EnforceStrictIdle checks whether v has exceeded idleTimeout against its
// shared LastAccessedAt timestamp (plus any immutable sub-window activity
// records written during the per-key session CAS throttle window).
// There is no local write-behind, no extra cookie, no timeout padding, and
// sessions/<sid>.enc is updated at most once per strictIdleWriteInterval.
func (c *SessionCache) EnforceStrictIdle(
	ctx context.Context,
	v *SessionView,
	idleTimeout time.Duration,
	now time.Time,
) (*SessionView, error) {
	if idleTimeout <= 0 {
		return v, nil
	}
	c.retentionMu.Lock()
	if c.strictIdleTimeout == 0 {
		c.strictIdleTimeout = idleTimeout
		select {
		case c.retentionChanged <- struct{}{}:
		default:
		}
	}
	c.retentionMu.Unlock()
	writeInterval := strictIdleWriteInterval(idleTimeout)
	nowUTC := now.UTC()
	sessExp := v.Session.GetExpiresAt().AsTime()

	last := v.LastAccessedAt
	if last.IsZero() && v.Session.GetAccessedAt() != nil {
		last = v.Session.GetAccessedAt().AsTime().UTC()
	}
	if last.IsZero() && v.Session.GetIssuedAt() != nil {
		last = v.Session.GetIssuedAt().AsTime().UTC()
	}
	var durableActivity time.Time
	effectiveLast := func(sessionLast time.Time) time.Time {
		if durableActivity.After(sessionLast) {
			return durableActivity
		}
		return sessionLast
	}

	if !last.IsZero() && nowUTC.Sub(last) > idleTimeout {
		// Re-read authoritative session object before denying in case another
		// replica already refreshed LastAccessedAt.
		remote, err := c.store.Get(ctx, SessionObjectKey(v.Session.Id))
		if err != nil && !errors.Is(err, ErrNotFound) {
			return nil, err
		}
		if err == nil {
			_ = c.publish(ctx, v.Session.Id, remote, now)
			if fresh, ferr := c.ByID(ctx, v.Session.Id, v.Revision); ferr == nil {
				v = fresh
				last = fresh.LastAccessedAt
			}
		}
		if !last.IsZero() && nowUTC.Sub(last) > idleTimeout {
			act, aerr := c.latestIdleActivity(ctx, v.Session.Id, nowUTC, sessExp)
			if aerr != nil {
				return nil, aerr
			}
			durableActivity = act
		}
		if eff := effectiveLast(last); !eff.IsZero() && nowUTC.Sub(eff) > idleTimeout {
			c.denials.Add(1)
			return nil, ErrSessionExpired
		}
	}

	if !last.IsZero() && nowUTC.Sub(last) < writeInterval {
		if err := c.recordIdleActivity(ctx, v, idleTimeout, last, nowUTC); err != nil {
			return nil, err
		}
		return v, nil
	}

	updated, err := c.Update(ctx, nil, v.Session.Id, func(s *session.Session, _ *user.User) error {
		cur := s.GetAccessedAt().AsTime().UTC()
		if eff := effectiveLast(cur); !eff.IsZero() && nowUTC.Sub(eff) > idleTimeout {
			return ErrSessionExpired
		}
		if !cur.IsZero() && nowUTC.Sub(cur) < writeInterval {
			return errIdleAlreadyFresh
		}
		s.AccessedAt = timestamppb.New(nowUTC)
		return nil
	})
	if errors.Is(err, errIdleAlreadyFresh) {
		fresh, ferr := c.ByID(ctx, v.Session.Id, v.Revision)
		if ferr != nil {
			return nil, ferr
		}
		if rerr := c.recordIdleActivity(ctx, fresh, idleTimeout, fresh.LastAccessedAt, nowUTC); rerr != nil {
			return nil, rerr
		}
		return fresh, nil
	}
	if err != nil {
		return nil, err
	}
	return updated, nil
}

func (c *SessionCache) write(ctx context.Context, id, version string, doc sessionDocument) error {
	data, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	k := SessionObjectKey(id)
	start := time.Now()
	if version == "" {
		version, err = c.store.PutIfNoneMatch(ctx, k, data)
	} else {
		version, err = c.store.PutIfMatch(ctx, k, version, data)
	}
	if errors.Is(err, ErrConflict) {
		c.conflicts.Add(1)
	}
	if errors.Is(err, ErrAmbiguous) || errors.Is(err, ErrConflict) {
		obj, e := c.store.Get(ctx, k)
		if version == "" && errors.Is(err, ErrAmbiguous) && errors.Is(e, ErrNotFound) {
			// Ambiguous initial create did not land; retry PutIfNoneMatch once.
			version, err = c.store.PutIfNoneMatch(ctx, k, data)
			if err == nil {
				return c.publish(ctx, id, &Object{Data: data, Version: version}, start)
			}
			if errors.Is(err, ErrAmbiguous) || errors.Is(err, ErrConflict) {
				obj, e = c.store.Get(ctx, k)
			} else {
				return err
			}
		}
		if e != nil {
			return e
		}
		if e = c.publish(ctx, id, obj, start); e != nil {
			return e
		}
		var observed sessionDocument
		if json.Unmarshal(obj.Data, &observed) == nil && observed.LastOpID == doc.LastOpID {
			return nil
		}
	}
	if err != nil {
		return err
	}
	return c.publish(ctx, id, &Object{Data: data, Version: version}, start)
}

func (c *SessionCache) revokeSessionGrant(ctx context.Context, userID, idpID, sessionID string) error {
	if userID == "" || sessionID == "" {
		return nil
	}
	gk := BrowserGrantKey(userID, idpID, sessionID)
	owner := NewGrantOwner("session-revoke", c.store, nil)
	owner.Revocations = c.revocations
	return owner.Logout(ctx, gk, "session revoked")
}

func (c *SessionCache) Revoke(ctx context.Context, h *session.Handle) (*session.Session, error) {
	if h.GetId() == "" || h.GetDatabrokerServerVersion() != c.handleEpoch || h.GetDatabrokerRecordVersion() == 0 {
		return nil, nil
	}
	for range 6 {
		// Refresh authoritatively before tombstoning so a cross-replica redirect
		// (e.g. proxy sign_out -> authenticate sign_out) sees an existing tombstone
		// instead of issuing a duplicate rapid write to sessions/<sid>.enc.
		v, err := c.Refresh(ctx, h.Id)
		if errors.Is(err, ErrSessionRevoked) || errors.Is(err, ErrSessionExpired) || errors.Is(err, ErrNotFound) {
			if lerr := c.revokeSessionGrant(ctx, h.GetUserId(), h.GetIdentityProviderId(), h.GetId()); lerr != nil {
				return nil, lerr
			}
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if v.Session.UserId != h.UserId || v.Session.IdpId != h.IdentityProviderId {
			return nil, nil
		}
		revoked, retry, err := c.tombstoneView(ctx, v)
		if retry {
			continue
		}
		return revoked, err
	}
	return nil, fmt.Errorf("revoke session: %w", ErrConflict)
}

// RevokeByID tombstones a session by ID without requiring a signed cookie handle
// (for example, when the IdP permanently refuses a refresh). It refreshes from
// the authoritative store first so an already-tombstoned session never triggers
// a redundant write.
func (c *SessionCache) RevokeByID(ctx context.Context, id string) error {
	if id == "" {
		return nil
	}
	for range 6 {
		v, err := c.Refresh(ctx, id)
		if errors.Is(err, ErrSessionRevoked) || errors.Is(err, ErrSessionExpired) || errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		_, retry, err := c.tombstoneView(ctx, v)
		if retry {
			continue
		}
		return err
	}
	return fmt.Errorf("revoke session %s: %w", id, ErrConflict)
}

func (c *SessionCache) tombstoneView(ctx context.Context, v *SessionView) (*session.Session, bool, error) {
	doc := sessionDocument{
		Epoch:               c.epoch,
		Revision:            v.Revision + 1,
		LastOpID:            randomHex(16),
		GrantRef:            v.GrantRef,
		RecordExpiresAt:     v.Session.GetExpiresAt().AsTime(),
		LastAccessedAt:      v.LastAccessedAt,
		UserInfoRefreshedAt: v.UserInfoRefreshedAt,
		DeletedAt:           new(time.Now().UTC()),
	}
	err := c.write(ctx, v.Session.Id, v.version, doc)
	if errors.Is(err, ErrNotFound) {
		c.idleGates.Delete(v.Session.Id)
		if lerr := c.revokeSessionGrant(ctx, v.Session.GetUserId(), v.Session.GetIdpId(), v.Session.GetId()); lerr != nil {
			return v.Session, false, lerr
		}
		return v.Session, false, nil
	}
	if errors.Is(err, ErrConflict) {
		return nil, true, nil
	}
	if err == nil {
		c.idleGates.Delete(v.Session.Id)
		if lerr := c.revokeSessionGrant(ctx, v.Session.GetUserId(), v.Session.GetIdpId(), v.Session.GetId()); lerr != nil {
			return v.Session, false, lerr
		}
	}
	return v.Session, false, err
}
