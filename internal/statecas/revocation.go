package statecas

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// ErrRevocationNotReady indicates the replica has not completed its initial
	// revocation list sync after cold start and must fail closed.
	ErrRevocationNotReady = errors.New("statecas: revocation list initial sync incomplete")
	// ErrContainmentActive indicates storage exceeded MaxStaleness and
	// fail-closed containment is latched until explicitly cleared + freshly synced.
	ErrContainmentActive = errors.New("statecas: fail-closed containment active (storage stale/partitioned)")
	// ErrSessionRevoked indicates the session, user, or IdP session was revoked,
	// risk-blocked, or persistently contained.
	ErrSessionRevoked = errors.New("statecas: session revoked")
	// ErrSessionExpired indicates the session naturally reached its absolute or
	// strict-idle expiration time and requires fresh login rather than a hard
	// revocation denial.
	ErrSessionExpired = errors.New("statecas: session expired")
)

const DefaultCRLKey = "revocations/crl.json"

// RevocationEntry records a single session revocation.
type RevocationEntry struct {
	SessionID string    `json:"sid"`
	Reason    string    `json:"reason"`
	RevokedAt time.Time `json:"revoked_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// CutoffRevocation revokes all sessions for a user or IdP session issued at or
// before NotBefore.
type CutoffRevocation struct {
	NotBefore time.Time `json:"not_before"`
	Reason    string    `json:"reason"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ContainmentEntry records persistent user containment that never expires on a
// timer and survives model failure and replica restart until explicitly cleared.
type ContainmentEntry struct {
	Reason      string    `json:"reason"`
	ContainedAt time.Time `json:"contained_at"`
}

// RiskEntry records a temporary, expiring risk block separate from persistent
// containment.
type RiskEntry struct {
	Reason    string    `json:"reason"`
	SetAt     time.Time `json:"set_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

type crlState struct {
	Epoch        string                      `json:"deployment_epoch"`
	Revision     uint64                      `json:"revision"`
	GlobalCutoff *CutoffRevocation           `json:"global_cutoff,omitempty"`
	Sessions     map[string]RevocationEntry  `json:"sessions,omitempty"`
	Users        map[string]CutoffRevocation `json:"users,omitempty"`
	IDPSessions  map[string]CutoffRevocation `json:"idp_sessions,omitempty"`
	Contained    map[string]ContainmentEntry `json:"contained,omitempty"`
	Risk         map[string]RiskEntry        `json:"risk,omitempty"`
}

type pendingRevocation struct {
	apply func(doc *crlState)
	done  chan error
}

// RevocationStatus exposes non-secret diagnostics for `pomerium inspect -o json`.
type RevocationStatus struct {
	Epoch              string        `json:"epoch,omitempty"`
	Revision           uint64        `json:"revision"`
	Shards             int           `json:"shards"`
	Initialized        bool          `json:"initialized"`
	LastPollAge        time.Duration `json:"last_poll_age_ns"`
	ValidUntil         time.Time     `json:"valid_until,omitzero"`
	Stale              bool          `json:"stale"`
	StaleReason        string        `json:"stale_reason,omitempty"`
	ContainmentLatched bool          `json:"containment_latched"`
	ContainmentReason  string        `json:"containment_reason,omitempty"`
	SyncCount          int64         `json:"sync_count"`
	ConflictCount      int64         `json:"conflict_count"`
	StaleDiscardCount  int64         `json:"stale_discard_count"`
	DenialCount        int64         `json:"denial_count"`
}

type revShard struct {
	key string

	mu               sync.RWMutex
	initialized      bool
	lastPollStart    time.Time
	lastVersion      string
	state            crlState
	integrityLatched bool
	integrityReason  string

	batchMu      sync.Mutex
	pending      []pendingRevocation
	flushRunning bool
}

// RevocationList manages CAS-updated revocation state (default single object
// revocations/crl.json, or N sharded objects revocations/shard-XX.json with
// explicit per-shard freshness). Concurrent local mutations coalesce via group
// commit. Temporary staleness beyond MaxStaleness fails closed until a complete
// poll of all shards succeeds; integrity faults (missing list, changed epoch,
// conflicting revision) remain latched until an operator explicitly clears them.
type RevocationList struct {
	Store                Store
	Key                  string
	SyncInterval         time.Duration
	MaxStaleness         time.Duration
	RequireExplicitClear bool
	Now                  func() time.Time
	// OnChange is invoked asynchronously when a newer denial revision is
	// published, allowing live stream managers (e.g. SSH) to re-evaluate immediately.
	OnChange func()

	shards []*revShard

	pollMu           sync.RWMutex
	lastCompletePoll time.Time

	syncCount         atomic.Int64
	conflictCount     atomic.Int64
	staleDiscardCount atomic.Int64
	denialCount       atomic.Int64
}

func newRevShard(key string) *revShard {
	return &revShard{
		key: key,
		state: crlState{
			Sessions:    map[string]RevocationEntry{},
			Users:       map[string]CutoffRevocation{},
			IDPSessions: map[string]CutoffRevocation{},
			Contained:   map[string]ContainmentEntry{},
			Risk:        map[string]RiskEntry{},
		},
	}
}

// NewRevocationList constructs a single-object RevocationList (revocations/crl.json).
func NewRevocationList(store Store, syncInterval, maxStaleness time.Duration, requireExplicitClear bool) *RevocationList {
	return NewShardedRevocationList(store, 1, syncInterval, maxStaleness, requireExplicitClear)
}

// NewShardedRevocationList constructs a RevocationList across shardCount
// objects with explicit per-shard freshness. When shardCount <= 1, it uses
// DefaultCRLKey ("revocations/crl.json").
func NewShardedRevocationList(store Store, shardCount int, syncInterval, maxStaleness time.Duration, requireExplicitClear bool) *RevocationList {
	if shardCount <= 1 {
		shardCount = 1
	}
	shards := make([]*revShard, shardCount)
	if shardCount == 1 {
		shards[0] = newRevShard(DefaultCRLKey)
	} else {
		for i := range shardCount {
			shards[i] = newRevShard(fmt.Sprintf("revocations/shard-%02d.json", i))
		}
	}
	return &RevocationList{
		Store:                store,
		Key:                  shards[0].key,
		SyncInterval:         syncInterval,
		MaxStaleness:         maxStaleness,
		RequireExplicitClear: requireExplicitClear,
		Now:                  time.Now,
		shards:               shards,
	}
}

func (r *RevocationList) shardKey(sh *revShard) string {
	if len(r.shards) == 1 && r.Key != "" {
		return r.Key
	}
	return sh.key
}

func (r *RevocationList) shardFor(subject string) *revShard {
	if len(r.shards) == 1 {
		return r.shards[0]
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(subject))
	return r.shards[int(h.Sum32())%len(r.shards)]
}

func (r *RevocationList) RevokeSession(ctx context.Context, sid, reason string, ttl time.Duration) error {
	now := r.Now().UTC()
	return r.enqueueMutation(ctx, r.shardFor("sid:"+sid), func(doc *crlState) {
		if doc.Sessions == nil {
			doc.Sessions = map[string]RevocationEntry{}
		}
		doc.Sessions[sid] = RevocationEntry{
			SessionID: sid,
			Reason:    reason,
			RevokedAt: now,
			ExpiresAt: now.Add(ttl),
		}
	})
}

// RevokeAllBefore writes a permanent global cutoff across EVERY revocation
// shard so all sessions, provider grants, and MCP tokens issued at or before
// notBefore are refused (used after restoring a backup or older bucket copy).
func (r *RevocationList) RevokeAllBefore(ctx context.Context, notBefore time.Time, reason string) error {
	cutoff := notBefore.UTC()
	if cutoff.IsZero() {
		cutoff = r.Now().UTC()
	}
	for _, sh := range r.shards {
		if err := r.enqueueMutation(ctx, sh, func(doc *crlState) {
			if doc.GlobalCutoff != nil && doc.GlobalCutoff.NotBefore.After(cutoff) {
				return
			}
			doc.GlobalCutoff = &CutoffRevocation{
				NotBefore: cutoff,
				Reason:    reason,
			}
		}); err != nil {
			return err
		}
	}
	return nil
}

// GlobalCutoff returns the effective global restore cutoff only if EVERY shard
// carries one (returning the earliest NotBefore across shards).
func (r *RevocationList) GlobalCutoff() *CutoffRevocation {
	var earliest *CutoffRevocation
	for _, sh := range r.shards {
		sh.mu.RLock()
		gc := sh.state.GlobalCutoff
		sh.mu.RUnlock()
		if gc == nil {
			return nil
		}
		cp := *gc
		if earliest == nil || cp.NotBefore.Before(earliest.NotBefore) {
			earliest = &cp
		}
	}
	return earliest
}

func (r *RevocationList) RevokeUserBefore(ctx context.Context, userID string, notBefore time.Time, reason string, ttl time.Duration) error {
	now := r.Now().UTC()
	return r.enqueueMutation(ctx, r.shardFor("user:"+userID), func(doc *crlState) {
		if doc.Users == nil {
			doc.Users = map[string]CutoffRevocation{}
		}
		prev := doc.Users[userID]
		if notBefore.After(prev.NotBefore) {
			doc.Users[userID] = CutoffRevocation{
				NotBefore: notBefore.UTC(),
				Reason:    reason,
				ExpiresAt: now.Add(ttl),
			}
		}
	})
}

// ContainUser places userID under persistent containment that does NOT expire
// on a timer and survives restart until ClearUserContainment is called.
func (r *RevocationList) ContainUser(ctx context.Context, userID, reason string) error {
	now := r.Now().UTC()
	return r.enqueueMutation(ctx, r.shardFor("user:"+userID), func(doc *crlState) {
		if doc.Contained == nil {
			doc.Contained = map[string]ContainmentEntry{}
		}
		doc.Contained[userID] = ContainmentEntry{
			Reason:      reason,
			ContainedAt: now,
		}
	})
}

// ClearUserContainment lifts persistent containment for userID.
func (r *RevocationList) ClearUserContainment(ctx context.Context, userID string) error {
	return r.enqueueMutation(ctx, r.shardFor("user:"+userID), func(doc *crlState) {
		delete(doc.Contained, userID)
	})
}

// SetUserRisk places an expiring risk block on userID separate from persistent
// containment.
func (r *RevocationList) SetUserRisk(ctx context.Context, userID, reason string, ttl time.Duration) error {
	if ttl <= 0 {
		return errors.New("statecas: risk TTL must be positive")
	}
	now := r.Now().UTC()
	return r.enqueueMutation(ctx, r.shardFor("user:"+userID), func(doc *crlState) {
		if doc.Risk == nil {
			doc.Risk = map[string]RiskEntry{}
		}
		doc.Risk[userID] = RiskEntry{
			Reason:    reason,
			SetAt:     now,
			ExpiresAt: now.Add(ttl),
		}
	})
}

func idpSessionKey(issuer, idpSessionID string) string {
	return issuer + "\x00" + idpSessionID
}

// RevokeIDPSessionBefore revokes all sessions for an issuer-scoped IdP session
// (OIDC Back-Channel Logout) issued at or before notBefore.
func (r *RevocationList) RevokeIDPSessionBefore(ctx context.Context, issuer, idpSessionID string, notBefore time.Time, reason string, ttl time.Duration) error {
	now := r.Now().UTC()
	k := idpSessionKey(issuer, idpSessionID)
	return r.enqueueMutation(ctx, r.shardFor("idp:"+k), func(doc *crlState) {
		if doc.IDPSessions == nil {
			doc.IDPSessions = map[string]CutoffRevocation{}
		}
		prev := doc.IDPSessions[k]
		if notBefore.After(prev.NotBefore) {
			doc.IDPSessions[k] = CutoffRevocation{
				NotBefore: notBefore.UTC(),
				Reason:    reason,
				ExpiresAt: now.Add(ttl),
			}
		}
	})
}

func (r *RevocationList) enqueueMutation(ctx context.Context, sh *revShard, apply func(*crlState)) error {
	done := make(chan error, 1)
	sh.batchMu.Lock()
	sh.pending = append(sh.pending, pendingRevocation{apply: apply, done: done})
	shouldDrive := !sh.flushRunning
	if shouldDrive {
		sh.flushRunning = true
	}
	sh.batchMu.Unlock()

	if shouldDrive {
		go r.drainBatches(sh)
	}

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *RevocationList) drainBatches(sh *revShard) {
	for {
		sh.batchMu.Lock()
		if len(sh.pending) == 0 {
			sh.flushRunning = false
			sh.batchMu.Unlock()
			return
		}
		batch := sh.pending
		sh.pending = nil
		sh.batchMu.Unlock()

		err := r.commitBatch(context.Background(), sh, batch)
		for _, item := range batch {
			item.done <- err
		}
	}
}

// Bootstrap is restricted to installation time (`pomerium-migrate init-state`
// or ephemeral `memory://`). A running replica must never recreate a missing
// denial set.
func (r *RevocationList) Bootstrap(ctx context.Context) error {
	epoch := randomHex(16)
	for _, sh := range r.shards {
		doc := crlState{Epoch: epoch, Revision: 1}
		raw, err := json.Marshal(doc)
		if err != nil {
			return err
		}
		if _, err = r.Store.PutIfNoneMatch(ctx, r.shardKey(sh), raw); err != nil && !errors.Is(err, ErrConflict) {
			return err
		}
	}
	_, err := r.SyncOnce(ctx)
	return err
}

func (r *RevocationList) Epoch() string {
	r.shards[0].mu.RLock()
	defer r.shards[0].mu.RUnlock()
	return r.shards[0].state.Epoch
}

// ShardCount returns the configured number of revocation shards.
func (r *RevocationList) ShardCount() int {
	return len(r.shards)
}

func (r *RevocationList) readShard(ctx context.Context, sh *revShard) (crlState, string, error) {
	var doc crlState
	obj, err := r.Store.Get(ctx, r.shardKey(sh))
	if err != nil {
		return doc, "", r.readFailure(sh, err)
	}
	if err = json.Unmarshal(obj.Data, &doc); err != nil {
		return doc, "", r.block(sh, err)
	}
	if doc.Epoch == "" || doc.Revision == 0 || obj.Version == "" {
		return doc, "", r.block(sh, errors.New("invalid revocation set"))
	}
	return doc, obj.Version, nil
}

func (r *RevocationList) commitBatch(ctx context.Context, sh *revShard, batch []pendingRevocation) error {
	for range 64 {
		start := r.Now()
		doc, version, err := r.readShard(ctx, sh)
		if err != nil {
			return err
		}
		if epoch := r.Epoch(); epoch != "" && epoch != doc.Epoch {
			return r.block(sh, errors.New("unexpected revocation epoch"))
		}
		pruneCRL(&doc, start.UTC())
		for _, item := range batch {
			item.apply(&doc)
		}
		doc.Revision++
		raw, err := json.Marshal(doc)
		if err != nil {
			return err
		}
		ver, err := r.Store.PutIfMatch(ctx, r.shardKey(sh), version, raw)
		if errors.Is(err, ErrConflict) {
			r.conflictCount.Add(1)
			continue
		}
		if err != nil {
			return err
		}
		changed, perr := r.publishShard(sh, doc, ver, start)
		if perr == nil && changed && r.OnChange != nil {
			go r.OnChange()
		}
		return perr
	}
	return errors.New("statecas: CRL group commit exceeded CAS retries")
}

func pruneCRL(doc *crlState, now time.Time) {
	for k, v := range doc.Sessions {
		if !v.ExpiresAt.IsZero() && !v.ExpiresAt.After(now) {
			delete(doc.Sessions, k)
		}
	}
	for k, v := range doc.Users {
		if !v.ExpiresAt.IsZero() && !v.ExpiresAt.After(now) {
			delete(doc.Users, k)
		}
	}
	for k, v := range doc.IDPSessions {
		if !v.ExpiresAt.IsZero() && !v.ExpiresAt.After(now) {
			delete(doc.IDPSessions, k)
		}
	}
	for k, v := range doc.Risk {
		if !v.ExpiresAt.IsZero() && !v.ExpiresAt.After(now) {
			delete(doc.Risk, k)
		}
	}
	// doc.Contained is persistent containment and is intentionally never pruned by time.
}

func (r *RevocationList) block(sh *revShard, err error) error {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	sh.integrityLatched = true
	sh.integrityReason = err.Error()
	return err
}

func (r *RevocationList) readFailure(sh *revShard, err error) error {
	if errors.Is(err, ErrNotFound) {
		return r.block(sh, fmt.Errorf("mandatory revocation set missing: %w", err))
	}
	// Transient transport/storage errors never latch integrity containment;
	// staleness is evaluated dynamically from lastCompletePoll and recovers
	// automatically once a complete poll of all shards succeeds.
	return err
}

func (r *RevocationList) checkedLocked(sh *revShard, start time.Time) {
	if start.After(sh.lastPollStart) {
		sh.lastPollStart = start
	}
	if !r.RequireExplicitClear {
		sh.integrityLatched = false
		sh.integrityReason = ""
	}
}

func (r *RevocationList) publishShard(sh *revShard, doc crlState, version string, start time.Time) (bool, error) {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if sh.initialized {
		if sh.state.Epoch != doc.Epoch || (doc.Revision == sh.state.Revision && version != sh.lastVersion) {
			sh.integrityLatched = true
			sh.integrityReason = "conflicting revocation epoch or revision"
			return false, errors.New(sh.integrityReason)
		}
		if doc.Revision < sh.state.Revision {
			r.staleDiscardCount.Add(1)
			return false, nil
		}
	}
	changed := !sh.initialized || sh.state.Revision != doc.Revision
	sh.state, sh.lastVersion, sh.initialized = doc, version, true
	r.checkedLocked(sh, start)
	return changed, nil
}

func (r *RevocationList) syncShard(ctx context.Context, sh *revShard) (bool, error) {
	start := r.Now()
	ver, _, err := r.Store.Head(ctx, r.shardKey(sh))
	if err != nil {
		return false, r.readFailure(sh, err)
	}
	sh.mu.Lock()
	if sh.initialized && ver != "" && sh.lastVersion == ver {
		r.checkedLocked(sh, start)
		sh.mu.Unlock()
		return false, nil
	}
	sh.mu.Unlock()
	doc, version, err := r.readShard(ctx, sh)
	if err != nil {
		return false, err
	}
	return r.publishShard(sh, doc, version, start)
}

func (r *RevocationList) SyncOnce(ctx context.Context) (bool, error) {
	r.syncCount.Add(1)
	pollStart := r.Now()
	var anyChanged bool
	var expectedEpoch string
	for _, sh := range r.shards {
		changed, err := r.syncShard(ctx, sh)
		if err != nil {
			return anyChanged, err
		}
		sh.mu.RLock()
		ep := sh.state.Epoch
		sh.mu.RUnlock()
		if expectedEpoch == "" {
			expectedEpoch = ep
		} else if ep != expectedEpoch {
			return anyChanged, r.block(sh, errors.New("conflicting epoch across revocation shards"))
		}
		anyChanged = anyChanged || changed
	}
	r.pollMu.Lock()
	if pollStart.After(r.lastCompletePoll) {
		r.lastCompletePoll = pollStart
	}
	r.pollMu.Unlock()
	if anyChanged && r.OnChange != nil {
		go r.OnChange()
	}
	return anyChanged, nil
}

// ClearContainment lifts an operator-cleared integrity fault latch ONLY after a
// complete fresh poll of every shard succeeds. Persistent user blocks set by an
// administrator (Contained) are stored in the CRL document and are never
// cleared by recovery.
func (r *RevocationList) ClearContainment(ctx context.Context) error {
	if _, err := r.SyncOnce(ctx); err != nil {
		return fmt.Errorf("cannot clear containment while CRL poll fails: %w", err)
	}
	for _, sh := range r.shards {
		sh.mu.Lock()
		sh.integrityLatched = false
		sh.integrityReason = ""
		sh.mu.Unlock()
	}
	return nil
}

func (r *RevocationList) Ready() bool {
	return r.CheckReady() == nil
}

// CheckReady returns nil when all revocation shards are initialized, unlatched,
// and within MaxStaleness, or the underlying readiness/containment error.
func (r *RevocationList) CheckReady() error {
	return r.Check("__ready__", "", "", "", time.Time{})
}

func (r *RevocationList) checkShardFreshLocked(sh *revShard, now, completePoll time.Time) error {
	if !sh.initialized {
		return ErrRevocationNotReady
	}
	if sh.integrityLatched {
		return fmt.Errorf("%w: %s", ErrContainmentActive, sh.integrityReason)
	}
	pollRef := completePoll
	if pollRef.IsZero() || sh.lastPollStart.Before(pollRef) {
		pollRef = sh.lastPollStart
	}
	if now.Sub(pollRef) >= r.MaxStaleness {
		return fmt.Errorf("%w: last complete CRL poll %v ago >= max_staleness %v",
			ErrContainmentActive, now.Sub(pollRef).Round(time.Millisecond), r.MaxStaleness)
	}
	return nil
}

// Check enforces cold-start readiness, monotonic MaxStaleness containment
// across all shards, global restore cutoff, persistent user containment,
// expiring risk blocks, and all three revocation classes: session ID, user
// cutoff, and issuer-scoped IdP session cutoff.
func (r *RevocationList) Check(sid, userID, issuer, idpSessionID string, issuedAt time.Time) error {
	return r.check(sid, userID, issuer, idpSessionID, issuedAt, true)
}

// CheckServiceAccount enforces readiness, freshness, integrity latch, per-ID
// revocation, and per-user containment/risk/cutoff for an active service
// account. Service accounts use explicit disable-on-restore + operator enable
// rather than the global user-session restore cutoff.
func (r *RevocationList) CheckServiceAccount(saID, userID string, issuedAt time.Time) error {
	return r.check(saID, userID, "", "", issuedAt, false)
}

func (r *RevocationList) check(sid, userID, issuer, idpSessionID string, issuedAt time.Time, enforceGlobalCutoff bool) error {
	now := r.Now()
	r.pollMu.RLock()
	completePoll := r.lastCompletePoll
	r.pollMu.RUnlock()
	// Check readiness, integrity latch, and freshness across every shard so a
	// stale or missing shard can never be bypassed. Also collect any global
	// restore cutoff (skipped only for the internal "__ready__" liveness probe
	// or explicit service-account checks).
	var globalCutoff *CutoffRevocation
	for _, sh := range r.shards {
		sh.mu.RLock()
		err := r.checkShardFreshLocked(sh, now, completePoll)
		gc := sh.state.GlobalCutoff
		sh.mu.RUnlock()
		if err != nil {
			r.denialCount.Add(1)
			return err
		}
		if gc != nil && (globalCutoff == nil || gc.NotBefore.After(globalCutoff.NotBefore)) {
			cp := *gc
			globalCutoff = &cp
		}
	}

	if enforceGlobalCutoff && sid != "__ready__" && globalCutoff != nil && (globalCutoff.ExpiresAt.IsZero() || globalCutoff.ExpiresAt.After(now)) {
		if issuedAt.IsZero() || !issuedAt.After(globalCutoff.NotBefore) {
			r.denialCount.Add(1)
			return fmt.Errorf("%w: global cutoff (%s)", ErrSessionRevoked, globalCutoff.Reason)
		}
	}

	if sid != "" {
		sh := r.shardFor("sid:" + sid)
		sh.mu.RLock()
		re, ok := sh.state.Sessions[sid]
		sh.mu.RUnlock()
		if ok && (re.ExpiresAt.IsZero() || re.ExpiresAt.After(now)) {
			r.denialCount.Add(1)
			return fmt.Errorf("%w: session %s (%s)", ErrSessionRevoked, sid, re.Reason)
		}
	}
	if userID != "" {
		sh := r.shardFor("user:" + userID)
		sh.mu.RLock()
		ce, contained := sh.state.Contained[userID]
		rk, risky := sh.state.Risk[userID]
		uc, cutoff := sh.state.Users[userID]
		sh.mu.RUnlock()
		if contained {
			r.denialCount.Add(1)
			return fmt.Errorf("%w: user %s contained (%s)", ErrSessionRevoked, userID, ce.Reason)
		}
		if risky && rk.ExpiresAt.After(now) {
			r.denialCount.Add(1)
			return fmt.Errorf("%w: user %s risk (%s)", ErrSessionRevoked, userID, rk.Reason)
		}
		if cutoff && (uc.ExpiresAt.IsZero() || uc.ExpiresAt.After(now)) {
			if issuedAt.IsZero() || !issuedAt.After(uc.NotBefore) {
				r.denialCount.Add(1)
				return fmt.Errorf("%w: user %s cutoff (%s)", ErrSessionRevoked, userID, uc.Reason)
			}
		}
	}
	if idpSessionID != "" {
		k := idpSessionKey(issuer, idpSessionID)
		sh := r.shardFor("idp:" + k)
		sh.mu.RLock()
		ic, ok := sh.state.IDPSessions[k]
		sh.mu.RUnlock()
		if ok && (ic.ExpiresAt.IsZero() || ic.ExpiresAt.After(now)) {
			if issuedAt.IsZero() || !issuedAt.After(ic.NotBefore) {
				r.denialCount.Add(1)
				return fmt.Errorf("%w: idp_session %s/%s cutoff (%s)", ErrSessionRevoked, issuer, idpSessionID, ic.Reason)
			}
		}
	}
	return nil
}

// Status returns non-secret operational state for `pomerium inspect -o json`.
func (r *RevocationList) Status() RevocationStatus {
	now := r.Now()
	st := RevocationStatus{
		Shards:            len(r.shards),
		Initialized:       true,
		SyncCount:         r.syncCount.Load(),
		ConflictCount:     r.conflictCount.Load(),
		StaleDiscardCount: r.staleDiscardCount.Load(),
		DenialCount:       r.denialCount.Load(),
	}
	r.pollMu.RLock()
	completePoll := r.lastCompletePoll
	r.pollMu.RUnlock()
	oldestPoll := completePoll
	for _, sh := range r.shards {
		sh.mu.RLock()
		if !sh.initialized {
			st.Initialized = false
		}
		if st.Epoch == "" {
			st.Epoch = sh.state.Epoch
		}
		st.Revision += sh.state.Revision
		if sh.initialized && (oldestPoll.IsZero() || sh.lastPollStart.Before(oldestPoll)) {
			oldestPoll = sh.lastPollStart
		}
		if sh.integrityLatched {
			st.ContainmentLatched = true
			if st.ContainmentReason == "" {
				st.ContainmentReason = sh.integrityReason
			}
		}
		sh.mu.RUnlock()
	}
	if !oldestPoll.IsZero() {
		st.LastPollAge = now.Sub(oldestPoll)
		st.ValidUntil = oldestPoll.Add(r.MaxStaleness).UTC()
		if st.LastPollAge >= r.MaxStaleness {
			st.Stale = true
			st.StaleReason = fmt.Sprintf("last complete CRL poll %v ago >= max_staleness %v",
				st.LastPollAge.Round(time.Millisecond), r.MaxStaleness)
		}
	}
	return st
}

func (r *RevocationList) EnforcementBound() time.Duration {
	return r.SyncInterval + r.MaxStaleness
}

// StartBackgroundSync runs SyncOnce on SyncInterval until ctx is canceled.
// It performs an immediate initial sync before entering the ticker loop and
// returns a channel that closes when the goroutine exits.
func (r *RevocationList) StartBackgroundSync(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	interval := r.SyncInterval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	pollTimeout := min(max(r.MaxStaleness/2, 2*time.Second), 15*time.Second)
	syncTick := func() {
		pctx, cancel := context.WithTimeout(ctx, pollTimeout)
		defer cancel()
		_, _ = r.SyncOnce(pctx)
	}
	go func() {
		defer close(done)
		syncTick()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				syncTick()
			}
		}
	}()
	return done
}
