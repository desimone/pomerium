package statecas

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// ConformanceReport captures the sequential S1-S11 + concurrent C1/C2 CAS
// conformance matrix run directly against a Store.
type ConformanceReport struct {
	Sequential            map[string]bool
	Rounds                int
	WritersPerRound       int
	CreateRoundsPassed    int
	CreateMaxWinners      int
	CreateBodyMismatches  int
	CASRoundsPassed       int
	CASMaxWinners         int
	CASBodyMismatches     int
	DeleteRecreateABASafe bool
	Passed                bool
	Failures              []string
}

// RunPreflight executes a 2-round startup capability check verifying
// sequential conditional semantics (S1-S11), concurrent C1/C2 mutual exclusion,
// and delete-recreate ABA safety, rejecting non-compliant buckets at boot.
func RunPreflight(ctx context.Context, store Store, prefix string, concurrency int) (*ConformanceReport, error) {
	rep, err := RunConformanceSuite(ctx, store, prefix, concurrency, 2)
	if err != nil {
		return rep, fmt.Errorf("statecas: preflight failed: %w", err)
	}
	return rep, nil
}

func newUniqueVersion() string {
	return "v-" + randomHex(16)
}

// retryRateLimited retries a single conditional mutation only when the store
// explicitly returns ErrRateLimited (0ms overhead on unthrottled stores),
// waiting at least 1.1s so retries clear GCS/R2's 1-write/sec per-key window.
func retryRateLimited[T any](ctx context.Context, fn func() (T, error)) (T, error) {
	delays := [...]time.Duration{1100 * time.Millisecond, 2200 * time.Millisecond}
	var zero T
	for attempt := 0; ; attempt++ {
		v, err := fn()
		if !errors.Is(err, ErrRateLimited) || attempt >= len(delays) {
			return v, err
		}
		timer := time.NewTimer(delays[attempt])
		select {
		case <-ctx.Done():
			timer.Stop()
			return zero, ctx.Err()
		case <-timer.C:
		}
	}
}

// RunConformanceSuite checks conditional mutations, version reuse and
// concurrent create and update races against the same store used at runtime.
//
// When the store reports a per-key MinMutationInterval (e.g. GCS/R2 1 write/s),
// mutations and cleanup deletes on the same key are explicitly paced past that
// interval while interleaving distinct keys so startup stays under the quota
// with zero 429s and 0ms extra wait on unthrottled local stores.
func RunConformanceSuite(ctx context.Context, store Store, prefix string, writers, rounds int) (*ConformanceReport, error) {
	writers = max(2, writers)
	if rounds < 1 {
		rounds = 1
	}
	rep := &ConformanceReport{
		Sequential:      map[string]bool{},
		Rounds:          rounds,
		WritersPerRound: writers,
	}
	fail := func(name, msg string) {
		rep.Sequential[name] = false
		rep.Failures = append(rep.Failures, fmt.Sprintf("%s: %s", name, msg))
	}
	pass := func(name string) {
		rep.Sequential[name] = true
	}

	var minGap time.Duration
	if p, ok := store.(interface{ MinMutationInterval() time.Duration }); ok {
		minGap = p.MinMutationInterval()
	}
	mutatedAt := map[string]time.Time{}
	pace := func(key string) {
		if minGap <= 0 {
			return
		}
		if prev, ok := mutatedAt[key]; ok {
			if wait := minGap - time.Since(prev); wait > 0 {
				timer := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					timer.Stop()
				case <-timer.C:
				}
			}
		}
	}
	recordMut := func(key string) {
		mutatedAt[key] = time.Now()
	}

	base := fmt.Sprintf("%s/conf-%s", prefix, randomHex(6))
	kCas := base + "/cas"
	kDel := base + "/del"
	kMissing := base + "/missing"
	c1Keys := make([]string, rounds)
	c2Keys := make([]string, rounds)
	c2InitVers := make([]string, rounds)

	// Best-effort cleanup of the random namespace allocated for this run,
	// paced per key so cleanup deletes never trigger 429s on real GCS/R2.
	cleanup := func(key string) {
		if version, _, err := store.Head(ctx, key); err == nil {
			pace(key)
			if derr := store.DeleteIfMatch(ctx, key, version); derr == nil {
				recordMut(key)
			}
		}
	}
	defer func() {
		// Clean up in oldest-mutated order first so waits overlap naturally.
		for _, rk := range c1Keys {
			if rk != "" {
				cleanup(rk)
			}
		}
		cleanup(kCas)
		cleanup(kMissing)
		for _, rk := range c2Keys {
			if rk != "" {
				cleanup(rk)
			}
		}
		cleanup(kDel)
	}()

	// Phase 1: create brand-new objects (1 write per distinct key, 0 waits).
	// S1/S5: PutIfNoneMatch on new key.
	b1 := []byte("v1-body-" + randomHex(4))
	v1, err := store.PutIfNoneMatch(ctx, kCas, b1)
	if err != nil || v1 == "" {
		fail("S1_create_new", fmt.Sprintf("err=%v ver=%q", err, v1))
		return rep, errors.New(rep.Failures[len(rep.Failures)-1])
	}
	recordMut(kCas)
	pass("S1_create_new")

	// Pre-seed kDel and all c2 keys now so they age while S6 and C1 run.
	d1 := []byte("del-init-" + randomHex(4))
	delV1, err := store.PutIfNoneMatch(ctx, kDel, d1)
	if err != nil || delV1 == "" {
		fail("S11_delete_if_match", fmt.Sprintf("seed del key failed: err=%v ver=%q", err, delV1))
		return rep, errors.New(rep.Failures[len(rep.Failures)-1])
	}
	recordMut(kDel)
	for r := range rounds {
		rk := fmt.Sprintf("%s/c2-%02d", base, r)
		c2Keys[r] = rk
		initVer, serr := store.PutIfNoneMatch(ctx, rk, []byte("init-"+randomHex(4)))
		if serr != nil {
			rep.Failures = append(rep.Failures, fmt.Sprintf("C2 round %d seed failed: %v", r, serr))
			continue
		}
		recordMut(rk)
		c2InitVers[r] = initVer
	}

	// S6: PutIfMatch on missing key must fail and NOT create key (distinct key).
	if _, err := store.PutIfMatch(ctx, kMissing, v1, []byte("ghost")); !errors.Is(err, ErrConflict) && !errors.Is(err, ErrNotFound) {
		fail("S6_cas_missing", fmt.Sprintf("want ErrConflict/ErrNotFound, got %v", err))
	} else if _, gerr := store.Get(ctx, kMissing); !errors.Is(gerr, ErrNotFound) {
		fail("S6_cas_missing", fmt.Sprintf("ghost key created (get err=%v)", gerr))
	} else {
		pass("S6_cas_missing")
	}

	// C1: Concurrent PutIfNoneMatch race on brand-new keys with winner-body verification.
	raceCtx := withNoRateLimitRetry(ctx)
	for r := range rounds {
		rk := fmt.Sprintf("%s/c1-%02d", base, r)
		c1Keys[r] = rk
		winners, _, winnerBody, unexpectedErr := runVerifiedRace(writers, func(id int) ([]byte, error) {
			body := []byte(fmt.Sprintf("c1-r%d-w%d-%s", r, id, randomHex(4)))
			_, err := store.PutIfNoneMatch(raceCtx, rk, body)
			return body, err
		})
		if winners > 0 {
			recordMut(rk)
		}
		if winners > rep.CreateMaxWinners {
			rep.CreateMaxWinners = winners
		}
		if unexpectedErr != nil {
			rep.Failures = append(rep.Failures, fmt.Sprintf("C1 round %d unexpected err: %v", r, unexpectedErr))
		} else if winners != 1 {
			rep.Failures = append(rep.Failures, fmt.Sprintf("C1 round %d had %d winners (want 1)", r, winners))
		} else {
			obj, gerr := store.Get(ctx, rk)
			if gerr != nil || !bytes.Equal(obj.Data, winnerBody) {
				rep.CreateBodyMismatches++
				rep.Failures = append(rep.Failures, fmt.Sprintf("C1 round %d final body mismatch (err=%v)", r, gerr))
			} else {
				rep.CreateRoundsPassed++
			}
		}
	}

	// Phase 2: aged-key operations (every key explicitly paced >= minGap past Phase 1).
	// S4: PutIfNoneMatch on existing key must fail; body stays b1.
	pace(kCas)
	if _, err := retryRateLimited(ctx, func() (string, error) {
		return store.PutIfNoneMatch(ctx, kCas, []byte("v4-dup"))
	}); !errors.Is(err, ErrConflict) {
		fail("S4_create_existing", fmt.Sprintf("want ErrConflict, got %v", err))
	} else if obj, gerr := store.Get(ctx, kCas); gerr != nil || !bytes.Equal(obj.Data, b1) {
		fail("S4_create_existing", "body mutated after existing create")
	} else {
		pass("S4_create_existing")
	}

	// S2: PutIfMatch with current version.
	b2 := []byte("v2-body-" + randomHex(4))
	pace(kCas)
	v2, err := retryRateLimited(ctx, func() (string, error) {
		return store.PutIfMatch(ctx, kCas, v1, b2)
	})
	if err != nil || v2 == "" || v2 == v1 {
		fail("S2_cas_current", fmt.Sprintf("v1=%q v2=%q err=%v", v1, v2, err))
	} else {
		recordMut(kCas)
		if obj, gerr := store.Get(ctx, kCas); gerr != nil || !bytes.Equal(obj.Data, b2) {
			fail("S2_cas_current", fmt.Sprintf("body mismatch err=%v", gerr))
		} else {
			pass("S2_cas_current")
		}
	}

	// S11: A stale delete must preserve the object. Only the current version
	// may delete it. Use v1 (real server-issued version from kCas) as the stale
	// version so providers validate the mismatch server-side.
	pace(kDel)
	if _, err := retryRateLimited(ctx, func() (struct{}, error) {
		return struct{}{}, store.DeleteIfMatch(ctx, kDel, v1)
	}); !errors.Is(err, ErrConflict) {
		fail("S11_delete_if_match", fmt.Sprintf("stale delete want ErrConflict, got %v", err))
	} else if obj, err := store.Get(ctx, kDel); err != nil || !bytes.Equal(obj.Data, d1) {
		fail("S11_delete_if_match", fmt.Sprintf("stale delete changed object: %v", err))
	} else if _, err := retryRateLimited(ctx, func() (struct{}, error) {
		return struct{}{}, store.DeleteIfMatch(ctx, kDel, delV1)
	}); err != nil {
		fail("S11_delete_if_match", fmt.Sprintf("current delete failed: %v", err))
	} else {
		recordMut(kDel)
		if _, err := store.Get(ctx, kDel); !errors.Is(err, ErrNotFound) {
			fail("S11_delete_if_match", fmt.Sprintf("get after delete: %v", err))
		} else {
			pass("S11_delete_if_match")
		}
	}

	// C2: Concurrent PutIfMatch race on pre-seeded keys, paced >= minGap past seeding.
	for r := range rounds {
		rk := c2Keys[r]
		initVer := c2InitVers[r]
		if initVer == "" {
			continue
		}
		pace(rk)
		var (
			winners       int
			rateLimited   int
			winnerBody    []byte
			unexpectedErr error
		)
		delays := [...]time.Duration{1100 * time.Millisecond, 2200 * time.Millisecond}
		for attempt := 0; ; attempt++ {
			winners, rateLimited, winnerBody, unexpectedErr = runVerifiedRace(writers, func(id int) ([]byte, error) {
				body := []byte(fmt.Sprintf("c2-r%d-a%d-w%d-%s", r, attempt, id, randomHex(4)))
				_, err := store.PutIfMatch(raceCtx, rk, initVer, body)
				return body, err
			})
			if winners > 0 {
				recordMut(rk)
			}
			if unexpectedErr != nil || winners > 0 || rateLimited == 0 || attempt >= len(delays) {
				break
			}
			timer := time.NewTimer(delays[attempt])
			select {
			case <-ctx.Done():
				timer.Stop()
				unexpectedErr = ctx.Err()
			case <-timer.C:
			}
			if unexpectedErr != nil {
				break
			}
		}
		if winners > rep.CASMaxWinners {
			rep.CASMaxWinners = winners
		}
		if unexpectedErr != nil {
			rep.Failures = append(rep.Failures, fmt.Sprintf("C2 round %d unexpected err: %v", r, unexpectedErr))
		} else if winners != 1 {
			rep.Failures = append(rep.Failures, fmt.Sprintf("C2 round %d had %d winners (want 1)", r, winners))
		} else {
			obj, gerr := store.Get(ctx, rk)
			if gerr != nil || !bytes.Equal(obj.Data, winnerBody) {
				rep.CASBodyMismatches++
				rep.Failures = append(rep.Failures, fmt.Sprintf("C2 round %d final body mismatch (err=%v)", r, gerr))
			} else {
				rep.CASRoundsPassed++
			}
		}
	}

	// Phase 3: post-update checks and delete-recreate ABA protection (paced per key).
	// S3: PutIfMatch with stale version must fail; body stays b2.
	pace(kCas)
	if _, err := retryRateLimited(ctx, func() (string, error) {
		return store.PutIfMatch(ctx, kCas, v1, []byte("v3-stale"))
	}); !errors.Is(err, ErrConflict) {
		fail("S3_cas_stale", fmt.Sprintf("want ErrConflict, got %v", err))
	} else if obj, gerr := store.Get(ctx, kCas); gerr != nil || !bytes.Equal(obj.Data, b2) {
		fail("S3_cas_stale", "body mutated after stale CAS")
	} else {
		pass("S3_cas_stale")
	}

	// S7: PutIfMatch with deleted version must fail and NOT recreate key.
	pace(kDel)
	if _, err := retryRateLimited(ctx, func() (string, error) {
		return store.PutIfMatch(ctx, kDel, delV1, []byte("resurrect"))
	}); !errors.Is(err, ErrConflict) && !errors.Is(err, ErrNotFound) {
		fail("S7_cas_deleted", fmt.Sprintf("want ErrConflict/ErrNotFound, got %v", err))
	} else if _, err := store.Get(ctx, kDel); !errors.Is(err, ErrNotFound) {
		fail("S7_cas_deleted", fmt.Sprintf("deleted key recreated: %v", err))
	} else {
		pass("S7_cas_deleted")
	}

	// S9/S10: Recreate kDel and verify version non-reuse + ABA protection.
	pace(kDel)
	v9, err := retryRateLimited(ctx, func() (string, error) {
		return store.PutIfNoneMatch(ctx, kDel, []byte("recreated-"+randomHex(4)))
	})
	if err != nil || v9 == "" {
		fail("S9_create_deleted", fmt.Sprintf("err=%v ver=%q", err, v9))
	} else {
		recordMut(kDel)
		pass("S9_create_deleted")
		if v9 == delV1 {
			fail("S10_delete_recreate_aba", "version reused after delete")
		} else {
			pace(kDel)
			if _, err := retryRateLimited(ctx, func() (string, error) {
				return store.PutIfMatch(ctx, kDel, delV1, []byte("stale-aba-overwrite"))
			}); !errors.Is(err, ErrConflict) {
				fail("S10_delete_recreate_aba", fmt.Sprintf("stale write want ErrConflict, got %v", err))
			} else {
				rep.DeleteRecreateABASafe = true
				pass("S10_delete_recreate_aba")
			}
		}
	}

	rep.Passed = len(rep.Failures) == 0
	if !rep.Passed {
		return rep, fmt.Errorf("conformance failed (%d failures): %s", len(rep.Failures), rep.Failures[0])
	}
	return rep, nil
}

func runVerifiedRace(n int, fn func(id int) ([]byte, error)) (winners int, rateLimited int, winnerBody []byte, unexpected error) {
	start := make(chan struct{})
	var ready, done sync.WaitGroup
	ready.Add(n)

	var mu sync.Mutex
	for i := range n {
		done.Go(func() {
			ready.Done()
			<-start
			body, err := fn(i)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				winners++
				if winners == 1 {
					winnerBody = body
				}
			case errors.Is(err, ErrRateLimited):
				rateLimited++
			case !errors.Is(err, ErrConflict) && unexpected == nil:
				unexpected = err
			}
		})
	}
	ready.Wait()
	close(start)
	done.Wait()
	return winners, rateLimited, winnerBody, unexpected
}
