package apitoken

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// kdex-tech/host-manager#261 (T2d review I1-I3): the background compaction
// of a revoke-all recovers a panic, runs at most once per subject at a time
// (a revoke-all arriving meanwhile reruns it once, with the newest cutoff),
// runs for at most maxConcurrentCompactions subjects at a time, and rewrites
// the counter on its own deadline, after the entry phase's.

// faultCache wraps the revocation store with faults: entry runs before every
// Update of a per-key entry (isEntryKey) and may fail or panic it; get runs
// before every Get. Every Update honours its ctx, as Valkey would.
type faultCache struct {
	cache.Cache
	entry func(ctx context.Context, key string) error
	get   func(key string)
}

func (c *faultCache) Update(ctx context.Context, key string, fn cache.UpdateFunc, opts ...cache.SetOption) (bool, error) {
	if c.entry != nil && isEntryKey(key) {
		if err := c.entry(ctx, key); err != nil {
			return false, err
		}
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return c.Cache.Update(ctx, key, fn, opts...)
}

func (c *faultCache) Get(ctx context.Context, key string) (string, bool, bool, error) {
	if c.get != nil {
		c.get(key)
	}
	return c.Cache.Get(ctx, key)
}

// faultStore is a memory TokenManager holding n revocations of alice, past
// their skew margin, with its store wrapped in fc.
func faultStore(t *testing.T, fc *faultCache, n int) *TokenManager {
	t.Helper()
	tm := capBackends["memory"](t)
	fillRevocations(t, tm, "alice", n)
	tm.now = func() time.Time { return time.Now().Add(revocationSkewMargin + time.Second) }
	fc.Cache = tm.revocationCache
	tm.revocationCache = fc
	return tm
}

func aliceJTI(i int) string { return GenerateJTI(capAud, "alice", capAct(i)) }

// requireOnlyFirstKept asserts that every entry of alice but the first
// (index 0) is compacted, and that the first is still recorded and counted.
func requireOnlyFirstKept(t *testing.T, tm *TokenManager, n int) {
	t.Helper()
	time.Sleep(5 * time.Millisecond) // the 1 ms ttl of an expired entry
	assert.True(t, entryFound(t, tm, aliceJTI(0)), "the failed entry is kept")
	for i := 1; i < n; i++ {
		assert.False(t, entryFound(t, tm, aliceJTI(i)), "entry %d is compacted", i)
	}
	requireCount(t, tm, "alice", 1)
}

// A cache Update that panics in one worker is that entry's failure: the other
// entries still compact, the counter keeps the failed pair, and the process
// lives.
func TestCompaction_APanickingWorkerIsThatEntrysFailure(t *testing.T) {
	const n = 16
	fc := &faultCache{entry: func(_ context.Context, key string) error {
		if key == aliceJTI(0) {
			panic("a bad store value")
		}
		return nil
	}}
	tm := faultStore(t, fc, n)

	require.NoError(t, tm.RevokeSubject(t.Context(), "alice", 0))
	tm.WaitForCompactions()
	requireOnlyFirstKept(t, tm, n)
}

// A panic outside every worker (here the counter's first read) ends that
// compaction, logged; the process lives and the subject is free for the next
// revoke-all, which compacts.
func TestCompaction_APanicInTheCompactionGoroutineIsRecovered(t *testing.T) {
	const n = 4
	var panicked atomic.Bool
	fc := &faultCache{get: func(key string) {
		if key == revocationCountKey("alice") && panicked.CompareAndSwap(false, true) {
			panic("a nil store")
		}
	}}
	tm := faultStore(t, fc, n)

	require.NoError(t, tm.RevokeSubject(t.Context(), "alice", 0))
	tm.WaitForCompactions()
	require.True(t, panicked.Load(), "the compaction panicked")
	requireCount(t, tm, "alice", n)

	require.NoError(t, tm.RevokeSubject(t.Context(), "alice", 0))
	tm.WaitForCompactions()
	time.Sleep(5 * time.Millisecond)
	requireCount(t, tm, "alice", 0)
}

// A panicking compaction frees its concurrency slot: more subjects than
// maxConcurrentCompactions compact with a panic, and a subject after them
// still compacts, rather than waiting forever on a slot a panic leaked.
func TestCompaction_APanicFreesItsSlot(t *testing.T) {
	panicking := map[string]bool{}
	for i := range maxConcurrentCompactions + 1 {
		panicking[revocationCountKey(fmt.Sprintf("user-%d", i))] = true
	}
	var panics atomic.Int32
	fc := &faultCache{get: func(key string) {
		if panicking[key] {
			panics.Add(1)
			panic("a nil store")
		}
	}}
	tm := capBackends["memory"](t)
	last := fmt.Sprintf("user-%d", maxConcurrentCompactions+1)
	fillRevocations(t, tm, last, 1)
	tm.now = func() time.Time { return time.Now().Add(revocationSkewMargin + time.Second) }
	fc.Cache = tm.revocationCache
	tm.revocationCache = fc

	for i := range maxConcurrentCompactions + 1 {
		require.NoError(t, tm.RevokeSubject(t.Context(), fmt.Sprintf("user-%d", i), 0))
	}
	waitForCompactions(t, tm)
	require.Equal(t, int32(maxConcurrentCompactions+1), panics.Load(), "every one of them panicked")

	require.NoError(t, tm.RevokeSubject(t.Context(), last, 0))
	waitForCompactions(t, tm)
	time.Sleep(5 * time.Millisecond)
	requireCount(t, tm, last, 0)
}

// waitForCompactions is WaitForCompactions that fails the test, rather than
// hang it, when a compaction never ends.
func waitForCompactions(t *testing.T, tm *TokenManager) {
	t.Helper()
	done := make(chan struct{})
	go func() { tm.WaitForCompactions(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a compaction never ended: a slot leaked")
	}
}

// A failed entry Update leaves the other entries compacted, and the counter
// keeps the failed pair.
func TestCompaction_APartialFailureKeepsTheFailedPairs(t *testing.T) {
	const n = 16
	fc := &faultCache{entry: func(_ context.Context, key string) error {
		if key == aliceJTI(0) {
			return errors.New("the store refused this entry")
		}
		return nil
	}}
	tm := faultStore(t, fc, n)

	require.NoError(t, tm.RevokeSubject(t.Context(), "alice", 0))
	tm.WaitForCompactions()
	requireOnlyFirstKept(t, tm, n)
}

// The entry phase runs out of time with some entries still stuck: the
// counter rewrite runs anyway, on its own deadline, and drops the pairs whose
// entries did expire, and only those. Fewer entries are stuck than
// compactionConcurrency, so the rest all get a worker before the deadline.
func TestCompaction_TheCounterRewriteOutlivesAnEntryPhaseTimeout(t *testing.T) {
	const n = 16
	stuck := map[string]bool{}
	for i := 0; i < n; i += 4 {
		stuck[aliceJTI(i)] = true
	}
	require.Less(t, len(stuck), compactionConcurrency)
	fc := &faultCache{entry: func(ctx context.Context, key string) error {
		if stuck[key] {
			<-ctx.Done() // a store that never answers this entry
			return ctx.Err()
		}
		return nil
	}}
	tm := faultStore(t, fc, n)
	tm.compactionEntryTimeout = 200 * time.Millisecond

	require.NoError(t, tm.RevokeSubject(t.Context(), "alice", 0))
	tm.WaitForCompactions()
	time.Sleep(5 * time.Millisecond)

	for i := range n {
		assert.Equal(t, stuck[aliceJTI(i)], entryFound(t, tm, aliceJTI(i)), "entry %d", i)
	}
	requireCount(t, tm, "alice", len(stuck))
}

// runCounter is a compactionRun seam: it counts the compaction runs and the
// most in flight at once, records each run's subject and cutoff, signals
// entered as each starts, and holds each until gate closes.
type runCounter struct {
	gate    chan struct{}
	entered chan string

	runs     atomic.Int32
	inFlight atomic.Int32
	maxSeen  atomic.Int32

	mu      sync.Mutex
	cutoffs []time.Time
}

func newRunCounter() *runCounter {
	return &runCounter{gate: make(chan struct{}), entered: make(chan string, 64)}
}

func (r *runCounter) run(sub string, cutoff time.Time) func() {
	r.runs.Add(1)
	n := r.inFlight.Add(1)
	for {
		seen := r.maxSeen.Load()
		if n <= seen || r.maxSeen.CompareAndSwap(seen, n) {
			break
		}
	}
	r.mu.Lock()
	r.cutoffs = append(r.cutoffs, cutoff)
	r.mu.Unlock()
	r.entered <- sub
	<-r.gate
	return func() { r.inFlight.Add(-1) }
}

// revokeAllReturns runs RevokeSubject for each subject concurrently and
// fails the test unless every one answers while the compactions are held.
func revokeAllReturns(t *testing.T, tm *TokenManager, subs ...string) {
	t.Helper()
	var wg sync.WaitGroup
	errs := make(chan error, len(subs))
	for _, sub := range subs {
		wg.Go(func() { errs <- tm.RevokeSubject(t.Context(), sub, 0) })
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a revoke-all waited on a compaction")
	}
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
}

// Five concurrent revoke-alls for one subject: one compaction in flight, and
// one rerun after it with the newest cutoff, not five runs.
func TestCompaction_OnePerSubjectWithOneRerun(t *testing.T) {
	const n = 4
	tm := faultStore(t, &faultCache{}, n)
	rc := newRunCounter()
	tm.compactionRun = rc.run

	revokeAllReturns(t, tm, "alice", "alice", "alice", "alice", "alice")
	<-rc.entered
	close(rc.gate)
	tm.WaitForCompactions()

	assert.Equal(t, int32(1), rc.maxSeen.Load(), "at most one compaction of the subject in flight")
	assert.Equal(t, int32(2), rc.runs.Load(), "the first run, and one rerun")
	stored, found, _, err := tm.revocationCache.Get(t.Context(), subjectRevocationKey("alice"))
	require.NoError(t, err)
	require.True(t, found)
	newest, err := time.Parse(time.RFC3339Nano, stored)
	require.NoError(t, err)
	rc.mu.Lock()
	last := rc.cutoffs[len(rc.cutoffs)-1]
	rc.mu.Unlock()
	assert.True(t, newest.Equal(last), "the rerun takes the newest cutoff: %v, want %v", last, newest)
	time.Sleep(5 * time.Millisecond)
	requireCount(t, tm, "alice", 0)
}

// Revoke-alls for more subjects than maxConcurrentCompactions: every one
// answers at once, at most maxConcurrentCompactions compact at a time, and
// the rest take their turn.
func TestCompaction_AtMostFourSubjectsAtOnce(t *testing.T) {
	tm := capBackends["memory"](t)
	subs := make([]string, maxConcurrentCompactions+2)
	for i := range subs {
		subs[i] = fmt.Sprintf("user-%d", i)
		fillRevocations(t, tm, subs[i], 1)
	}
	tm.now = func() time.Time { return time.Now().Add(revocationSkewMargin + time.Second) }
	rc := newRunCounter()
	tm.compactionRun = rc.run

	revokeAllReturns(t, tm, subs...)
	for range maxConcurrentCompactions {
		<-rc.entered
	}
	select {
	case sub := <-rc.entered:
		t.Errorf("%s compacts past the bound", sub)
	case <-time.After(200 * time.Millisecond):
	}
	close(rc.gate)
	tm.WaitForCompactions()

	assert.Equal(t, int32(maxConcurrentCompactions), rc.maxSeen.Load())
	assert.Equal(t, int32(len(subs)), rc.runs.Load(), "every subject compacts in turn")
	time.Sleep(5 * time.Millisecond)
	for _, sub := range subs {
		requireCount(t, tm, sub, 0)
	}
}
