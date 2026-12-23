package apitoken

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// kdex-tech/host-manager#261 (T2b review I3): a revoke-all answers once the
// subject-wide key is written. Compaction runs after it, in the background,
// on a context detached from the request, with at most
// compactionConcurrency per-key Updates in flight.

// entryGateCache wraps the revocation store and watches the Updates of
// per-key entries (keys that are neither a subject key nor a counter):
// each one waits for gate (when set), honours its ctx as Valkey would, and
// is counted while in flight.
type entryGateCache struct {
	cache.Cache
	gate    chan struct{}
	entered chan struct{}
	once    sync.Once
	delay   time.Duration

	inFlight atomic.Int32
	maxSeen  atomic.Int32
}

func isEntryKey(key string) bool {
	return !strings.HasPrefix(key, subjectRevocationPrefix) && !strings.HasPrefix(key, revocationCountPrefix)
}

func (c *entryGateCache) Update(ctx context.Context, key string, fn cache.UpdateFunc, opts ...cache.SetOption) (bool, error) {
	if !isEntryKey(key) {
		return c.Cache.Update(ctx, key, fn, opts...)
	}
	n := c.inFlight.Add(1)
	defer c.inFlight.Add(-1)
	for {
		seen := c.maxSeen.Load()
		if n <= seen || c.maxSeen.CompareAndSwap(seen, n) {
			break
		}
	}
	if c.entered != nil {
		c.once.Do(func() { close(c.entered) })
	}
	if c.gate != nil {
		<-c.gate
	}
	time.Sleep(c.delay)
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return c.Cache.Update(ctx, key, fn, opts...)
}

// gatedStore is a memory TokenManager holding RevocationCap revocations of
// alice, past their skew margin, with its store wrapped in an
// entryGateCache.
func gatedStore(t *testing.T, gc *entryGateCache) *TokenManager {
	t.Helper()
	tm := capBackends["memory"](t)
	fillRevocations(t, tm, "alice", RevocationCap)
	tm.now = func() time.Time { return time.Now().Add(revocationSkewMargin + time.Second) }
	gc.Cache = tm.revocationCache
	tm.revocationCache = gc
	return tm
}

func requireCompacted(t *testing.T, tm *TokenManager) {
	t.Helper()
	time.Sleep(5 * time.Millisecond) // the 1 ms ttl of an expired entry
	requireCount(t, tm, "alice", 0)
	for i := range RevocationCap {
		require.False(t, entryFound(t, tm, GenerateJTI(capAud, "alice", capAct(i))), "entry %d is compacted", i)
	}
}

func TestRevokeSubject_ReturnsBeforeCompactionFinishes(t *testing.T) {
	gc := &entryGateCache{gate: make(chan struct{}), entered: make(chan struct{})}
	tm := gatedStore(t, gc)

	done := make(chan error, 1)
	go func() { done <- tm.RevokeSubject(t.Context(), "alice", 0) }()

	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		close(gc.gate)
		t.Fatal("RevokeSubject waited on the compaction")
	}
	revoked, err := tm.SubjectRevokedSince(t.Context(), "alice", time.Now().Add(-time.Minute))
	require.NoError(t, err)
	assert.True(t, revoked, "the subject-wide key is written before the answer")

	<-gc.entered
	requireCount(t, tm, "alice", RevocationCap)
	close(gc.gate)
	tm.WaitForCompactions()
	requireCompacted(t, tm)
}

func TestRevokeSubject_CompactionOutlivesTheRequestContext(t *testing.T) {
	gc := &entryGateCache{gate: make(chan struct{}), entered: make(chan struct{})}
	tm := gatedStore(t, gc)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- tm.RevokeSubject(ctx, "alice", 0) }()

	<-gc.entered
	cancel() // the client hangs up mid-compaction
	close(gc.gate)
	require.NoError(t, <-done)
	tm.WaitForCompactions()
	requireCompacted(t, tm)
}

func TestRevokeSubject_BoundsTheUpdatesInFlight(t *testing.T) {
	gc := &entryGateCache{delay: 2 * time.Millisecond}
	tm := gatedStore(t, gc)

	require.NoError(t, tm.RevokeSubject(t.Context(), "alice", 0))
	tm.WaitForCompactions()

	assert.LessOrEqual(t, gc.maxSeen.Load(), int32(compactionConcurrency), "at most compactionConcurrency Updates in flight")
	assert.Greater(t, gc.maxSeen.Load(), int32(1), "the Updates run concurrently")
	requireCompacted(t, tm)
}
