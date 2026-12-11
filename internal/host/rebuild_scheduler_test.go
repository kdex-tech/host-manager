package host

import (
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/kdex-tech/host-manager/internal/page"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// fakeRebuildClock is a manual clock: AfterFunc callbacks run synchronously
// inside Advance, in deadline order, so a test sees each rebuild happen at an
// exact instant.
type fakeRebuildClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeRebuildTimer
}

type fakeRebuildTimer struct {
	at      time.Time
	f       func()
	stopped bool
}

func (t *fakeRebuildTimer) Stop() bool {
	was := !t.stopped
	t.stopped = true
	return was
}

func newFakeRebuildClock() *fakeRebuildClock {
	return &fakeRebuildClock{now: time.Unix(1_000, 0)}
}

func (c *fakeRebuildClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeRebuildClock) AfterFunc(d time.Duration, f func()) rebuildTimer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeRebuildTimer{at: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	return t
}

// Advance moves the clock forward by d, firing every timer that comes due on
// the way at its own deadline.
func (c *fakeRebuildClock) Advance(d time.Duration) {
	c.mu.Lock()
	end := c.now.Add(d)
	c.mu.Unlock()
	for {
		c.mu.Lock()
		sort.SliceStable(c.timers, func(i, j int) bool { return c.timers[i].at.Before(c.timers[j].at) })
		var due *fakeRebuildTimer
		for i, t := range c.timers {
			if t.stopped {
				continue
			}
			if !t.at.After(end) {
				due = t
				c.timers = append(c.timers[:i:i], c.timers[i+1:]...)
			}
			break
		}
		if due == nil {
			c.now = end
			c.mu.Unlock()
			return
		}
		if due.at.After(c.now) {
			c.now = due.at
		}
		due.stopped = true
		c.mu.Unlock()
		due.f()
	}
}

type rebuildCounter struct {
	mu    sync.Mutex
	at    []time.Time
	clock *fakeRebuildClock
}

func (r *rebuildCounter) rebuild() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.at = append(r.at, r.clock.Now())
}

func (r *rebuildCounter) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.at)
}

func newTestScheduler() (*rebuildScheduler, *fakeRebuildClock, *rebuildCounter) {
	clock := newFakeRebuildClock()
	counter := &rebuildCounter{clock: clock}
	return newRebuildScheduler(clock, counter.rebuild), clock, counter
}

// A burst of requests costs one rebuild, rebuildQuiet after the last one.
func TestRebuildScheduler_BurstCoalescesIntoOneTrailingRebuild(t *testing.T) {
	s, clock, rebuilds := newTestScheduler()
	start := clock.Now()

	for range 33 {
		s.Request()
		clock.Advance(10 * time.Millisecond)
	}
	assert.Equal(t, 0, rebuilds.count(), "nothing runs while the burst goes on")
	assert.False(t, s.Settled())

	clock.Advance(rebuildQuiet)
	require.Equal(t, 1, rebuilds.count())
	assert.Equal(t, start.Add(320*time.Millisecond+rebuildQuiet), rebuilds.at[0],
		"the rebuild trails the last request by rebuildQuiet")
	assert.True(t, s.Settled())

	clock.Advance(time.Minute)
	assert.Equal(t, 1, rebuilds.count(), "no further rebuild without a request")
}

// Requests that never pause for rebuildQuiet cannot starve the rebuild: one
// runs rebuildMaxWait after the first request it covers.
func TestRebuildScheduler_MaxWaitBoundsSteadyChurn(t *testing.T) {
	s, clock, rebuilds := newTestScheduler()
	start := clock.Now()

	for range 60 { // 6 s of a request every 100 ms
		s.Request()
		clock.Advance(100 * time.Millisecond)
	}

	require.GreaterOrEqual(t, rebuilds.count(), 2)
	assert.Equal(t, start.Add(rebuildMaxWait), rebuilds.at[0], "the first rebuild runs at the max wait")
	for i := 1; i < len(rebuilds.at); i++ {
		assert.LessOrEqual(t, rebuilds.at[i].Sub(rebuilds.at[i-1]), rebuildMaxWait+100*time.Millisecond,
			"no gap between rebuilds exceeds the max wait (plus one request interval)")
	}
}

// Flush runs the pending rebuild at once; with nothing pending it is a
// no-op. RunNow always rebuilds, and covers a pending request.
func TestRebuildScheduler_FlushAndRunNow(t *testing.T) {
	s, clock, rebuilds := newTestScheduler()

	s.Flush()
	assert.Equal(t, 0, rebuilds.count(), "nothing pending: Flush does nothing")

	s.Request()
	assert.False(t, s.Settled())
	s.Flush()
	assert.Equal(t, 1, rebuilds.count())
	assert.True(t, s.Settled())
	clock.Advance(time.Minute)
	assert.Equal(t, 1, rebuilds.count(), "the flushed request's timer does not rebuild again")

	s.Request()
	s.RunNow()
	assert.Equal(t, 2, rebuilds.count())
	clock.Advance(time.Minute)
	assert.Equal(t, 2, rebuilds.count(), "RunNow covers the pending request")
}

// A request that arrives while a rebuild runs is not lost: the running one
// re-arms for it when it finishes.
func TestRebuildScheduler_RequestDuringRebuildRunsAfterIt(t *testing.T) {
	clock := newFakeRebuildClock()
	var s *rebuildScheduler
	n := 0
	s = newRebuildScheduler(clock, func() {
		n++
		if n == 1 {
			s.Request() // a setter during the first rebuild
		}
	})

	s.Request()
	clock.Advance(rebuildQuiet)
	require.Equal(t, 1, n)
	assert.False(t, s.Settled(), "the request made during the rebuild is pending")
	clock.Advance(rebuildQuiet)
	assert.Equal(t, 2, n)
	assert.True(t, s.Settled())
}

// A panicking rebuild does not leave the scheduler believing one is running.
func TestRebuildScheduler_PanicDoesNotWedge(t *testing.T) {
	clock := newFakeRebuildClock()
	s := newRebuildScheduler(clock, func() { panic("boom") })
	require.Panics(t, s.RunNow)
	assert.True(t, s.Settled())
}

// A panic in a debounced rebuild runs on the timer's goroutine, where nothing
// would recover it: it must not take the process down. It is recovered and
// reported, and the scheduler stays usable.
func TestRebuildScheduler_PanicInADebouncedRebuildIsRecovered(t *testing.T) {
	clock := newFakeRebuildClock()
	var recovered any
	s := newRebuildScheduler(clock, func() { panic("boom") })
	s.onPanic = func(r any) { recovered = r }

	s.Request()
	require.NotPanics(t, func() { clock.Advance(rebuildQuiet) })
	assert.Equal(t, "boom", recovered)
	assert.True(t, s.Settled())
}

// fakeRebuildHost is a host whose store setters' rebuilds run on a manual
// clock. rebuilds() counts full rebuilds: each one publishes the registered
// paths once (publishRegisteredPathsLocked).
func fakeRebuildHost(t *testing.T) (*HostHandler, *fakeRebuildClock, func() uint64) {
	t.Helper()
	hh := newTestHostHandler(t, "en", []string{"en"})
	clock := newFakeRebuildClock()
	hh.useRebuildClock(clock)
	hh.RebuildMux()
	rebuilds := func() uint64 {
		hh.mu.RLock()
		defer hh.mu.RUnlock()
		return hh.registeredPathsGen
	}
	return hh, clock, rebuilds
}

func storePage(name string) page.PageHandler {
	return page.PageHandler{
		Name:         name,
		MainTemplate: "<html><body>" + name + "</body></html>",
		Page:         &kdexv1alpha1.KDexPageSpec{Label: name, Paths: kdexv1alpha1.Paths{BasePath: "/" + name}},
		Status:       &kdexv1alpha1.KDexObjectStatus{ObservedGeneration: 1, Attributes: map[string]string{"archetype.generation": "1"}},
	}
}

func storeUtilityPage(name string) page.PageHandler {
	ph := storePage(name)
	ph.UtilityPage = &kdexv1alpha1.KDexUtilityPageSpec{Type: kdexv1alpha1.ErrorUtilityPageType}
	return ph
}

// After a KDexInternalHost status write every page, utility page and
// translation reconciles again and hands its store the value it already
// holds. None of those may rebuild the mux (#325).
func TestStoreSetters_UnchangedValueDoesNotRebuild(t *testing.T) {
	hh, clock, rebuilds := fakeRebuildHost(t)

	hh.Pages.Set(storePage("a"))
	hh.AddOrUpdateUtilityPage(storeUtilityPage("err"))
	hh.AddOrUpdateTranslation("tr", &kdexv1alpha1.KDexTranslationSpec{
		Translations: []kdexv1alpha1.Translation{{Lang: "en", KeysAndValues: map[string]string{"k": "v"}}},
	})
	hh.FlushRebuild()
	settled := rebuilds()

	// The same values again, as freshly built copies (a reconcile builds a
	// new handler, with a new Status pointer, every time).
	hh.Pages.Set(storePage("a"))
	hh.AddOrUpdateUtilityPage(storeUtilityPage("err"))
	hh.AddOrUpdateTranslation("tr", &kdexv1alpha1.KDexTranslationSpec{
		Translations: []kdexv1alpha1.Translation{{Lang: "en", KeysAndValues: map[string]string{"k": "v"}}},
	})
	clock.Advance(time.Minute)
	hh.FlushRebuild()
	assert.Equal(t, settled, rebuilds(), "unchanged store values must not rebuild")
	assert.True(t, hh.rebuildSettled())

	// The page's parsed requirements survive a skipped Set: the tree hides
	// an unparsed page.
	got, ok := hh.Pages.Get("a")
	require.True(t, ok)
	assert.Equal(t, "/a", got.BasePath())

	// A real change still rebuilds.
	changed := storePage("a")
	changed.MainTemplate = "<html><body>changed</body></html>"
	hh.Pages.Set(changed)
	clock.Advance(rebuildQuiet)
	assert.Equal(t, settled+1, rebuilds(), "a changed page rebuilds")

	changedStatus := storePage("a")
	changedStatus.MainTemplate = changed.MainTemplate
	changedStatus.Status.Attributes["archetype.generation"] = "2"
	hh.Pages.Set(changedStatus)
	clock.Advance(rebuildQuiet)
	assert.Equal(t, settled+2, rebuilds(), "a changed reference generation (the page's checksum) rebuilds")
}

// A burst of store setter calls (the fan-out of one host status write)
// costs one rebuild.
func TestStoreSetters_BurstGivesOneRebuild(t *testing.T) {
	hh, clock, rebuilds := fakeRebuildHost(t)
	before := rebuilds()

	const k = 33
	for i := range k {
		switch i % 3 {
		case 0:
			hh.Pages.Set(storePage("p" + string(rune('a'+i))))
		case 1:
			hh.AddOrUpdateTranslation("tr"+string(rune('a'+i)), &kdexv1alpha1.KDexTranslationSpec{
				Translations: []kdexv1alpha1.Translation{{Lang: "en", KeysAndValues: map[string]string{"k": string(rune('a' + i))}}},
			})
		case 2:
			hh.RemovePage("p" + string(rune('a'+i-2)))
		}
		clock.Advance(5 * time.Millisecond)
	}
	assert.Equal(t, before, rebuilds(), "nothing rebuilds during the burst")
	assert.False(t, hh.rebuildSettled())

	clock.Advance(rebuildQuiet)
	assert.Equal(t, before+1, rebuilds(), "%d setter calls must cost one rebuild", k)
	assert.True(t, hh.rebuildSettled())
}

// Removing what the store does not hold changes nothing and rebuilds
// nothing.
func TestStoreSetters_RemovingAnAbsentValueDoesNotRebuild(t *testing.T) {
	hh, clock, rebuilds := fakeRebuildHost(t)
	before := rebuilds()

	hh.RemovePage("absent")
	hh.RemoveTranslation("absent")
	hh.RemoveUtilityPage("absent")
	clock.Advance(time.Minute)
	assert.Equal(t, before, rebuilds())
}
