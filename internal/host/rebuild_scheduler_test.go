package host

import (
	"net/http"
	"net/http/httptest"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/keys"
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

func (r *rebuildCounter) rebuild() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.at = append(r.at, r.clock.Now())
	return true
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
	s = newRebuildScheduler(clock, func() bool {
		n++
		if n == 1 {
			s.Request() // a setter during the first rebuild
		}
		return true
	})

	s.Request()
	clock.Advance(rebuildQuiet)
	require.Equal(t, 1, n)
	assert.False(t, s.Settled(), "the request made during the rebuild is pending")
	clock.Advance(rebuildQuiet)
	assert.Equal(t, 2, n)
	assert.True(t, s.Settled())
}

// A panicking rebuild does not leave the scheduler believing one is running:
// a second RunNow does not wait for it. The failure is not settled, so
// readiness does not pass on it.
func TestRebuildScheduler_PanicDoesNotWedge(t *testing.T) {
	clock := newFakeRebuildClock()
	s := newRebuildScheduler(clock, func() bool { panic("boom") })
	require.Panics(t, s.RunNow)
	require.Panics(t, s.RunNow, "a second RunNow runs rather than waiting on a rebuild that never ends")
	assert.False(t, s.Settled(), "a failed rebuild is not settled")
}

// A panic in a debounced rebuild runs on the timer's goroutine, where nothing
// would recover it: it must not take the process down. It is recovered and
// reported, and the scheduler stays usable.
func TestRebuildScheduler_PanicInADebouncedRebuildIsRecovered(t *testing.T) {
	clock := newFakeRebuildClock()
	var recovered any
	s := newRebuildScheduler(clock, func() bool { panic("boom") })
	s.onPanic = func(r any) { recovered = r }

	s.Request()
	require.NotPanics(t, func() { clock.Advance(rebuildQuiet) })
	assert.Equal(t, "boom", recovered)
	assert.False(t, s.Settled(), "a failed rebuild is retried, so it is not settled")
}

// A failed rebuild (a panic, here) is retried on its own with backoff, 1 s
// then 2 s. The reconciles that asked for it all returned success, so
// nothing else would ever ask again: before this the mux kept its old routes
// and gates until some unrelated change came along, and readiness passed
// (#325 quad). While it is failed the scheduler is not settled; the first
// success clears that.
func TestRebuildScheduler_FailedRebuildRetriesWithBackoff(t *testing.T) {
	clock := newFakeRebuildClock()
	fail := 2
	var runs []time.Time
	s := newRebuildScheduler(clock, func() bool {
		runs = append(runs, clock.Now())
		if fail > 0 {
			fail--
			panic("boom")
		}
		return true
	})
	s.onPanic = func(any) {}

	s.Request()
	clock.Advance(rebuildQuiet)
	require.Len(t, runs, 1)
	failedAt := runs[0]
	assert.False(t, s.Settled(), "not settled while the rebuild has failed")

	clock.Advance(time.Second - time.Millisecond)
	require.Len(t, runs, 1, "no retry before the first backoff")
	clock.Advance(time.Millisecond)
	require.Len(t, runs, 2, "the first retry runs 1 s after the failure")
	assert.Equal(t, failedAt.Add(time.Second), runs[1])
	assert.False(t, s.Settled(), "the retry failed too")

	clock.Advance(2 * time.Second)
	require.Len(t, runs, 3, "the second retry runs 2 s after the first")
	assert.Equal(t, runs[1].Add(2*time.Second), runs[2])
	assert.True(t, s.Settled(), "a success clears the failure")
	assert.Equal(t, uint64(2), s.Failures())

	clock.Advance(time.Minute)
	assert.Len(t, runs, 3, "no retry after a success")
}

// A rebuild that returns false (the snapshot could not be built while a host
// is set) fails like a panic does, and is retried.
func TestRebuildScheduler_UnbuiltRebuildRetries(t *testing.T) {
	clock := newFakeRebuildClock()
	ok := false
	runs := 0
	s := newRebuildScheduler(clock, func() bool {
		runs++
		return ok
	})

	s.RunNow()
	require.Equal(t, 1, runs)
	assert.False(t, s.Settled())

	ok = true
	clock.Advance(time.Second)
	assert.Equal(t, 2, runs, "the failed rebuild is retried")
	assert.True(t, s.Settled())
	assert.Equal(t, uint64(1), s.Failures())
}

// The backoff doubles from 1 s and is capped at 30 s, so a rebuild that fails
// every time (a deterministic panic) cannot spin.
func TestRebuildScheduler_BackoffIsCapped(t *testing.T) {
	clock := newFakeRebuildClock()
	var runs []time.Time
	s := newRebuildScheduler(clock, func() bool {
		runs = append(runs, clock.Now())
		return false
	})

	s.RunNow()
	clock.Advance(5 * time.Minute)
	var gaps []time.Duration
	for i := 1; i < len(runs); i++ {
		gaps = append(gaps, runs[i].Sub(runs[i-1]))
	}
	require.GreaterOrEqual(t, len(gaps), 8)
	want := []time.Duration{1, 2, 4, 8, 16, 30, 30, 30}
	for i, w := range want {
		assert.Equal(t, w*time.Second, gaps[i], "gap %d", i)
	}
	assert.False(t, s.Settled())
}

// Stop drops the pending rebuild and refuses new requests: a timer cannot
// rebuild after the manager has stopped.
func TestRebuildScheduler_StopDropsThePendingRebuild(t *testing.T) {
	s, clock, rebuilds := newTestScheduler()

	s.Request()
	s.Stop()
	clock.Advance(time.Minute)
	assert.Equal(t, 0, rebuilds.count(), "a stopped scheduler's timer does not rebuild")

	s.Request()
	clock.Advance(time.Minute)
	assert.Equal(t, 0, rebuilds.count(), "a stopped scheduler takes no new request")
}

// A HostHandler literal (a test fixture that skips NewHostHandler) has no
// scheduler. Every scheduler method is nil-safe, so host.go needs no
// nil-scheduler branches.
func TestRebuildScheduler_NilIsSafe(t *testing.T) {
	var s *rebuildScheduler
	assert.NotPanics(t, func() {
		s.Request()
		s.Flush()
		s.RunNow()
		s.Stop()
	})
	assert.True(t, s.Settled())
}

// fakeRebuildHost is a host whose store setters' rebuilds run on a manual
// clock. rebuilds() counts full rebuilds: each one publishes the registered
// paths once (publishRegisteredPathsLocked).
//
// After a store setter, a test calls hh.FlushRebuild() to run the debounced
// rebuild (or advances the clock). After assigning hh fields directly
// (hh.authChecker, hh.host and the like) nothing is pending, so it calls
// hh.RebuildMux(), which always rebuilds.
func fakeRebuildHost(t *testing.T) (*HostHandler, *fakeRebuildClock, func() uint64) {
	t.Helper()
	clock := newFakeRebuildClock()
	hh := newTestHostHandlerOn(t, "en", []string{"en"}, clock)
	hh.RebuildMux()
	rebuilds := func() uint64 {
		hh.mu.RLock()
		defer hh.mu.RUnlock()
		return hh.registeredPathsGen
	}
	return hh, clock, rebuilds
}

// useRebuildClock replaces hh's rebuild scheduler with one on clock, for a
// test whose handler comes from a helper that builds its own (renderHost).
// Call it before the handler is shared. A test that builds its handler
// passes the clock to newHostHandler instead.
func (hh *HostHandler) useRebuildClock(clock rebuildClock) {
	hh.rebuilds = hh.schedulerOn(clock)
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
// costs one rebuild. A removal is not part of it: it publishes at once
// (TestStoreSetters_RemovedPageIsGoneWhenRemovePageReturns).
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
			edited := storePage("p" + string(rune('a'+i-2)))
			edited.MainTemplate = "<html><body>edited</body></html>"
			hh.Pages.Set(edited)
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

// muxStatus is the status the published mux answers an anonymous JSON GET
// of target with. It reads hh.Mux as it is now: no flush, no clock.
func muxStatus(t *testing.T, hh *HostHandler, target string) int {
	t.Helper()
	hh.mu.RLock()
	mux := hh.Mux
	hh.mu.RUnlock()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)
	return w.Code
}

// A removed page must not keep serving from the old mux for the debounce
// window: RemovePage publishes before it returns (#325 quad).
func TestStoreSetters_RemovedPageIsGoneWhenRemovePageReturns(t *testing.T) {
	hh, _, _ := fakeRebuildHost(t)
	hh.Pages.Set(storePage("a"))
	hh.FlushRebuild()
	require.Equal(t, http.StatusOK, muxStatus(t, hh, "/a"))

	hh.RemovePage("a")
	assert.Equal(t, http.StatusNotFound, muxStatus(t, hh, "/a"),
		"a deleted page answers 404 as soon as RemovePage returns, with no flush")
}

// A page whose security tightened must not keep its old gate for the
// debounce window: Set publishes before it returns (#325 quad).
func TestStoreSetters_TightenedSecurityDeniesWhenSetReturns(t *testing.T) {
	hh, _, _ := fakeRebuildHost(t)
	hh.mu.Lock()
	hh.authConfig = &auth.Config{ActivePair: &keys.KeyPair{}}
	hh.authChecker = auth.NewAuthorizationChecker([]string{"pages:/a:read"}, logr.Discard())
	hh.mu.Unlock()

	hh.Pages.Set(storePage("a"))
	hh.FlushRebuild()
	require.Equal(t, http.StatusOK, muxStatus(t, hh, "/a"), "an open page admits an anonymous caller")

	tightened := storePage("a")
	tightened.Page.Security = &[]kdexv1alpha1.SecurityRequirement{{"bearer": {"members:read"}}}
	hh.Pages.Set(tightened)
	assert.Equal(t, http.StatusUnauthorized, muxStatus(t, hh, "/a"),
		"the tightened gate denies an anonymous caller as soon as Set returns")
}

// Only a change that can narrow access publishes at once. An addition or a
// content-only change stays debounced, so the startup burst still costs one
// rebuild.
func TestStoreSetters_ContentChangeStaysDebounced(t *testing.T) {
	hh, clock, rebuilds := fakeRebuildHost(t)
	hh.Pages.Set(storePage("a"))
	hh.FlushRebuild()
	before := rebuilds()

	changed := storePage("a")
	changed.MainTemplate = "<html><body>changed</body></html>"
	hh.Pages.Set(changed)
	hh.Pages.Set(storePage("b"))
	assert.Equal(t, before, rebuilds(), "a content change or an addition does not rebuild synchronously")

	clock.Advance(rebuildQuiet)
	assert.Equal(t, before+1, rebuilds())
}

// Every narrowing change publishes before its setter returns: a page's
// basePath or mode moving, and the removal or tightening of a utility page
// or a translation.
func TestStoreSetters_NarrowingChangesRebuildSynchronously(t *testing.T) {
	hh, _, rebuilds := fakeRebuildHost(t)
	hh.Pages.Set(storePage("a"))
	hh.AddOrUpdateUtilityPage(storeUtilityPage("err"))
	hh.AddOrUpdateTranslation("tr", &kdexv1alpha1.KDexTranslationSpec{
		Translations: []kdexv1alpha1.Translation{{Lang: "en", KeysAndValues: map[string]string{"k": "v"}}},
	})
	hh.FlushRebuild()

	for _, step := range []struct {
		name   string
		change func()
	}{
		{"a page's basePath", func() {
			moved := storePage("a")
			moved.Page.BasePath = "/moved"
			hh.Pages.Set(moved)
		}},
		{"a page's mode", func() {
			text := storePage("a")
			text.Page.BasePath = "/moved"
			text.Page.MimeType = "text/plain"
			hh.Pages.Set(text)
		}},
		{"a utility page's security", func() {
			gated := storeUtilityPage("err")
			gated.Page.Security = &[]kdexv1alpha1.SecurityRequirement{{"bearer": {"x:read"}}}
			hh.AddOrUpdateUtilityPage(gated)
		}},
		{"a utility page removal", func() { hh.RemoveUtilityPage("err") }},
		{"a translation removal", func() { hh.RemoveTranslation("tr") }},
	} {
		before := rebuilds()
		step.change()
		assert.Equal(t, before+1, rebuilds(), "%s publishes before the setter returns", step.name)
	}
}
