package host

import (
	"sync"
	"time"
)

// Rebuild debounce bounds (#325). A store setter (a page, utility page or
// translation reconcile) asks for a rebuild instead of running one: the
// rebuild runs once the setters have been quiet for rebuildQuiet, and never
// later than rebuildMaxWait after the first request it covers, so steady
// churn cannot starve it.
//
// The debounce is for changes that add or re-render. A change that can
// narrow access (a removal, a tightened security block, a moved basePath, a
// new mode) does not wait out this window: its setter rebuilds at once
// through RebuildMux, so a removed page or an old gate is never served for
// up to rebuildMaxWait (#325 quad).
const (
	rebuildQuiet   = 250 * time.Millisecond
	rebuildMaxWait = 2 * time.Second
)

// Failed-rebuild retry backoff (#325 quad): rebuildRetryBase after the first
// failure, doubling per consecutive failure, capped at rebuildRetryMax, so a
// rebuild that fails every time (a deterministic panic) cannot spin.
const (
	rebuildRetryBase = time.Second
	rebuildRetryMax  = 30 * time.Second
)

// rebuildClock is the scheduler's clock; tests inject a fake one.
type rebuildClock interface {
	Now() time.Time
	AfterFunc(d time.Duration, f func()) rebuildTimer
}

type rebuildTimer interface {
	Stop() bool
}

type realRebuildClock struct{}

func (realRebuildClock) Now() time.Time { return time.Now() }

func (realRebuildClock) AfterFunc(d time.Duration, f func()) rebuildTimer {
	return time.AfterFunc(d, f)
}

// rebuildScheduler coalesces mux rebuild requests into one trailing rebuild
// and runs at most one rebuild at a time.
//
// One KDexInternalHost status write wakes every page, utility page and
// translation reconcile, and each of those used to run a synchronous full
// RebuildMux: about 33 back-to-back rebuilds per host status write, 38 per
// restart on spike2 (#325). A burst of requests now costs one rebuild.
//
// A failed rebuild (a panic, or rebuild returning false) is retried with
// backoff. The reconciles that asked for it have all returned success, so
// nothing else would ask again, and the mux would keep its old routes and
// gates until some unrelated change. While a rebuild has failed the
// scheduler is not Settled, so readiness waits for the retry (bounded by
// --readiness-timeout).
//
// Every method is nil-safe: a nil scheduler (a HostHandler literal in a
// test, which never rebuilds) does nothing and is always settled.
type rebuildScheduler struct {
	clock   rebuildClock
	quiet   time.Duration
	maxWait time.Duration
	// rebuild runs one rebuild and reports whether it succeeded.
	rebuild func() bool

	mu   sync.Mutex
	idle *sync.Cond // signalled when running goes false
	// pending: a rebuild was requested and has not started yet. first is
	// when the oldest request it covers arrived, last the newest.
	pending     bool
	first, last time.Time
	timer       rebuildTimer
	// token identifies the armed timer; a timer that fires after it was
	// replaced or stopped finds a different token and does nothing.
	token   uint64
	running bool
	// failed: the last rebuild failed, and a retry is pending no earlier
	// than retryAt. consecutive counts the failures since the last success;
	// failures counts them all.
	failed      bool
	retryAt     time.Time
	consecutive int
	failures    uint64
	stopped     bool
	// onPanic reports a panic recovered from a debounced rebuild.
	onPanic func(recovered any)
	// onFailure reports a failed rebuild: the running total, and when the
	// retry runs.
	onFailure func(failures uint64, retryIn time.Duration)
}

func newRebuildScheduler(clock rebuildClock, rebuild func() bool) *rebuildScheduler {
	s := &rebuildScheduler{clock: clock, quiet: rebuildQuiet, maxWait: rebuildMaxWait, rebuild: rebuild}
	s.idle = sync.NewCond(&s.mu)
	return s
}

// Request asks for a rebuild: one runs after quiet has passed with no
// further request, or maxWait after the first request it covers, whichever
// is sooner (and no sooner than a failed rebuild's retry).
func (s *rebuildScheduler) Request() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return
	}
	now := s.clock.Now()
	if !s.pending {
		s.pending = true
		s.first = now
	}
	s.last = now
	s.armLocked()
}

// armLocked (re)arms the timer for the pending rebuild's deadline. Caller
// holds s.mu and has set pending.
func (s *rebuildScheduler) armLocked() {
	deadline := s.last.Add(s.quiet)
	if limit := s.first.Add(s.maxWait); deadline.After(limit) {
		deadline = limit
	}
	if s.failed && deadline.Before(s.retryAt) {
		deadline = s.retryAt
	}
	d := max(deadline.Sub(s.clock.Now()), 0)
	s.stopTimerLocked()
	s.token++
	token := s.token
	s.timer = s.clock.AfterFunc(d, func() { s.fire(token) })
}

func (s *rebuildScheduler) stopTimerLocked() {
	if s.timer != nil {
		s.timer.Stop()
		s.timer = nil
	}
}

// fire runs the pending rebuild when its timer is the armed one. When a
// rebuild is already running it does nothing: the running one re-arms for
// the requests that arrived meanwhile when it finishes.
//
// fire runs on the timer's own goroutine, where nothing recovers a panic: a
// panic in the rebuild (ParseRequirements has panicked before, #26) would
// take the whole process down, where the synchronous rebuild it replaces
// panicked inside a reconcile that controller-runtime recovers. So it is
// recovered here and reported through onPanic; the mux keeps its previous
// snapshot, and runLocked has already armed the retry.
func (s *rebuildScheduler) fire(token uint64) {
	s.mu.Lock()
	if token != s.token || !s.pending || s.running || s.stopped {
		s.mu.Unlock()
		return
	}
	defer func() {
		if r := recover(); r != nil && s.onPanic != nil {
			s.onPanic(r)
		}
	}()
	s.runLocked()
}

// waitIdleLocked waits until no rebuild is running. Caller holds s.mu.
func (s *rebuildScheduler) waitIdleLocked() {
	for s.running {
		s.idle.Wait()
	}
}

// RunNow runs a rebuild now, covering any pending request, after waiting
// for a running one to finish. A panic in the rebuild propagates to the
// caller.
func (s *rebuildScheduler) RunNow() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.waitIdleLocked()
	s.runLocked()
}

// Flush runs the pending rebuild now, if there is one, after waiting for a
// running one to finish. Tests use it to make the debounced mux
// deterministic.
func (s *rebuildScheduler) Flush() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.waitIdleLocked()
	if !s.pending {
		s.mu.Unlock()
		return
	}
	s.runLocked()
}

// runLocked runs one rebuild covering every request so far. Called with s.mu
// held and running false; returns with s.mu released. The deferred finish
// runs even when the rebuild panics, so a panic never leaves the scheduler
// believing a rebuild is still running, and counts as a failure.
func (s *rebuildScheduler) runLocked() {
	s.pending = false
	s.stopTimerLocked()
	s.token++
	s.running = true
	s.mu.Unlock()
	ok := false
	defer func() { s.finish(ok) }()
	ok = s.rebuild()
}

// finish records a rebuild's outcome. A failure re-requests the rebuild,
// due no sooner than the backoff; a success clears the failure. Either way
// a request that arrived meanwhile is re-armed.
func (s *rebuildScheduler) finish(ok bool) {
	s.mu.Lock()
	s.running = false
	var report func()
	if ok {
		s.failed = false
		s.consecutive = 0
	} else {
		s.failed = true
		s.consecutive++
		s.failures++
		retryIn := min(rebuildRetryBase<<min(s.consecutive-1, 5), rebuildRetryMax)
		now := s.clock.Now()
		s.retryAt = now.Add(retryIn)
		if !s.pending {
			s.pending = true
			s.first = now
		}
		s.last = now
		if s.onFailure != nil {
			failures, onFailure := s.failures, s.onFailure
			report = func() { onFailure(failures, retryIn) }
		}
	}
	if s.pending && !s.stopped {
		s.armLocked()
	}
	s.idle.Broadcast()
	s.mu.Unlock()
	if report != nil {
		report()
	}
}

// Settled reports that no rebuild is pending or running, and the last one
// did not fail.
func (s *rebuildScheduler) Settled() bool {
	if s == nil {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.pending && !s.running && !s.failed
}

// Failures counts the failed rebuilds so far.
func (s *rebuildScheduler) Failures() uint64 {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failures
}

// Stop drops the pending rebuild and refuses later requests, so no timer
// rebuilds after the manager has stopped. A rebuild already running
// finishes. RunNow still runs: its caller asked for it explicitly.
func (s *rebuildScheduler) Stop() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = true
	s.pending = false
	s.stopTimerLocked()
	s.token++
}
