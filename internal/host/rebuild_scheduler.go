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
const (
	rebuildQuiet   = 250 * time.Millisecond
	rebuildMaxWait = 2 * time.Second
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
type rebuildScheduler struct {
	clock   rebuildClock
	quiet   time.Duration
	maxWait time.Duration
	rebuild func()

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
	// onPanic reports a panic recovered from a debounced rebuild.
	onPanic func(recovered any)
}

func newRebuildScheduler(clock rebuildClock, rebuild func()) *rebuildScheduler {
	s := &rebuildScheduler{clock: clock, quiet: rebuildQuiet, maxWait: rebuildMaxWait, rebuild: rebuild}
	s.idle = sync.NewCond(&s.mu)
	return s
}

// Request asks for a rebuild: one runs after quiet has passed with no
// further request, or maxWait after the first request it covers, whichever
// is sooner.
func (s *rebuildScheduler) Request() {
	s.mu.Lock()
	defer s.mu.Unlock()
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
// snapshot, as it did then.
func (s *rebuildScheduler) fire(token uint64) {
	s.mu.Lock()
	if token != s.token || !s.pending || s.running {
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

// RunNow runs a rebuild now, covering any pending request, after waiting
// for a running one to finish.
func (s *rebuildScheduler) RunNow() {
	s.mu.Lock()
	for s.running {
		s.idle.Wait()
	}
	s.runLocked()
}

// Flush runs the pending rebuild now, if there is one, after waiting for a
// running one to finish. Tests use it to make the debounced mux
// deterministic.
func (s *rebuildScheduler) Flush() {
	s.mu.Lock()
	for s.running {
		s.idle.Wait()
	}
	if !s.pending {
		s.mu.Unlock()
		return
	}
	s.runLocked()
}

// runLocked runs one rebuild covering every request so far. Called with s.mu
// held and running false; returns with s.mu released. The deferred reset
// runs even when the rebuild panics, so a panic never leaves the scheduler
// believing a rebuild is still running.
func (s *rebuildScheduler) runLocked() {
	s.pending = false
	s.stopTimerLocked()
	s.token++
	s.running = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.running = false
		if s.pending {
			s.armLocked()
		}
		s.idle.Broadcast()
		s.mu.Unlock()
	}()
	s.rebuild()
}

// Settled reports that no rebuild is pending or running.
func (s *rebuildScheduler) Settled() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.pending && !s.running
}
