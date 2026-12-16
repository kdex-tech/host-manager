package sniffer

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	drV3 "github.com/pb33f/doctor/model/high/v3"
)

// analyze lints every sniffed function with vacuum (kdex.dev/crds/linter),
// and vacuum builds its pb33f/doctor model on doctor's WalkPool before any
// rule runs, with no timeout around that step. doctor before v0.0.50
// broadcast "all work done" without holding the pool's mutex, so a waiter
// between its inFlight check and cond.Wait missed the only wake-up and slept
// forever: the request goroutine hung in LintSpec
// (kdex-tech/host-manager#326). SchemaWalkPool, which doctor also runs
// inside that step, had the same flaw and the same fix.
//
// Drive that window directly: one task and several waiters per round, so
// every round ends with the worker decrementing to zero while waiters check.
// Against doctor v0.0.48 every run hangs under a plain go test, without
// -race, whatever GOMAXPROCS it is given; with the wake-up taken under the
// mutex none can.
func TestDoctorWalkPoolCannotLoseTheCompletionWakeup(t *testing.T) {
	const (
		rounds  = 200000
		waiters = 5
		stall   = 5 * time.Second
	)

	// The window is a waiter's few instructions between its inFlight check
	// and cond.Wait, so it is hit only while a waiter and the worker run in
	// parallel: two Ps make that so at any GOMAXPROCS, 1 included. Several
	// waiters a round queue on the pool's mutex and pass through the window
	// one after another, which spans the worker's decrement far more often
	// than one waiter can.
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))

	pool := drV3.NewWalkPool(1)
	var progress atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for r := range int64(rounds) {
			if !pool.Submit(func() {}) {
				t.Error("WalkPool refused work on an empty queue")
				return
			}
			var wg sync.WaitGroup
			for range waiters {
				wg.Go(pool.WaitForCompletion)
			}
			wg.Wait()
			progress.Store(r + 1)
		}
		pool.Shutdown()
	}()

	// Fail on a stall rather than on a total budget, so a slow (-race,
	// loaded) machine is not mistaken for a hang.
	var last int64
	lastMove := time.Now()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-tick.C:
			if n := progress.Load(); n != last {
				last, lastMove = n, time.Now()
				continue
			}
			if time.Since(lastMove) > stall {
				t.Fatalf("WalkPool.WaitForCompletion never woke after its work drained "+
					"(round %d of %d): the lost wake-up fixed in pb33f/doctor v0.0.50 "+
					"is back (kdex-tech/host-manager#326)", last+1, rounds)
			}
		}
	}
}
