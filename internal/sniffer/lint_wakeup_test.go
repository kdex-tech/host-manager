package sniffer

import (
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
// Drive that window directly: one task and one wait per round, so every
// round ends with a worker decrementing to zero while the waiter checks.
// Against doctor v0.0.48 at least one pool hangs on every run, with or
// without -race; with the wake-up taken under the mutex none can.
func TestDoctorWalkPoolCannotLoseTheCompletionWakeup(t *testing.T) {
	const (
		pools  = 4
		rounds = 250000
		stall  = 5 * time.Second
	)

	var progress [pools]atomic.Int64
	var wg sync.WaitGroup
	for i := range pools {
		pool := drV3.NewWalkPool(1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range rounds {
				if !pool.Submit(func() {}) {
					t.Error("WalkPool refused work on an empty queue")
					return
				}
				pool.WaitForCompletion()
				progress[i].Add(1)
			}
			pool.Shutdown()
		}()
	}
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	// Fail on a stall rather than on a total budget, so a slow (-race,
	// loaded) machine is not mistaken for a hang.
	var last [pools]int64
	lastMove := time.Now()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-done:
			return
		case <-tick.C:
			moved := false
			for i := range pools {
				if n := progress[i].Load(); n != last[i] {
					last[i], moved = n, true
				}
			}
			if moved {
				lastMove = time.Now()
				continue
			}
			if time.Since(lastMove) > stall {
				t.Fatalf("WalkPool.WaitForCompletion never woke after its work drained "+
					"(rounds per pool: %v of %d): the lost wake-up fixed in pb33f/doctor "+
					"v0.0.50 is back (kdex-tech/host-manager#326)", last, rounds)
			}
		}
	}
}
