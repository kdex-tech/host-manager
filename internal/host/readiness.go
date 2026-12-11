package host

import (
	"errors"
	"net/http"
	"sync/atomic"
	"time"

	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// errHostLoading is the readiness failure while the host has not loaded.
var errHostLoading = errors.New("host not loaded yet")

// errHostSettling is the readiness failure while the host has loaded but a
// mux rebuild is still pending or running (#325).
var errHostSettling = errors.New("host loaded; mux rebuild still pending")

// SetStatus publishes the host status the reconcile settled on. It keeps a
// copy, as SetHost does: the reconciler goes on editing its own
// internalHost.Status, and the handler reads its status under hh.mu from
// the readiness probe and every request. Sharing the pointer was a data
// race, and let GetStatus see Ready before the reconcile had finished
// (#325).
func (hh *HostHandler) SetStatus(status *kdexv1alpha1.KDexObjectStatus) {
	copied := status.DeepCopy()
	hh.mu.Lock()
	defer hh.mu.Unlock()
	hh.status = copied
}

// HasHost reports whether SetHost has installed a host yet.
func (hh *HostHandler) HasHost() bool {
	hh.mu.RLock()
	defer hh.mu.RUnlock()
	return hh.host != nil
}

// Loaded reports whether the host has loaded far enough to take traffic: a
// mux is built (so the system routes, /-/translation among them, exist) and
// the host's last reconcile settled Ready or Degraded. Degraded counts
// because a degraded host serves anyway; Progressing and Initializing do not.
func (hh *HostHandler) Loaded() bool {
	hh.mu.RLock()
	mux := hh.Mux
	hh.mu.RUnlock()
	if mux == nil {
		return false
	}
	switch hh.GetStatus() {
	case HostStatusReady, HostStatusDegraded:
		return true
	default:
		return false
	}
}

// ReadinessCheck returns a readiness checker (controller-runtime's
// healthz.Checker shape) that holds a new pod out of its Service until the
// host has loaded and its mux has settled, or until timeout has passed
// since start, whichever comes first.
//
// A bare ping let a rolling update move traffic to a pod whose first
// KDexInternalHost reconcile had not built its mux yet, so every route,
// /-/translation included, answered 404 for a minute or two per rollout. A
// gate with no bound is no better: a host that cannot load (one broken
// reference) would keep the old pod serving beside the new one
// indefinitely, with LeaderElection off and both reconciling (#290). The
// bound keeps the old failure mode only for a host that genuinely does not
// load within timeout.
//
// Settled means no mux rebuild is pending or running. The status write that
// marks the host Ready wakes every page, utility page and translation
// reconcile; their rebuild used to be a CPU burst that started just as the
// pod went ready, so it took traffic while pinned at its CPU limit (#325).
//
// The result latches: once ready, the pod stays ready, so a later Degraded
// or Progressing reconcile never pulls every endpoint out of the Service.
// timeout <= 0 disables the gate (ready at once, the pre-gate behaviour).
func (hh *HostHandler) ReadinessCheck(start time.Time, timeout time.Duration, now func() time.Time) func(*http.Request) error {
	if now == nil {
		now = time.Now
	}
	var ready atomic.Bool
	return func(*http.Request) error {
		if ready.Load() {
			return nil
		}
		loaded := timeout > 0 && hh.Loaded()
		if timeout <= 0 || (loaded && hh.rebuildSettled()) {
			ready.Store(true)
			return nil
		}
		if now().Sub(start) >= timeout {
			ready.Store(true)
			hh.log.Info("readiness timeout elapsed before the host loaded and settled; taking traffic anyway",
				"timeout", timeout.String(), "hostStatus", hh.GetStatus(), "loaded", loaded)
			return nil
		}
		if loaded {
			return errHostSettling
		}
		return errHostLoading
	}
}
