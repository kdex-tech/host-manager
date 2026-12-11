package host

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

func setHostCondition(hh *HostHandler, condition kdexv1alpha1.ConditionType) {
	status := &kdexv1alpha1.KDexObjectStatus{}
	meta.SetStatusCondition(&status.Conditions, metav1.Condition{
		Type: string(condition), Status: metav1.ConditionTrue, Reason: "Test",
	})
	hh.mu.Lock()
	hh.status = status
	hh.mu.Unlock()
}

// A starting pod is held out of its Service until its host has loaded, so a
// rolling update no longer sends traffic to a pod that 404s every route.
func TestReadinessCheck_WaitsForTheHostToLoad(t *testing.T) {
	start := time.Unix(1_000, 0)
	clock := start
	now := func() time.Time { return clock }

	hh := newTestHostHandler(t, "en", []string{"en"})
	hh.mu.Lock()
	hh.Mux = nil
	hh.mu.Unlock()
	check := hh.ReadinessCheck(start, 2*time.Minute, now)

	require.Error(t, check(nil), "no mux yet: not ready")

	hh = renderHost(t, nil)
	check = hh.ReadinessCheck(start, 2*time.Minute, now)
	require.Error(t, check(nil), "a mux but no settled reconcile (Initializing): not ready")

	setHostCondition(hh, kdexv1alpha1.ConditionTypeProgressing)
	require.Error(t, check(nil), "Progressing: not ready")

	setHostCondition(hh, kdexv1alpha1.ConditionTypeReady)
	require.NoError(t, check(nil), "Ready: ready")

	setHostCondition(hh, kdexv1alpha1.ConditionTypeProgressing)
	assert.NoError(t, check(nil), "readiness latches: a later reconcile never pulls the endpoint")
}

func TestReadinessCheck_DegradedHostServes(t *testing.T) {
	hh := renderHost(t, nil)
	setHostCondition(hh, kdexv1alpha1.ConditionTypeDegraded)
	assert.NoError(t, hh.ReadinessCheck(time.Now(), time.Minute, nil)(nil))
}

// A host that never loads must not hold the rollout forever: past the
// timeout the pod is ready regardless (#290).
func TestReadinessCheck_TimeoutBoundsTheGate(t *testing.T) {
	start := time.Unix(1_000, 0)
	clock := start
	hh := renderHost(t, nil) // Initializing, and stays so
	check := hh.ReadinessCheck(start, 2*time.Minute, func() time.Time { return clock })

	clock = start.Add(119 * time.Second)
	require.Error(t, check(nil))

	clock = start.Add(2 * time.Minute)
	require.NoError(t, check(nil))

	clock = start // latched, whatever the clock says
	assert.NoError(t, check(nil))
}

func TestReadinessCheck_ZeroTimeoutDisablesTheGate(t *testing.T) {
	hh := newTestHostHandler(t, "en", []string{"en"})
	assert.NoError(t, hh.ReadinessCheck(time.Now(), 0, nil)(nil))
}

// A host that has loaded is not ready while a mux rebuild is still pending:
// the status write that marks it Ready fans out into every page, utility
// page and translation reconcile, and a pod that took traffic then served
// from a CPU-starved, half-built mux (#325). Once the rebuild has run it is.
func TestReadinessCheck_WaitsForThePendingRebuild(t *testing.T) {
	hh := renderHost(t, nil)
	hh.useRebuildClock(newFakeRebuildClock())
	setHostCondition(hh, kdexv1alpha1.ConditionTypeReady)
	hh.Pages.Set(newPage("late", "Late", "/late"))
	check := hh.ReadinessCheck(time.Now(), 2*time.Minute, nil)

	require.ErrorIs(t, check(nil), errHostSettling, "loaded, but a rebuild is pending: not ready")

	hh.FlushRebuild()
	assert.NoError(t, check(nil), "the rebuild has run: ready")
}

// The --readiness-timeout bound (#290) holds while a rebuild stays pending.
func TestReadinessCheck_TimeoutBoundsAPendingRebuild(t *testing.T) {
	start := time.Unix(1_000, 0)
	clock := start
	hh := renderHost(t, nil)
	hh.useRebuildClock(newFakeRebuildClock()) // the pending rebuild never fires
	setHostCondition(hh, kdexv1alpha1.ConditionTypeReady)
	hh.Pages.Set(newPage("late", "Late", "/late"))
	check := hh.ReadinessCheck(start, 2*time.Minute, func() time.Time { return clock })

	clock = start.Add(119 * time.Second)
	require.Error(t, check(nil))
	clock = start.Add(2 * time.Minute)
	assert.NoError(t, check(nil))
}

// SetHost keeps its own copy of the host status. It used to keep the
// reconciler's &internalHost.Status, which the reconcile goes on to set
// Ready outside hh.mu: a data race, and the reason the pod was "loaded"
// the moment the first SetHost returned (#325). The reconcile publishes its
// final status with SetStatus, which copies too.
func TestSetHost_CopiesTheStatus(t *testing.T) {
	hh := newTestHostHandler(t, "en", []string{"en"})
	status := &kdexv1alpha1.KDexObjectStatus{}
	meta.SetStatusCondition(&status.Conditions, metav1.Condition{
		Type: string(kdexv1alpha1.ConditionTypeProgressing), Status: metav1.ConditionTrue, Reason: "Reconciling",
	})
	hh.SetHost(t.Context(), &kdexv1alpha1.KDexHostSpec{DefaultLang: "en"}, status,
		nil, nil, nil, "", nil, nil, nil, nil, "http", nil, time.Now())

	meta.SetStatusCondition(&status.Conditions, metav1.Condition{
		Type: string(kdexv1alpha1.ConditionTypeProgressing), Status: metav1.ConditionFalse, Reason: "Done",
	})
	meta.SetStatusCondition(&status.Conditions, metav1.Condition{
		Type: string(kdexv1alpha1.ConditionTypeReady), Status: metav1.ConditionTrue, Reason: "Done",
	})
	assert.Equal(t, HostStatusProgressing, hh.GetStatus(), "the caller's later edit must not reach the handler")

	hh.SetStatus(status)
	assert.Equal(t, HostStatusReady, hh.GetStatus())
	status.Conditions = nil
	assert.Equal(t, HostStatusReady, hh.GetStatus(), "SetStatus keeps a copy too")
}

// The reconcile edits its status while the readiness probe reads the
// handler's. Run with -race: the handler must never read the caller's
// status (#325).
func TestSetHost_StatusIsNotSharedWithTheCaller(t *testing.T) {
	hh := newTestHostHandler(t, "en", []string{"en"})
	status := &kdexv1alpha1.KDexObjectStatus{}
	hh.SetHost(t.Context(), &kdexv1alpha1.KDexHostSpec{DefaultLang: "en"}, status,
		nil, nil, nil, "", nil, nil, nil, nil, "http", nil, time.Now())

	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 500 {
			_ = hh.GetStatus()
			_ = hh.Loaded()
		}
	}()
	for i := range 500 {
		s := metav1.ConditionFalse
		if i%2 == 0 {
			s = metav1.ConditionTrue
		}
		meta.SetStatusCondition(&status.Conditions, metav1.Condition{
			Type: string(kdexv1alpha1.ConditionTypeReady), Status: s, Reason: "Flip",
		})
		status.Attributes = map[string]string{"n": "x"}
	}
	<-done
}
