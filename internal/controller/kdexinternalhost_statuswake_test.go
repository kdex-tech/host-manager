/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package controller

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	"kdex.dev/crds/configuration"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/event"
)

func wakeHost(rv string, generation int64, ready metav1.ConditionStatus) *kdexv1alpha1.KDexInternalHost {
	h := &kdexv1alpha1.KDexInternalHost{
		ObjectMeta: metav1.ObjectMeta{Name: "rsi-prod", Namespace: "prod", Generation: generation, ResourceVersion: rv},
	}
	h.Status.ObservedGeneration = generation
	h.Status.Conditions = []metav1.Condition{{
		Type: string(kdexv1alpha1.ConditionTypeReady), Status: ready, Reason: "ReconcileSuccess",
	}}
	return h
}

func wakes(r *KDexInternalHostReconciler, oldHost, newHost *kdexv1alpha1.KDexInternalHost) bool {
	return r.internalHostWakePredicate().Update(event.UpdateEvent{ObjectOld: oldHost, ObjectNew: newHost})
}

// The For(KIH) predicate of kdex-tech/host-manager#323: generation changes
// wake the reconcile (as GenerationChangedPredicate did), and so does a
// status write this process did not make, so a stale status written by the
// outgoing replica of a roll is recomputed instead of sticking. The
// reconciler's own status writes still never requeue it (#34).
func TestInternalHostWakePredicate(t *testing.T) {
	t.Run("a generation change wakes", func(t *testing.T) {
		r := &KDexInternalHostReconciler{}
		assert.True(t, wakes(r, wakeHost("10", 1, metav1.ConditionTrue), wakeHost("11", 2, metav1.ConditionTrue)))
	})

	t.Run("its own status write does not wake (#34)", func(t *testing.T) {
		r := &KDexInternalHostReconciler{}
		r.ownStatusWrites.record("11")
		assert.False(t, wakes(r, wakeHost("10", 1, metav1.ConditionFalse), wakeHost("11", 1, metav1.ConditionTrue)))
	})

	t.Run("a status write by another replica wakes", func(t *testing.T) {
		r := &KDexInternalHostReconciler{}
		r.ownStatusWrites.record("11")
		assert.True(t, wakes(r, wakeHost("11", 1, metav1.ConditionTrue), wakeHost("12", 1, metav1.ConditionFalse)))
	})

	t.Run("a metadata-only change does not wake", func(t *testing.T) {
		r := &KDexInternalHostReconciler{}
		oldHost := wakeHost("10", 1, metav1.ConditionTrue)
		newHost := wakeHost("11", 1, metav1.ConditionTrue)
		newHost.Annotations = map[string]string{"kdex.dev/poke": "1"}
		assert.False(t, wakes(r, oldHost, newHost))
	})

	t.Run("creates and deletes still wake", func(t *testing.T) {
		p := (&KDexInternalHostReconciler{}).internalHostWakePredicate()
		assert.True(t, p.Create(event.CreateEvent{Object: wakeHost("1", 1, metav1.ConditionTrue)}))
		assert.True(t, p.Delete(event.DeleteEvent{Object: wakeHost("1", 1, metav1.ConditionTrue)}))
	})
}

// Events can arrive after several of this process's writes, so more than the
// last one is remembered; the record is bounded, forgetting the oldest.
func TestOwnStatusWrites_Bounded(t *testing.T) {
	var w ownStatusWrites
	for i := range ownStatusWritesKept + 1 {
		w.record(fmt.Sprint(i))
	}
	assert.False(t, w.contains("0"), "the oldest write is forgotten")
	assert.True(t, w.contains("1"))
	assert.True(t, w.contains(fmt.Sprint(ownStatusWritesKept)))
	assert.False(t, w.contains(""), "an empty resourceVersion is never own")
}

// The #34 pin at the write itself: the resourceVersion the reconciler's
// status write returns is what the predicate later sees on the event, so
// that event never wakes it; a write by any other client does.
func TestInternalHostStatusWrite_RecordsOwnResourceVersion(t *testing.T) {
	ctx := context.Background()
	host := wakeHost("", 1, metav1.ConditionFalse)
	c := fake.NewClientBuilder().
		WithScheme(harvestScheme(t)).
		WithObjects(host).
		WithStatusSubresource(&kdexv1alpha1.KDexInternalHost{}).
		Build()
	r := &KDexInternalHostReconciler{Client: c}

	get := func() *kdexv1alpha1.KDexInternalHost {
		var h kdexv1alpha1.KDexInternalHost
		require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(host), &h))
		return &h
	}

	before := get()
	mine := before.DeepCopy()
	meta.SetStatusCondition(&mine.Status.Conditions, metav1.Condition{
		Type: string(kdexv1alpha1.ConditionTypeReady), Status: metav1.ConditionTrue, Reason: "ReconcileSuccess",
	})
	_, err := r.updateStatus(ctx, mine)
	require.NoError(t, err)
	afterMine := get()
	assert.False(t, wakes(r, before, afterMine), "its own status write must not requeue it (#34)")

	foreign := afterMine.DeepCopy()
	meta.SetStatusCondition(&foreign.Status.Conditions, metav1.Condition{
		Type: string(kdexv1alpha1.ConditionTypeReady), Status: metav1.ConditionFalse, Reason: "Building",
	})
	require.NoError(t, c.Status().Update(ctx, foreign))
	assert.True(t, wakes(r, afterMine, get()), "another writer's status write must wake it (#323)")
}

// stepClock is a test clock that only moves when the test moves it.
type stepClock struct{ t time.Time }

func (c *stepClock) now() time.Time { return c.t }

// Two replicas that compute different statuses wake each other on every
// write (#323). Each damps its own writes to one per second per host, so
// the ping-pong is bounded instead of running at API latency until a pod
// dies, and both still write: neither stalls.
func TestInternalHostStatusWrite_DampsPingPong(t *testing.T) {
	ctx := context.Background()
	host := wakeHost("", 1, metav1.ConditionFalse)
	c := fake.NewClientBuilder().
		WithScheme(harvestScheme(t)).
		WithObjects(host).
		WithStatusSubresource(&kdexv1alpha1.KDexInternalHost{}).
		Build()
	clock := &stepClock{t: time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)}
	a := &KDexInternalHostReconciler{Client: c, now: clock.now}
	b := &KDexInternalHostReconciler{Client: c, now: clock.now}
	replicas := []struct {
		r      *KDexInternalHostReconciler
		reason string
		writes int
	}{{r: a, reason: "ReplicaA"}, {r: b, reason: "ReplicaB"}}

	const step = 50 * time.Millisecond
	const span = 5 * time.Second
	for elapsed := time.Duration(0); elapsed < span; elapsed += step {
		for i := range replicas {
			rep := &replicas[i]
			var current kdexv1alpha1.KDexInternalHost
			require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(host), &current))
			want := current.DeepCopy()
			meta.SetStatusCondition(&want.Status.Conditions, metav1.Condition{
				Type: string(kdexv1alpha1.ConditionTypeReady), Status: metav1.ConditionTrue, Reason: rep.reason,
			})
			if objectStatusEqual(&current.Status, &want.Status) {
				continue
			}
			wait, err := rep.r.updateStatus(ctx, want)
			require.NoError(t, err)
			if wait > 0 {
				assert.LessOrEqual(t, wait, time.Second, "a damped write waits out at most the rest of the second")
				continue
			}
			rep.writes++
		}
		clock.t = clock.t.Add(step)
	}

	for _, rep := range replicas {
		assert.LessOrEqual(t, rep.writes, int(span/time.Second)+1, "%s wrote more than about once a second", rep.reason)
		assert.GreaterOrEqual(t, rep.writes, int(span/time.Second)-1, "%s must still write once its window passes", rep.reason)
	}
}

// Only this process's own writes open the window: a write by another
// replica just before does not delay this one.
func TestInternalHostStatusWrite_ForeignWriteDoesNotDamp(t *testing.T) {
	ctx := context.Background()
	host := wakeHost("", 1, metav1.ConditionFalse)
	c := fake.NewClientBuilder().
		WithScheme(harvestScheme(t)).
		WithObjects(host).
		WithStatusSubresource(&kdexv1alpha1.KDexInternalHost{}).
		Build()
	clock := &stepClock{t: time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)}
	r := &KDexInternalHostReconciler{Client: c, now: clock.now}

	var current kdexv1alpha1.KDexInternalHost
	require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(host), &current))
	foreign := current.DeepCopy()
	meta.SetStatusCondition(&foreign.Status.Conditions, metav1.Condition{
		Type: string(kdexv1alpha1.ConditionTypeReady), Status: metav1.ConditionFalse, Reason: "Foreign",
	})
	require.NoError(t, c.Status().Update(ctx, foreign))

	require.NoError(t, c.Get(ctx, client.ObjectKeyFromObject(host), &current))
	mine := current.DeepCopy()
	meta.SetStatusCondition(&mine.Status.Conditions, metav1.Condition{
		Type: string(kdexv1alpha1.ConditionTypeReady), Status: metav1.ConditionTrue, Reason: "ReconcileSuccess",
	})
	wait, err := r.updateStatus(ctx, mine)
	require.NoError(t, err)
	assert.Zero(t, wait, "the first own write is never damped")
}

// End to end for kdex-tech/host-manager#323: a stale status written by
// another client (the outgoing replica of a roll) must not stick. The
// reconcile wakes on the foreign write and restores Ready.
var _ = Describe("KDexInternalHost stale status from another replica", func() {
	const namespace = "default"
	ctx := context.Background()

	AfterEach(func() {
		cleanupResources(namespace)
	})

	It("restores Ready after a foreign status write sets it False", func() {
		resource := &kdexv1alpha1.KDexInternalHost{
			ObjectMeta: metav1.ObjectMeta{Name: focalHost, Namespace: namespace},
			Spec: kdexv1alpha1.KDexInternalHostSpec{
				KDexHostSpec: kdexv1alpha1.KDexHostSpec{
					BrandName:    "KDex Tech",
					DevMode:      true,
					ModulePolicy: kdexv1alpha1.LooseModulePolicy,
					Organization: "KDex Tech Inc.",
					Routing:      kdexv1alpha1.Routing{Domains: []string{"foo.bar"}},
				},
			},
		}
		Expect(k8sClient.Create(ctx, resource)).To(Succeed())
		assertResourceReady(ctx, k8sClient, focalHost, namespace, &kdexv1alpha1.KDexInternalHost{}, true)

		key := types.NamespacedName{Name: focalHost, Namespace: namespace}
		Eventually(func(g Gomega) {
			var stale kdexv1alpha1.KDexInternalHost
			g.Expect(k8sClient.Get(ctx, key, &stale)).To(Succeed())
			kdexv1alpha1.SetConditions(
				&stale.Status.Conditions,
				kdexv1alpha1.ConditionStatuses{
					Degraded:    metav1.ConditionFalse,
					Progressing: metav1.ConditionTrue,
					Ready:       metav1.ConditionFalse,
				},
				kdexv1alpha1.ConditionReasonReconciling,
				"functions registered; waiting for packages image",
			)
			g.Expect(k8sClient.Status().Update(ctx, &stale)).To(Succeed())
		}).Should(Succeed())

		assertResourceReady(ctx, k8sClient, focalHost, namespace, &kdexv1alpha1.KDexInternalHost{}, true)
	})

	// The integrity pin for #323's own-write record: a reconcile right after
	// one that wrote, with nothing changed, computes the same status and
	// writes nothing, so no status attribute varies between identical
	// reconciles and an own event that beats its record costs one no-op pass,
	// not a loop. The clock moves past the write damping so that a differing
	// status could not hide behind it.
	It("writes no status on a reconcile right after its own write", func() {
		resource := &kdexv1alpha1.KDexInternalHost{
			ObjectMeta: metav1.ObjectMeta{Name: focalHost, Namespace: namespace},
			Spec: kdexv1alpha1.KDexInternalHostSpec{
				KDexHostSpec: kdexv1alpha1.KDexHostSpec{
					BrandName:    "KDex Tech",
					DevMode:      true,
					ModulePolicy: kdexv1alpha1.LooseModulePolicy,
					Organization: "KDex Tech Inc.",
					Routing:      kdexv1alpha1.Routing{Domains: []string{"foo.bar"}},
				},
			},
		}
		Expect(k8sClient.Create(ctx, resource)).To(Succeed())
		assertResourceReady(ctx, k8sClient, focalHost, namespace, &kdexv1alpha1.KDexInternalHost{}, true)

		var writes, landed atomic.Int32
		clock := &stepClock{t: time.Now()}
		r := &KDexInternalHostReconciler{
			Client:              countingStatusClient{Client: managerClient, writes: &writes, landed: &landed},
			Configuration:       configuration.LoadConfiguration("/config.yaml", scheme.Scheme),
			ControllerNamespace: namespace,
			FocalHost:           focalHost,
			HostHandler:         hostHandler,
			Port:                8090,
			RequeueDelay:        2 * time.Second,
			Scheme:              k8sClient.Scheme(),
			ServiceName:         focalHost,
			now:                 clock.now,
		}
		key := types.NamespacedName{Name: focalHost, Namespace: namespace}
		req := ctrl.Request{NamespacedName: key}
		cacheCaughtUp := func(g Gomega) {
			var live, cached kdexv1alpha1.KDexInternalHost
			g.Expect(k8sClient.Get(ctx, key, &live)).To(Succeed())
			g.Expect(managerClient.Get(ctx, key, &cached)).To(Succeed())
			g.Expect(cached.ResourceVersion).To(Equal(live.ResourceVersion))
		}

		// Make the first pass write: another client leaves a stale status.
		// The suite's own reconciler races to restore it, so retry until
		// this reconciler's write is the one that lands.
		Eventually(func(g Gomega) {
			clock.t = clock.t.Add(2 * ownStatusWriteInterval)
			var stale kdexv1alpha1.KDexInternalHost
			g.Expect(k8sClient.Get(ctx, key, &stale)).To(Succeed())
			kdexv1alpha1.SetConditions(
				&stale.Status.Conditions,
				kdexv1alpha1.ConditionStatuses{
					Degraded:    metav1.ConditionFalse,
					Progressing: metav1.ConditionTrue,
					Ready:       metav1.ConditionFalse,
				},
				kdexv1alpha1.ConditionReasonReconciling,
				"stale status from another replica",
			)
			g.Expect(k8sClient.Status().Update(ctx, &stale)).To(Succeed())
			Eventually(cacheCaughtUp).Should(Succeed())
			landed.Store(0)
			_, err := r.Reconcile(ctx, req)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(landed.Load()).To(BeNumerically(">", 0), "the first pass must write")
		}).WithTimeout(30 * time.Second).Should(Succeed())
		Eventually(cacheCaughtUp).Should(Succeed())

		clock.t = clock.t.Add(2 * ownStatusWriteInterval)
		writes.Store(0)
		res, err := r.Reconcile(ctx, req)
		Expect(err).NotTo(HaveOccurred())
		Expect(writes.Load()).To(BeZero(), "nothing changed, so the second pass must not write")
		Expect(res.RequeueAfter).To(BeNumerically("<=", r.RequeueDelay))
	})
})

// countingStatusClient counts KDexInternalHost status writes: every attempt
// in writes, and those that succeeded in landed.
type countingStatusClient struct {
	client.Client
	writes, landed *atomic.Int32
}

func (c countingStatusClient) Status() client.SubResourceWriter {
	return countingStatusWriter{SubResourceWriter: c.Client.Status(), writes: c.writes, landed: c.landed}
}

type countingStatusWriter struct {
	client.SubResourceWriter
	writes, landed *atomic.Int32
}

func (w countingStatusWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	_, isHost := obj.(*kdexv1alpha1.KDexInternalHost)
	if isHost {
		w.writes.Add(1)
	}
	err := w.SubResourceWriter.Update(ctx, obj, opts...)
	if isHost && err == nil {
		w.landed.Add(1)
	}
	return err
}
