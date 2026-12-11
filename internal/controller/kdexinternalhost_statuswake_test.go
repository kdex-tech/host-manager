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
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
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
	require.NoError(t, r.updateStatus(ctx, mine))
	afterMine := get()
	assert.False(t, wakes(r, before, afterMine), "its own status write must not requeue it (#34)")

	foreign := afterMine.DeepCopy()
	meta.SetStatusCondition(&foreign.Status.Conditions, metav1.Condition{
		Type: string(kdexv1alpha1.ConditionTypeReady), Status: metav1.ConditionFalse, Reason: "Building",
	})
	require.NoError(t, c.Status().Update(ctx, foreign))
	assert.True(t, wakes(r, afterMine, get()), "another writer's status write must wake it (#323)")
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
})
