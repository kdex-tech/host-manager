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
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"github.com/kdex-tech/host-manager/internal"
)

// builtJobFixture runs one full IPR reconcile against a fake client holding
// the focal host, the IPR, its current-generation packages Job and the given
// pods, plus a superseded Job from the previous generation. Every status
// write is recorded so a test can assert the IPR never passed through
// Degraded, not just where it settled.
type builtJobFixture struct {
	c        client.Client
	job      *batchv1.Job
	priorJob *batchv1.Job
	writes   []kdexv1alpha1.KDexInternalPackageReferences
	res      ctrl.Result
}

func runBuiltJobReconcile(t *testing.T, recordedImage string, job *batchv1.Job, pods ...*corev1.Pod) *builtJobFixture {
	t.Helper()
	f := &builtJobFixture{job: job}

	ipr := harvestIPR()
	ipr.Spec.HostRef.Name = ipr.Name
	ipr.Status.Attributes["image"] = recordedImage

	host := &kdexv1alpha1.KDexInternalHost{
		ObjectMeta: metav1.ObjectMeta{Name: ipr.Name, Namespace: ipr.Namespace},
	}

	f.priorJob = harvestJob(1, 0, nil)
	f.priorJob.Name = "rsi-dev-packages-448"
	f.priorJob.UID = "uid-rsi-dev-packages-448"
	f.priorJob.Labels = map[string]string{
		internal.LABEL_APP: internal.APP_PACKAGES, internal.LABEL_PACKAGES: ipr.Name, internal.ANNOTATION_GENERATION: "448",
	}

	objs := append(harvestObjs(job, pods...), ipr, host, f.priorJob)
	f.c = fake.NewClientBuilder().
		WithScheme(harvestScheme(t)).
		WithObjects(objs...).
		WithStatusSubresource(&kdexv1alpha1.KDexInternalPackageReferences{}).
		WithInterceptorFuncs(interceptor.Funcs{
			SubResourceUpdate: func(ctx context.Context, c client.Client, sub string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
				if written, ok := obj.(*kdexv1alpha1.KDexInternalPackageReferences); ok {
					f.writes = append(f.writes, *written.DeepCopy())
				}
				return c.SubResource(sub).Update(ctx, obj, opts...)
			},
		}).
		Build()

	r := &KDexInternalPackageReferencesReconciler{
		Client:              f.c,
		ControllerNamespace: ipr.Namespace,
		FocalHost:           ipr.Name,
		RequeueDelay:        time.Second,
		Scheme:              f.c.Scheme(),
	}
	res, err := r.Reconcile(context.Background(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(ipr)})
	require.NoError(t, err)
	f.res = res
	return f
}

func (f *builtJobFixture) ipr(t *testing.T) *kdexv1alpha1.KDexInternalPackageReferences {
	t.Helper()
	var ipr kdexv1alpha1.KDexInternalPackageReferences
	require.NoError(t, f.c.Get(context.Background(), client.ObjectKey{Namespace: "dev", Name: "rsi-dev"}, &ipr))
	return &ipr
}

// Regression for kdex-tech/host-manager#323: on a roll, the current
// generation's packages Job still existed and was Succeeded, but its pods had
// been garbage-collected. The image for this generation was already recorded
// in status, so there was nothing to harvest, yet the reconcile took the
// no-pod rebuild path and flipped the IPR Degraded/Ready=False for one pass.
// The KDexInternalHost of the outgoing replica read that blip and wrote a
// status that stuck. The IPR must stay Ready, never Degraded, and superseded
// Jobs are still GC'd.
func TestReconcilePackages_BuiltGenerationWithPodlessJobStaysReady(t *testing.T) {
	done := harvestNow.Add(-time.Hour)
	recorded := "reg.example/rsi-dev/packages:449@" + harvestGoodDigest
	f := runBuiltJobReconcile(t, recorded, harvestJob(1, 0, &done))

	for i, w := range f.writes {
		assert.False(t, meta.IsStatusConditionTrue(w.Status.Conditions, string(kdexv1alpha1.ConditionTypeDegraded)),
			"status write %d went Degraded: %v", i, w.Status.Conditions)
	}
	ipr := f.ipr(t)
	ready := meta.FindStatusCondition(ipr.Status.Conditions, string(kdexv1alpha1.ConditionTypeReady))
	require.NotNil(t, ready)
	assert.Equal(t, metav1.ConditionTrue, ready.Status)
	assert.Contains(t, ready.Message, "already built for current generation")
	assert.False(t, meta.IsStatusConditionTrue(ipr.Status.Conditions, string(kdexv1alpha1.ConditionTypeDegraded)))
	assert.Equal(t, recorded, ipr.Status.Attributes["image"], "the recorded image is kept")
	assert.Zero(t, f.res.RequeueAfter, "nothing left to wait for")
	assert.False(t, jobExists(t, f.c, f.priorJob), "superseded Jobs are GC'd")
	// cleanupJobs keeps the current generation's Job (as after any good
	// harvest); with the image recorded it is inert.
	assert.True(t, jobExists(t, f.c, f.job))
}

// Control for #323: the same pod-less Succeeded Job when this generation's
// image is NOT recorded still rebuilds (#301): Degraded, Job deleted.
func TestReconcilePackages_UnbuiltGenerationWithPodlessJobRebuilds(t *testing.T) {
	done := harvestNow.Add(-time.Hour)
	f := runBuiltJobReconcile(t, "reg.example/rsi-dev/packages:448@"+harvestGoodDigest, harvestJob(1, 0, &done))

	ipr := f.ipr(t)
	assert.Contains(t, degradedMessage(t, ipr.Status.Conditions), "no succeeded pod found for job")
	assert.Positive(t, f.res.RequeueAfter)
	assert.False(t, jobExists(t, f.c, f.job), "the pod-less Job is deleted so the next pass rebuilds")
}

// A real generation bump changes the recorded tag, so a Succeeded Job for the
// new generation is harvested normally (#323 must not skip genuine builds).
func TestReconcilePackages_GenerationBumpStillHarvests(t *testing.T) {
	done := harvestNow.Add(-time.Minute)
	pod := harvestPod("rsi-dev-packages-449-nflq5", corev1.PodSucceeded, harvestNow.Add(-5*time.Minute), harvestGoodDigest, harvestImportmap)
	f := runBuiltJobReconcile(t, "reg.example/rsi-dev/packages:448@"+harvestGoodDigest, harvestJob(1, 0, &done), pod)

	ipr := f.ipr(t)
	assert.Equal(t, "/rsi-dev/packages:449@"+harvestGoodDigest, ipr.Status.Attributes["image"])
	assert.Equal(t, harvestImportmap, ipr.Status.Attributes["importmap"])
	ready := meta.FindStatusCondition(ipr.Status.Conditions, string(kdexv1alpha1.ConditionTypeReady))
	require.NotNil(t, ready)
	assert.Equal(t, metav1.ConditionTrue, ready.Status)
	assert.Equal(t, "Reconciliation successful, package image ready", ready.Message)
}
