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

	"github.com/go-logr/logr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	ctrl "sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/kdex-tech/host-manager/internal"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/host"
)

const (
	warmupHost      = "warm"
	warmupNamespace = "warm-ns"
)

// warmupReconciler is a focal-host reconciler whose KDexInternalHost lists a
// login utility page the host handler has not registered yet: the state of
// every cold start, when the host reconcile wins the race with the utility
// page reconcile.
func warmupReconciler(t *testing.T, hh *host.HostHandler, clock *stepClock) *KDexInternalHostReconciler {
	t.Helper()
	kih := &kdexv1alpha1.KDexInternalHost{
		ObjectMeta: metav1.ObjectMeta{Name: warmupHost, Namespace: warmupNamespace},
		Spec: kdexv1alpha1.KDexInternalHostSpec{KDexHostSpec: kdexv1alpha1.KDexHostSpec{
			Routing: kdexv1alpha1.Routing{Domains: []string{"warm.example"}},
		}},
	}
	login := &kdexv1alpha1.KDexInternalUtilityPage{
		ObjectMeta: metav1.ObjectMeta{Name: "warm-login", Namespace: warmupNamespace},
		Spec: kdexv1alpha1.KDexInternalUtilityPageSpec{
			KDexUtilityPageSpec: kdexv1alpha1.KDexUtilityPageSpec{Type: kdexv1alpha1.LoginUtilityPageType},
			HostRef:             corev1.LocalObjectReference{Name: warmupHost},
		},
	}
	c := fake.NewClientBuilder().
		WithScheme(harvestScheme(t)).
		WithObjects(kih, login).
		WithStatusSubresource(&kdexv1alpha1.KDexInternalHost{}).
		WithIndex(&kdexv1alpha1.KDexInternalUtilityPage{}, internal.HOST_INDEX_KEY, func(o client.Object) []string {
			return []string{o.(*kdexv1alpha1.KDexInternalUtilityPage).Spec.HostRef.Name}
		}).
		Build()
	return &KDexInternalHostReconciler{
		Client:              c,
		ControllerNamespace: warmupNamespace,
		FocalHost:           warmupHost,
		HostHandler:         hh,
		RequeueDelay:        15 * time.Second,
		Scheme:              c.Scheme(),
		now:                 clock.now,
	}
}

func warmupHostHandler(t *testing.T) *host.HostHandler {
	t.Helper()
	cm, err := cache.NewCacheManager("", warmupHost, nil)
	require.NoError(t, err)
	return host.NewHostHandler(nil, warmupHost, warmupNamespace, logr.Discard(), cm)
}

func reconcileWarmup(t *testing.T, r *KDexInternalHostReconciler) time.Duration {
	t.Helper()
	res, err := r.Reconcile(context.Background(), ctrl.Request{
		NamespacedName: types.NamespacedName{Name: warmupHost, Namespace: warmupNamespace},
	})
	require.NoError(t, err)
	return res.RequeueAfter
}

// On a cold start the first host reconcile usually runs before the utility
// pages register, and used to wait the full RequeueDelay (15 s) before
// trying again: most of the 15-20 s before a restarted pod went ready
// (#325). Until the host first loads it retries after warmupRequeueDelay.
func TestInternalHostWarmup_RetriesSoonBeforeTheHostLoads(t *testing.T) {
	clock := &stepClock{t: time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)}
	r := warmupReconciler(t, warmupHostHandler(t), clock)

	assert.Equal(t, warmupRequeueDelay, reconcileWarmup(t, r))
	clock.t = clock.t.Add(10 * time.Second)
	assert.Equal(t, warmupRequeueDelay, reconcileWarmup(t, r), "still warming up")
}

// A utility page that never registers (a broken reference) must not keep
// the host reconciling every second for good: past warmupWindow the wait is
// RequeueDelay again.
func TestInternalHostWarmup_FastRetryIsBounded(t *testing.T) {
	clock := &stepClock{t: time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)}
	r := warmupReconciler(t, warmupHostHandler(t), clock)

	require.Equal(t, warmupRequeueDelay, reconcileWarmup(t, r))
	clock.t = clock.t.Add(warmupWindow)
	assert.Equal(t, r.RequeueDelay, reconcileWarmup(t, r))
}

// Once the host has loaded, a utility page that goes missing is a change
// to wait out, not a warm-up: RequeueDelay as before.
func TestInternalHostWarmup_LoadedHostWaitsRequeueDelay(t *testing.T) {
	clock := &stepClock{t: time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)}
	hh := warmupHostHandler(t)
	hh.SetHost(context.Background(), &kdexv1alpha1.KDexHostSpec{DefaultLang: "en"}, nil,
		nil, nil, nil, "", nil, nil, &auth.Exchanger{}, &auth.Config{}, "http", nil, time.Now())
	r := warmupReconciler(t, hh, clock)

	assert.Equal(t, r.RequeueDelay, reconcileWarmup(t, r))
}
