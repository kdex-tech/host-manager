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
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/kdex-tech/host-manager/internal"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/cache"
)

// A KDexRole or KDexRoleBinding edit bumps the grant generation after the
// host swap, gated on a digest of both tables, and never on the first build
// in this process (#319).

func grantRole(name, host string, rules ...kdexv1alpha1.PolicyRule) *kdexv1alpha1.KDexRole {
	return &kdexv1alpha1.KDexRole{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: conflictNamespace},
		Spec: kdexv1alpha1.KDexRoleSpec{
			HostRef: corev1.LocalObjectReference{Name: host},
			Rules:   rules,
		},
	}
}

func grantBinding(name, host, subject string, roles ...string) *kdexv1alpha1.KDexRoleBinding {
	return &kdexv1alpha1.KDexRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: conflictNamespace},
		Spec: kdexv1alpha1.KDexRoleBindingSpec{
			HostRef: corev1.LocalObjectReference{Name: host},
			Subject: subject,
			Roles:   roles,
		},
	}
}

var (
	pagesRead   = kdexv1alpha1.PolicyRule{Resources: []string{"pages"}, Verbs: []string{"read"}}
	pagesUpdate = kdexv1alpha1.PolicyRule{Resources: []string{"pages"}, Verbs: []string{"update"}}
	rolesScope  = kdexv1alpha1.PolicyRule{Scopes: []string{"roles_create"}}
)

// grantTablesOf compiles the focal host's tables from objs, as the reconcile
// does with auth.NewRoleProvider.
func grantTablesOf(t *testing.T, objs ...client.Object) grantTables {
	t.Helper()
	c := fake.NewClientBuilder().
		WithScheme(conflictScheme(t)).
		WithIndex(&kdexv1alpha1.KDexRole{}, internal.HOST_INDEX_KEY, byHostRef).
		WithIndex(&kdexv1alpha1.KDexRoleBinding{}, internal.HOST_INDEX_KEY, byHostRef).
		WithObjects(objs...).
		Build()
	rp, err := auth.NewRoleProvider(context.Background(), c, conflictHost, conflictNamespace, nil)
	require.NoError(t, err)
	return rp
}

func TestGrantTablesChanged(t *testing.T) {
	base := func() []client.Object {
		return []client.Object{
			grantRole("viewer", conflictHost, pagesRead, rolesScope),
			grantRole("admin", conflictHost, pagesUpdate),
			grantBinding("alice", conflictHost, "alice", "viewer"),
			grantBinding("admins", conflictHost, "/^admin-.*$/", "admin"),
		}
	}
	var d grantTablesDigest

	assert.False(t, d.changed(grantTablesOf(t, base()...)), "the first build in this process never bumps")
	assert.False(t, d.changed(grantTablesOf(t, base()...)), "the same tables")

	reordered := base()
	reordered[0], reordered[3] = reordered[3], reordered[0]
	reordered[1], reordered[2] = reordered[2], reordered[1]
	assert.False(t, d.changed(grantTablesOf(t, reordered...)), "the cache listing the same tables in another order")

	rulesReordered := base()
	rulesReordered[0] = grantRole("viewer", conflictHost, rolesScope, pagesRead)
	assert.False(t, d.changed(grantTablesOf(t, rulesReordered...)), "a role's rules in another order grant the same")

	otherHost := append(base(), grantRole("elsewhere", "other", pagesUpdate),
		grantBinding("bob-elsewhere", "other", "bob", "elsewhere"))
	assert.False(t, d.changed(grantTablesOf(t, otherHost...)), "another host's roles and bindings")

	ruleEdit := base()
	ruleEdit[0] = grantRole("viewer", conflictHost, pagesUpdate, rolesScope)
	assert.True(t, d.changed(grantTablesOf(t, ruleEdit...)), "a role rule edit")
	assert.False(t, d.changed(grantTablesOf(t, ruleEdit...)), "settles on the edited tables")

	assert.True(t, d.changed(grantTablesOf(t, base()...)), "the edit reverted")

	subjectAdd := append(base(), grantBinding("bob", conflictHost, "bob", "viewer"))
	assert.True(t, d.changed(grantTablesOf(t, subjectAdd...)), "a binding subject added")

	subjectEdit := base()
	subjectEdit[2] = grantBinding("alice", conflictHost, "alicia", "viewer")
	assert.True(t, d.changed(grantTablesOf(t, subjectEdit...)), "a binding subject edited")

	roleDelete := base()[1:]
	assert.True(t, d.changed(grantTablesOf(t, roleDelete...)), "a role deleted")

	bindingDelete := base()[:3]
	assert.True(t, d.changed(grantTablesOf(t, bindingDelete...)), "a binding deleted")
}

// grantGeneration reads the shared grant generation the Exchanger keeps in
// the "session-grant-gen" cache under "current" (auth.grantGenKey). found
// is false until the first bump.
func grantGeneration(t *testing.T, r *KDexInternalHostReconciler) (string, bool) {
	t.Helper()
	gen, found, _, err := r.HostHandler.GetCacheManager().
		GetCache("session-grant-gen", cache.CacheOptions{Uncycled: true}).
		Get(context.Background(), "current")
	require.NoError(t, err)
	return gen, found
}

// The reconciler-level check: a real Reconcile, with a real HostHandler and
// cache manager over a fake client. The first pass in the process builds
// the host and must not bump; an unchanged pass must not bump; a binding
// added, a role edited and a role deleted each bump, after the swap.
func TestInternalHostReconcile_RoleOrBindingChangeBumpsGrantGeneration(t *testing.T) {
	var conflicts atomic.Int32
	r, c := conflictReconciler(t, &conflicts, grantRole("viewer", conflictHost, pagesRead))
	ctx := context.Background()

	_, err := reconcileConflictHost(t, r)
	require.NoError(t, err)
	assertStillReady(t, c)
	_, found := grantGeneration(t, r)
	assert.False(t, found, "the first build in this process does not bump: a restart must not invalidate grants fleet-wide")

	_, err = reconcileConflictHost(t, r)
	require.NoError(t, err)
	_, found = grantGeneration(t, r)
	assert.False(t, found, "an unchanged reconcile does not bump")

	require.NoError(t, c.Create(ctx, grantBinding("alice", conflictHost, "alice", "viewer")))
	_, err = reconcileConflictHost(t, r)
	require.NoError(t, err)
	afterBinding, found := grantGeneration(t, r)
	require.True(t, found, "a KDexRoleBinding added bumps the generation")

	_, err = reconcileConflictHost(t, r)
	require.NoError(t, err)
	gen, _ := grantGeneration(t, r)
	assert.Equal(t, afterBinding, gen, "the next unchanged reconcile does not bump again")

	var role kdexv1alpha1.KDexRole
	require.NoError(t, c.Get(ctx, client.ObjectKey{Name: "viewer", Namespace: conflictNamespace}, &role))
	role.Spec.Rules = []kdexv1alpha1.PolicyRule{pagesUpdate}
	require.NoError(t, c.Update(ctx, &role))
	_, err = reconcileConflictHost(t, r)
	require.NoError(t, err)
	afterRoleEdit, _ := grantGeneration(t, r)
	assert.NotEqual(t, afterBinding, afterRoleEdit, "a KDexRole rule edit bumps the generation")

	require.NoError(t, c.Delete(ctx, &role))
	_, err = reconcileConflictHost(t, r)
	require.NoError(t, err)
	afterRoleDelete, _ := grantGeneration(t, r)
	assert.NotEqual(t, afterRoleEdit, afterRoleDelete, "a KDexRole delete bumps the generation")
	assertStillReady(t, c)
}
