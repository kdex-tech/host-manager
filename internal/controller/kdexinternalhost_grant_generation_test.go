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
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/kdex-tech/dmapper"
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

// Any grant input change bumps the grant generation after the host swap: the
// host's KDexRoles and KDexRoleBindings, the lookup sources wired into the
// role provider, and the host's claimMappings. It is gated on a digest of
// all of them, never bumps on the first build in this process, and a failed
// bump is retried by the next reconcile (#319).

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

// tablesDigest is the grant-input digest of objs' tables alone.
func tablesDigest(t *testing.T, objs ...client.Object) string {
	t.Helper()
	return grantInputsDigest(grantTablesOf(t, objs...), nil, nil)
}

func TestGrantTablesDigest_MovedAndCommit(t *testing.T) {
	base := func() []client.Object {
		return []client.Object{
			grantRole("viewer", conflictHost, pagesRead, rolesScope),
			grantRole("admin", conflictHost, pagesUpdate),
			grantBinding("alice", conflictHost, "alice", "viewer"),
			grantBinding("admins", conflictHost, "/^admin-.*$/", "admin"),
		}
	}
	var d grantTablesDigest
	// step is a reconcile whose bump succeeds: it commits what it saw.
	step := func(objs ...client.Object) bool {
		digest := tablesDigest(t, objs...)
		moved := d.moved(digest)
		d.commit(digest)
		return moved
	}

	assert.False(t, step(base()...), "the first build in this process never bumps")
	assert.False(t, step(base()...), "the same tables")

	reordered := base()
	reordered[0], reordered[3] = reordered[3], reordered[0]
	reordered[1], reordered[2] = reordered[2], reordered[1]
	assert.False(t, step(reordered...), "the cache listing the same tables in another order")

	rulesReordered := base()
	rulesReordered[0] = grantRole("viewer", conflictHost, rolesScope, pagesRead)
	assert.False(t, step(rulesReordered...), "a role's rules in another order grant the same")

	otherHost := append(base(), grantRole("elsewhere", "other", pagesUpdate),
		grantBinding("bob-elsewhere", "other", "bob", "elsewhere"))
	assert.False(t, step(otherHost...), "another host's roles and bindings")

	ruleEdit := base()
	ruleEdit[0] = grantRole("viewer", conflictHost, pagesUpdate, rolesScope)
	assert.True(t, step(ruleEdit...), "a role rule edit")
	assert.False(t, step(ruleEdit...), "settles on the edited tables")

	assert.True(t, step(base()...), "the edit reverted")

	subjectAdd := append(base(), grantBinding("bob", conflictHost, "bob", "viewer"))
	assert.True(t, step(subjectAdd...), "a binding subject added")

	subjectEdit := base()
	subjectEdit[2] = grantBinding("alice", conflictHost, "alicia", "viewer")
	assert.True(t, step(subjectEdit...), "a binding subject edited")

	roleDelete := base()[1:]
	assert.True(t, step(roleDelete...), "a role deleted")

	bindingDelete := base()[:3]
	assert.True(t, step(bindingDelete...), "a binding deleted")
}

// A digest that moved stays moved until it is committed: a reconcile whose
// bump failed commits nothing, so the next one bumps again.
func TestGrantTablesDigest_UncommittedMoveStaysMoved(t *testing.T) {
	var d grantTablesDigest
	before := tablesDigest(t, grantRole("viewer", conflictHost, pagesRead))
	after := tablesDigest(t, grantRole("viewer", conflictHost, pagesUpdate))

	assert.False(t, d.moved(before), "the first build in this process never bumps")
	assert.False(t, d.moved(after), "still the first build: nothing was committed to compare against")
	d.commit(before)

	assert.True(t, d.moved(after), "a role rule edit")
	assert.True(t, d.moved(after), "the bump failed and nothing was committed: still moved")
	d.commit(after)
	assert.False(t, d.moved(after), "committed after the bump landed")
}

func grantSecret(name, secretType string, data map[string]string) *corev1.Secret {
	s := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: conflictNamespace,
			Labels:    map[string]string{"grant-test": "yes"},
		},
		Data: map[string][]byte{},
	}
	for k, v := range data {
		s.Data[k] = []byte(v)
	}
	if secretType != "" {
		s.Annotations = map[string]string{"kdex.dev/secret-type": secretType}
	}
	if secretType == auth.HTTPLookupSecretType {
		s.Annotations["kdex.dev/active-key"] = "true"
	}
	return s
}

func withResourceVersion(s *corev1.Secret, rv string) corev1.Secret {
	out := *s.DeepCopy()
	out.ResourceVersion = rv
	return out
}

// The lookup sources move the digest by identity and resourceVersion, in
// any order; the claimMappings move it by content.
func TestGrantInputsDigest_LookupSourcesAndClaimMappings(t *testing.T) {
	tables := grantTablesOf(t, grantRole("viewer", conflictHost, pagesRead))
	ldap := grantSecret("ldap", "ldap", map[string]string{"addr": "ldap://a"})
	subject := grantSecret("alice", "subject", map[string]string{"sub": "alice", "password": "pw"})
	lookups := []corev1.Secret{withResourceVersion(ldap, "1"), withResourceVersion(subject, "1")}
	rules := []dmapper.MappingRule{{SourceExpression: "self.email", TargetPropPath: "mail"}}
	base := grantInputsDigest(tables, lookups, rules)

	assert.Equal(t, base, grantInputsDigest(tables, []corev1.Secret{lookups[1], lookups[0]}, rules),
		"the same lookup sources in another order")
	assert.NotEqual(t, base, grantInputsDigest(tables, []corev1.Secret{withResourceVersion(ldap, "2"), lookups[1]}, rules),
		"a lookup Secret's new resourceVersion")
	assert.NotEqual(t, base, grantInputsDigest(tables, lookups[:1], rules), "a lookup Secret removed")
	renamed := withResourceVersion(subject, "1")
	renamed.Name = "alicia"
	assert.NotEqual(t, base, grantInputsDigest(tables, []corev1.Secret{lookups[0], renamed}, rules), "a lookup Secret renamed")

	assert.NotEqual(t, base, grantInputsDigest(tables, lookups,
		[]dmapper.MappingRule{{SourceExpression: "self.email", TargetPropPath: "email"}}), "a claimMappings target edited")
	assert.NotEqual(t, base, grantInputsDigest(tables, lookups, nil), "the claimMappings removed")
	assert.NotEqual(t, base, grantInputsDigest(tables, lookups, append(rules,
		dmapper.MappingRule{SourceExpression: "self.sub", TargetPropPath: "user"})), "a claimMappings rule added")

	assert.NotEqual(t, base, grantInputsDigest(grantTablesOf(t, grantRole("viewer", conflictHost, pagesUpdate)), lookups, rules),
		"the role tables still move it")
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

// bumpRecorder stands in for the reconciler's grant bump. It records, for
// every bump, whether the host handler was already serving the Exchanger
// being bumped (SetHost had run), then bumps for real unless failing is set.
type bumpRecorder struct {
	r         *KDexInternalHostReconciler
	failing   atomic.Bool
	servedNew []bool
}

var errBumpWriteFailed = errors.New("the shared cache is down")

func (b *bumpRecorder) bump(ctx context.Context, ex *auth.Exchanger) error {
	b.servedNew = append(b.servedNew, b.r.HostHandler.AuthExchanger() == ex)
	if b.failing.Load() {
		return errBumpWriteFailed
	}
	return ex.TryBumpGrantGeneration(ctx)
}

func recordBumps(r *KDexInternalHostReconciler) *bumpRecorder {
	b := &bumpRecorder{r: r}
	r.grantBump = b.bump
	return b
}

// The bump must come after SetHost: a bump before the swap would let a
// request re-resolve against the old provider and cache its grants under the
// new generation. The seam sees whether the handler already serves the
// Exchanger it is asked to bump.
func TestInternalHostReconcile_GrantBumpComesAfterSetHost(t *testing.T) {
	var conflicts atomic.Int32
	r, c := conflictReconciler(t, &conflicts, grantRole("viewer", conflictHost, pagesRead))
	b := recordBumps(r)

	_, err := reconcileConflictHost(t, r)
	require.NoError(t, err)
	require.Empty(t, b.servedNew, "the first build does not bump")

	require.NoError(t, c.Create(context.Background(), grantBinding("alice", conflictHost, "alice", "viewer")))
	_, err = reconcileConflictHost(t, r)
	require.NoError(t, err)
	require.Len(t, b.servedNew, 1, "a KDexRoleBinding added bumps once")
	assert.True(t, b.servedNew[0], "the bump runs after SetHost installed the new Exchanger")
}

// A bump whose generation write fails commits nothing and requeues, so the
// next reconcile bumps again; once a bump lands, it settles.
func TestInternalHostReconcile_FailedGrantBumpIsRetried(t *testing.T) {
	var conflicts atomic.Int32
	r, c := conflictReconciler(t, &conflicts, grantRole("viewer", conflictHost, pagesRead))
	b := recordBumps(r)

	_, err := reconcileConflictHost(t, r)
	require.NoError(t, err)

	require.NoError(t, c.Create(context.Background(), grantBinding("alice", conflictHost, "alice", "viewer")))
	b.failing.Store(true)
	res, err := reconcileConflictHost(t, r)
	require.NoError(t, err, "a failed bump does not fail the reconcile")
	require.Len(t, b.servedNew, 1, "the binding add bumps")
	assert.Positive(t, res.RequeueAfter, "a failed bump requeues so the retry comes soon")
	assertStillReady(t, c)
	_, found := grantGeneration(t, r)
	require.False(t, found, "the failed bump wrote no generation")

	b.failing.Store(false)
	_, err = reconcileConflictHost(t, r)
	require.NoError(t, err)
	assert.Len(t, b.servedNew, 2, "the next reconcile retries the bump")
	_, found = grantGeneration(t, r)
	assert.True(t, found, "the retried bump lands")

	_, err = reconcileConflictHost(t, r)
	require.NoError(t, err)
	assert.Len(t, b.servedNew, 2, "once a bump landed, an unchanged reconcile does not bump")
}

// authHost gives the focal host auth with claimMappings and a secret
// selector, so the reconcile wires lookups and a claim mapper.
func authHost(t *testing.T, c client.Client) {
	t.Helper()
	ih := storedConflictHost(t, c)
	ih.Spec.SecretSelector = &metav1.LabelSelector{MatchLabels: map[string]string{"grant-test": "yes"}}
	ih.Spec.Auth = &kdexv1alpha1.Auth{
		ClaimMappings: []dmapper.MappingRule{{SourceExpression: "self.sub", TargetPropPath: "user"}},
	}
	require.NoError(t, c.Update(context.Background(), ih))
}

// lookupSecrets are one of each lookup source the reconcile wires into the
// role provider, and one selected Secret that is no lookup source.
func lookupSecrets() []client.Object {
	return []client.Object{
		grantSecret("ldap", "ldap", map[string]string{"addr": "ldap://ldap.example", "user-filter": "(uid=%s)"}),
		grantSecret("alice", "subject", map[string]string{"sub": "alice", "password": "pw"}),
		grantSecret("http-lookup", auth.HTTPLookupSecretType, map[string]string{
			"url":           "http://lookup.example/check",
			"shared-secret": strings.Repeat("s", 32),
		}),
		grantSecret("unrelated", "", map[string]string{"note": "not a lookup source"}),
	}
}

// grantInputsReconciler is an auth host with every lookup source, built and
// settled: the first build and an unchanged pass, neither bumping.
func grantInputsReconciler(t *testing.T) (*KDexInternalHostReconciler, client.Client, *bumpRecorder) {
	t.Helper()
	var conflicts atomic.Int32
	r, c := conflictReconciler(t, &conflicts, append(lookupSecrets(), grantRole("viewer", conflictHost, pagesRead))...)
	authHost(t, c)
	b := recordBumps(r)
	for range 2 {
		_, err := reconcileConflictHost(t, r)
		require.NoError(t, err)
	}
	require.Empty(t, b.servedNew, "neither the first build nor an unchanged pass bumps")
	assertStillReady(t, c)
	return r, c, b
}

func editSecret(t *testing.T, c client.Client, name, key, value string) {
	t.Helper()
	var s corev1.Secret
	require.NoError(t, c.Get(context.Background(), client.ObjectKey{Name: name, Namespace: conflictNamespace}, &s))
	s.Data[key] = []byte(value)
	require.NoError(t, c.Update(context.Background(), &s))
}

func TestInternalHostReconcile_LookupSecretChangeBumpsGrantGeneration(t *testing.T) {
	for _, tc := range []struct {
		secret, key, value string
	}{
		{"ldap", "base-dn", "dc=example,dc=com"},
		{"alice", "groups", "admins"},
		{"http-lookup", "resolve-url", "http://lookup.example/resolve"},
	} {
		t.Run(tc.secret, func(t *testing.T) {
			r, c, b := grantInputsReconciler(t)
			editSecret(t, c, tc.secret, tc.key, tc.value)
			_, err := reconcileConflictHost(t, r)
			require.NoError(t, err)
			assert.Len(t, b.servedNew, 1, "a %s lookup Secret edit bumps the generation", tc.secret)
			_, found := grantGeneration(t, r)
			assert.True(t, found)
			assertStillReady(t, c)
		})
	}

	t.Run("a new subject Secret", func(t *testing.T) {
		r, c, b := grantInputsReconciler(t)
		require.NoError(t, c.Create(context.Background(),
			grantSecret("bob", "subject", map[string]string{"sub": "bob", "password": "pw"})))
		_, err := reconcileConflictHost(t, r)
		require.NoError(t, err)
		assert.Len(t, b.servedNew, 1, "a subject Secret added bumps the generation")
	})

	t.Run("a selected Secret that is no lookup source", func(t *testing.T) {
		r, c, b := grantInputsReconciler(t)
		editSecret(t, c, "unrelated", "note", "edited")
		_, err := reconcileConflictHost(t, r)
		require.NoError(t, err)
		assert.Empty(t, b.servedNew, "a Secret no lookup reads does not bump")
	})

	// Every active http-lookup Secret is wired (#235), so each is a grant
	// input: adding a second bumps, and so does an edit to either one.
	t.Run("a second active http-lookup Secret", func(t *testing.T) {
		r, c, b := grantInputsReconciler(t)
		require.NoError(t, c.Create(context.Background(), grantSecret("http-lookup-b", auth.HTTPLookupSecretType, map[string]string{
			"url":           "http://lookup-b.example/check",
			"shared-secret": strings.Repeat("t", 32),
		})))
		_, err := reconcileConflictHost(t, r)
		require.NoError(t, err)
		require.Len(t, b.servedNew, 1, "a second active http-lookup Secret added bumps the generation")
		assertStillReady(t, c)

		for i, name := range []string{"http-lookup", "http-lookup-b"} {
			editSecret(t, c, name, "resolve-url", "http://"+name+".example/resolve")
			_, err = reconcileConflictHost(t, r)
			require.NoError(t, err)
			assert.Len(t, b.servedNew, 2+i, "an edit to %s bumps the generation", name)
		}
	})
}

func TestInternalHostReconcile_ClaimMappingsChangeBumpsGrantGeneration(t *testing.T) {
	t.Run("the host's claimMappings", func(t *testing.T) {
		r, c, b := grantInputsReconciler(t)
		ih := storedConflictHost(t, c)
		ih.Spec.Auth.ClaimMappings[0].TargetPropPath = "username"
		require.NoError(t, c.Update(context.Background(), ih))
		_, err := reconcileConflictHost(t, r)
		require.NoError(t, err)
		assert.Len(t, b.servedNew, 1, "a host claimMappings edit bumps the generation")
		assertStillReady(t, c)
	})

	t.Run("an applied extension's claimMappings", func(t *testing.T) {
		r, c, b := grantInputsReconciler(t)
		ih := storedConflictHost(t, c)
		ih.Spec.Extensions = []kdexv1alpha1.InternalHostExtension{{
			Name:          "ext",
			ClaimMappings: []dmapper.MappingRule{{SourceExpression: "self.sub", TargetPropPath: "ext_user"}},
		}}
		require.NoError(t, c.Update(context.Background(), ih))
		_, err := reconcileConflictHost(t, r)
		require.NoError(t, err)
		assert.Len(t, b.servedNew, 1, "an extension's claimMappings applied bumps the generation")
		assertStillReady(t, c)
	})
}
