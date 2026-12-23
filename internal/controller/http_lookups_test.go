/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package controller

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"

	"github.com/kdex-tech/host-manager/internal/auth"
)

// httpLookupSecretAt is an active http-lookup-auth Secret created at t.
func httpLookupSecretAt(name string, created time.Time) corev1.Secret {
	return corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:              name,
			Namespace:         "ns",
			CreationTimestamp: metav1.NewTime(created),
			Annotations: map[string]string{
				"kdex.dev/secret-type": auth.HTTPLookupSecretType,
				"kdex.dev/active-key":  "true",
			},
		},
		Data: map[string][]byte{
			"url":           []byte("http://" + name + ".example/check"),
			"shared-secret": []byte(strings.Repeat("s", 32)),
		},
	}
}

// lookupNames is each lookup's identity (its Secret's namespace/name).
func lookupNames(t *testing.T, lookups []auth.Lookup) []string {
	t.Helper()
	names := make([]string, len(lookups))
	for i, l := range lookups {
		named, ok := l.(interface{ Name() string })
		require.True(t, ok, "lookup %d has no Name()", i)
		names[i] = named.Name()
	}
	return names
}

// Every active http-lookup-auth Secret is wired, in name order: Filter sorts
// newest-first, and name order must beat it (#235). An inactive Secret, or
// one of another type, is not wired.
func TestHTTPLookups_EveryActiveSecretInNameOrder(t *testing.T) {
	now := time.Now()
	inactive := httpLookupSecretAt("c-inactive", now)
	inactive.Annotations["kdex.dev/active-key"] = "false"
	other := httpLookupSecretAt("d-ldap", now)
	other.Annotations["kdex.dev/secret-type"] = "ldap"
	secrets := kdexv1alpha1.Secrets{
		httpLookupSecretAt("a-lookup", now.Add(-time.Hour)), // older
		httpLookupSecretAt("b-lookup", now),                 // newer: Filter puts it first
		inactive,
		other,
	}

	lookups, err := httpLookups(secrets)
	require.NoError(t, err)
	assert.Equal(t, []string{"ns/a-lookup", "ns/b-lookup"}, lookupNames(t, lookups))

	selected := httpLookupSecrets(secrets)
	require.Len(t, selected, 2)
	assert.Equal(t, "a-lookup", selected[0].Name, "the digest reads the same Secrets, in the same order")
	assert.Equal(t, "b-lookup", selected[1].Name)

	none, err := httpLookups(kdexv1alpha1.Secrets{inactive, other})
	require.NoError(t, err)
	assert.Empty(t, none)
}

// Two Secrets with the same name in different namespaces do not tie: the
// order is namespace/name, as grantInputsDigest's is, not Filter's
// newest-first (#235).
func TestHTTPLookupSecrets_NamespaceThenName(t *testing.T) {
	now := time.Now()
	inB := httpLookupSecretAt("a-lookup", now) // newest: Filter puts it first
	inB.Namespace = "ns-b"
	inA := httpLookupSecretAt("a-lookup", now.Add(-2*time.Hour))
	inA.Namespace = "ns-a"
	inA2 := httpLookupSecretAt("b-lookup", now.Add(-time.Hour))
	inA2.Namespace = "ns-a"

	selected := httpLookupSecrets(kdexv1alpha1.Secrets{inB, inA2, inA})
	got := make([]string, len(selected))
	for i, s := range selected {
		got[i] = s.Namespace + "/" + s.Name
	}
	assert.Equal(t, []string{"ns-a/a-lookup", "ns-a/b-lookup", "ns-b/a-lookup"}, got)
}

// One bad active http-lookup-auth Secret fails the whole selection, as one
// bad Secret failed the reconcile before (#235).
func TestHTTPLookups_OneBadSecretFails(t *testing.T) {
	bad := httpLookupSecretAt("b-bad", time.Now())
	delete(bad.Data, "url")
	_, err := httpLookups(kdexv1alpha1.Secrets{httpLookupSecretAt("a-good", time.Now()), bad})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ns/b-bad")
}
