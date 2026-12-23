/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package controller

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"

	"github.com/kdex-tech/host-manager/internal/auth"
)

// httpLookupSecrets selects every active http-lookup-auth Secret
// (kdex.dev/secret-type=http-lookup-auth, kdex.dev/active-key=true), in
// name order. Filter sorts newest-first, so the order is set here, after
// it, and the caller's slice is left as it was. The order is
// namespace/name, as grantInputsDigest's is, so two Secrets with one name
// in different namespaces never tie. It is the one selection
// both the lookups (httpLookups) and the grant-input digest
// (grantInputsDigest) read, so the two cannot drift (#235).
func httpLookupSecrets(secrets kdexv1alpha1.Secrets) []corev1.Secret {
	selected := slices.Clone(secrets).Filter(func(s corev1.Secret) bool {
		return s.Annotations["kdex.dev/secret-type"] == auth.HTTPLookupSecretType &&
			s.Annotations["kdex.dev/active-key"] == "true"
	})
	slices.SortFunc(selected, func(a, b corev1.Secret) int {
		return cmp.Or(strings.Compare(a.Namespace, b.Namespace), strings.Compare(a.Name, b.Name))
	})
	return selected
}

// httpLookups builds one lookup per Secret httpLookupSecrets selects, in
// that order; the role provider merges their claims first-wins, so the
// Secret whose name sorts first wins a key two of them answer. One bad
// Secret fails the whole selection, and so the reconcile (#235).
func httpLookups(secrets kdexv1alpha1.Secrets) ([]auth.Lookup, error) {
	selected := httpLookupSecrets(secrets)
	lookups := make([]auth.Lookup, 0, len(selected))
	for _, s := range selected {
		l, err := auth.NewHTTPLookup(s)
		if err != nil {
			return nil, fmt.Errorf("http-lookup-auth Secret %s/%s: %w", s.Namespace, s.Name, err)
		}
		lookups = append(lookups, l)
	}
	return lookups, nil
}
