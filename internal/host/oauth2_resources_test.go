/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package host

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"

	corev1 "k8s.io/api/core/v1"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// newTestHostHandlerWithDomain creates a minimal HostHandler whose issuerAddress()
// returns "https://<domain>".
func newTestHostHandlerWithDomain(_ *testing.T, domain string) *HostHandler {
	return &HostHandler{
		scheme: "https",
		host: &kdexv1alpha1.KDexHostSpec{
			Routing: kdexv1alpha1.Routing{
				Domains: []string{domain},
			},
		},
	}
}

// newReadyFunctionWithOAuth2 returns a KDexFunction that is Ready and has a
// single POST operation on basePath whose Security contains {"oauth2": scopes}.
func newReadyFunctionWithOAuth2(_ *testing.T, basePath string, scopes []string) kdexv1alpha1.KDexFunction {
	scopeJSON, _ := json.Marshal(scopes)
	raw := []byte(`{"security":[{"oauth2":` + string(scopeJSON) + `}],"responses":{"200":{"description":"ok"}}}`)
	return kdexv1alpha1.KDexFunction{
		ObjectMeta: metav1.ObjectMeta{Name: "fn-oauth2", Namespace: "default"},
		Spec: kdexv1alpha1.KDexFunctionSpec{
			HostRef: corev1.LocalObjectReference{Name: "h"},
			API: kdexv1alpha1.API{
				BasePath: basePath,
				Paths: map[string]kdexv1alpha1.PathItem{
					basePath: {Post: &runtime.RawExtension{Raw: raw}},
				},
			},
		},
		Status: kdexv1alpha1.KDexFunctionStatus{
			State: kdexv1alpha1.KDexFunctionStateReady,
		},
	}
}

// newReadyFunctionWithOAuth2AndAPIKey returns a Ready KDexFunction whose single
// POST operation declares oauth2 AND apiKey* alternatives. This is the shape
// knowdb-mcp ships (knowdrive-site k8s/dev/function_knowdb_mcp.yaml): an MCP
// client authenticates through the RFC 8707 authorization-code flow, while a
// developer key authenticates through apiKeyHeader/apiKeyQuery. The two carry
// DIFFERENT audiences — resource URI vs. host — so the bridge must accept both.
func newReadyFunctionWithOAuth2AndAPIKey(_ *testing.T, basePath string, scopes []string) kdexv1alpha1.KDexFunction {
	scopeJSON, _ := json.Marshal(scopes)
	s := string(scopeJSON)
	raw := []byte(`{"security":[{"oauth2":` + s + `},{"bearer":` + s + `},{"apiKeyHeader":` + s + `},{"apiKeyQuery":` + s + `}],"responses":{"200":{"description":"ok"}}}`)
	return kdexv1alpha1.KDexFunction{
		ObjectMeta: metav1.ObjectMeta{Name: "fn-oauth2-apikey", Namespace: "default"},
		Spec: kdexv1alpha1.KDexFunctionSpec{
			HostRef: corev1.LocalObjectReference{Name: "h"},
			API: kdexv1alpha1.API{
				BasePath: basePath,
				Paths: map[string]kdexv1alpha1.PathItem{
					basePath: {Post: &runtime.RawExtension{Raw: raw}},
				},
			},
		},
		Status: kdexv1alpha1.KDexFunctionStatus{
			State: kdexv1alpha1.KDexFunctionStateReady,
		},
	}
}

// newReadyFunctionWithSchemes returns a KDexFunction that is Ready and has a
// single POST operation on basePath whose Security holds one alternative per
// scheme, each {scheme: scopes}.
func newReadyFunctionWithSchemes(t *testing.T, basePath string, scopes, schemes []string) kdexv1alpha1.KDexFunction {
	security := make([]map[string][]string, 0, len(schemes))
	for _, scheme := range schemes {
		security = append(security, map[string][]string{scheme: scopes})
	}
	raw, _ := json.Marshal(map[string]any{
		"security":  security,
		"responses": map[string]any{"200": map[string]string{"description": "ok"}},
	})
	fn := newReadyFunctionBearerOnly(t, basePath)
	fn.Spec.API.Paths[basePath] = kdexv1alpha1.PathItem{Post: &runtime.RawExtension{Raw: raw}}
	return fn
}

// newReadyFunctionBearerOnly returns a KDexFunction that is Ready and has a
// single POST operation on basePath whose Security contains only {"bearer": []}.
func newReadyFunctionBearerOnly(_ *testing.T, basePath string) kdexv1alpha1.KDexFunction {
	raw := []byte(`{"security":[{"bearer":[]}],"responses":{"200":{"description":"ok"}}}`)
	return kdexv1alpha1.KDexFunction{
		ObjectMeta: metav1.ObjectMeta{Name: "fn-bearer", Namespace: "default"},
		Spec: kdexv1alpha1.KDexFunctionSpec{
			HostRef: corev1.LocalObjectReference{Name: "h"},
			API: kdexv1alpha1.API{
				BasePath: basePath,
				Paths: map[string]kdexv1alpha1.PathItem{
					basePath: {Post: &runtime.RawExtension{Raw: raw}},
				},
			},
		},
		Status: kdexv1alpha1.KDexFunctionStatus{
			State: kdexv1alpha1.KDexFunctionStateReady,
		},
	}
}

func TestOAuth2ProtectedResources(t *testing.T) {
	hh := newTestHostHandlerWithDomain(t, "dev.knowdrive.ai")
	hh.functions = []kdexv1alpha1.KDexFunction{
		newReadyFunctionWithOAuth2(t, "/api/v1/mcp", []string{"functions:/api/v1/mcp:read"}),
		newReadyFunctionBearerOnly(t, "/v1/auth"),
	}
	got := hh.oauth2ProtectedResources()
	res, ok := got["/api/v1/mcp"]
	if !ok {
		t.Fatal("expected /api/v1/mcp to be oauth2-protected")
	}
	if res.Resource != "https://dev.knowdrive.ai/api/v1/mcp" {
		t.Fatalf("Resource = %q", res.Resource)
	}
	if len(res.Scopes) != 1 || res.Scopes[0] != "functions:/api/v1/mcp:read" {
		t.Fatalf("Scopes = %v", res.Scopes)
	}
	if _, ok := got["/v1/auth"]; ok {
		t.Fatal("/v1/auth must NOT be oauth2-protected (bearer only)")
	}
}

// TestExchangeTargetAudiences_InternalOnlyForClientCredentials pins the two
// target sets (#332):
//   - exchange (includeInternal=false): every Ready function except a
//     spec.Internal one, which the host does not route (host.go);
//   - client_credentials (includeInternal=true): every Ready function,
//     internal included, since each client's AllowedResources bounds what
//     it may name.
//
// Non-Ready functions are never resolvable.
func TestExchangeTargetAudiences_InternalOnlyForClientCredentials(t *testing.T) {
	hh := newTestHostHandlerWithDomain(t, "dev.knowdrive.ai")
	hh.functions = []kdexv1alpha1.KDexFunction{
		{
			ObjectMeta: metav1.ObjectMeta{Name: "public-fn"},
			Spec:       kdexv1alpha1.KDexFunctionSpec{API: kdexv1alpha1.API{BasePath: "/v1/public"}},
			Status:     kdexv1alpha1.KDexFunctionStatus{State: kdexv1alpha1.KDexFunctionStateReady, URL: "https://public-fn.ns.svc.cluster.local"},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "internal-fn"},
			Spec:       kdexv1alpha1.KDexFunctionSpec{Internal: true, API: kdexv1alpha1.API{BasePath: "/v1/internal"}},
			Status:     kdexv1alpha1.KDexFunctionStatus{State: kdexv1alpha1.KDexFunctionStateReady, URL: "https://internal-fn.ns.svc.cluster.local"},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: "pending-fn"},
			Spec:       kdexv1alpha1.KDexFunctionSpec{API: kdexv1alpha1.API{BasePath: "/v1/pending"}},
			Status:     kdexv1alpha1.KDexFunctionStatus{State: kdexv1alpha1.KDexFunctionStatePending, URL: "https://pending-fn.ns.svc.cluster.local"},
		},
	}

	for _, includeInternal := range []bool{false, true} {
		got := hh.exchangeTargetAudiences(includeInternal)

		// an internal function is a target, in either form, only for
		// client_credentials
		for _, key := range []string{"/v1/internal", "https://dev.knowdrive.ai/v1/internal"} {
			target, ok := got[key]
			assert.Equal(t, includeInternal, ok, "includeInternal=%v key=%s", includeInternal, key)
			if includeInternal {
				assert.Equal(t, "https://internal-fn.ns.svc.cluster.local", target.Audience)
			}
		}
		// a public function is, for both
		assert.Equal(t, "https://public-fn.ns.svc.cluster.local", got["/v1/public"].Audience)
		assert.Equal(t, "https://public-fn.ns.svc.cluster.local", got["https://dev.knowdrive.ai/v1/public"].Audience)
		// pending function is excluded from both
		_, ok := got["/v1/pending"]
		assert.False(t, ok, "non-Ready functions must not be resolvable targets")
	}
}
