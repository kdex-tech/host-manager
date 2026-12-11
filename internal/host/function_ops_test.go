/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package host

import (
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// parseCounter counts parseFunctionOps calls per function name.
type parseCounter struct {
	mu     sync.Mutex
	byName map[string]int
}

func countParses(hh *HostHandler) *parseCounter {
	c := &parseCounter{byName: map[string]int{}}
	hh.onParseFunctionOps = func(fn *kdexv1alpha1.KDexFunction) {
		c.mu.Lock()
		c.byName[fn.Name]++
		c.mu.Unlock()
	}
	return c
}

func (c *parseCounter) total() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, v := range c.byName {
		n += v
	}
	return n
}

func (c *parseCounter) reset() {
	c.mu.Lock()
	c.byName = map[string]int{}
	c.mu.Unlock()
}

// opsFunction is a Ready, oauth2-protected function as the informer hands it
// over: a uid and a generation, which is what lets SetHost reuse its parse.
func opsFunction(name, basePath string, generation int64, scopes ...string) kdexv1alpha1.KDexFunction {
	scopeJSON, _ := json.Marshal(scopes)
	raw := []byte(`{"security":[{"oauth2":` + string(scopeJSON) + `}],"responses":{"200":{"description":"ok"}}}`)
	return kdexv1alpha1.KDexFunction{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default", UID: types.UID("uid-" + name), Generation: generation},
		Spec: kdexv1alpha1.KDexFunctionSpec{
			API: kdexv1alpha1.API{
				BasePath: basePath,
				Paths: map[string]kdexv1alpha1.PathItem{
					basePath: {
						Get:  &runtime.RawExtension{Raw: raw},
						Post: &runtime.RawExtension{Raw: raw},
					},
				},
			},
		},
		Status: kdexv1alpha1.KDexFunctionStatus{State: kdexv1alpha1.KDexFunctionStateReady, URL: "http://upstream.invalid"},
	}
}

func setHostWithFunctions(t *testing.T, hh *HostHandler, fns []kdexv1alpha1.KDexFunction) {
	t.Helper()
	hh.SetHost(
		context.Background(),
		&kdexv1alpha1.KDexHostSpec{DefaultLang: "en", Routing: kdexv1alpha1.Routing{Domains: []string{"example.com"}}},
		nil, nil, nil, nil, "", nil,
		fns,
		&auth.Exchanger{}, challengeFixtureAuthConfig(t), "https", nil, time.Now(),
	)
}

func threeFunctions() []kdexv1alpha1.KDexFunction {
	return []kdexv1alpha1.KDexFunction{
		opsFunction("fn-a", "/a", 1, "a:read"),
		opsFunction("fn-b", "/b", 1, "b:read"),
		opsFunction("fn-c", "/c", 1, "c:read"),
	}
}

// Every mux rebuild parsed every function's OpenAPI once per Ready function
// (oauth2ProtectedResources inside each reverseProxyHandler) plus once for
// newOAuth2 and once for the function's own route table: on spike2, 18
// functions, about 19 full parses of 370 KB of spec JSON per rebuild, about
// 1 CPU-s, and some 38 rebuilds per restart (#325). SetHost now parses each
// function once and every rebuild reuses it.
func TestFunctionOps_ParsedOncePerSetHostNotPerRebuild(t *testing.T) {
	const rebuilds = 5
	hh := newTestHostHandler(t, "en", []string{"en"})
	parses := countParses(hh)
	fns := threeFunctions()

	setHostWithFunctions(t, hh, fns)
	for range rebuilds {
		hh.RebuildMux()
	}

	assert.Equal(t, len(fns), parses.total(),
		"%d rebuilds with %d functions must parse each function once, not once per function per rebuild", rebuilds, len(fns))
	for _, fn := range fns {
		assert.Equal(t, 1, parses.byName[fn.Name], fn.Name)
	}

	// The cached parse still drives the routes and the oauth2 gate.
	hh.mu.RLock()
	defer hh.mu.RUnlock()
	require.Len(t, hh.functionHandlers, len(fns))
	for _, fn := range fns {
		fh := hh.functionHandlers[fn.Spec.API.BasePath]
		require.NotNil(t, fh, fn.Name)
		assert.True(t, fh.oauth2Protected, fn.Name)
		assert.Equal(t, "https://example.com"+fn.Spec.API.BasePath, fh.oauth2Resource, fn.Name)
		assert.Contains(t, fh.parsedRequirements, "GET "+fn.Spec.API.BasePath, fn.Name)
		assert.Contains(t, fh.parsedRequirements, "POST "+fn.Spec.API.BasePath, fn.Name)
	}
}

// The cache follows hh.functions: a SetHost with the same functions (same
// uid and generation, as a resync hands over) reuses every parse, and one
// whose spec changed (a new generation) re-parses that function alone, so
// its new scopes are what the oauth2 map reports.
func TestFunctionOps_SetHostRefreshesOnlyWhatChanged(t *testing.T) {
	hh := newTestHostHandler(t, "en", []string{"en"})
	parses := countParses(hh)

	setHostWithFunctions(t, hh, threeFunctions())
	require.Equal(t, 3, parses.total())

	// A resync: new objects (a deep copy, as the informer returns), same
	// generations. Nothing is re-parsed.
	parses.reset()
	setHostWithFunctions(t, hh, threeFunctions())
	assert.Equal(t, 0, parses.total(), "unchanged functions must not be re-parsed")

	// fn-b's spec changed: a new generation and new scopes.
	parses.reset()
	changed := threeFunctions()
	changed[1] = opsFunction("fn-b", "/b", 2, "b:write")
	setHostWithFunctions(t, hh, changed)
	assert.Equal(t, map[string]int{"fn-b": 1}, parses.byName)

	hh.mu.RLock()
	got := hh.oauth2ProtectedResources()
	hh.mu.RUnlock()
	assert.Equal(t, []string{"b:write"}, got["/b"].Scopes)
	assert.Equal(t, []string{"a:read"}, got["/a"].Scopes)

	// A rebuild, a page or a translation never touches the cache.
	hh.mu.RLock()
	before := hh.fnCache
	hh.mu.RUnlock()
	hh.RebuildMux()
	hh.AddOrUpdateTranslation("tr", &kdexv1alpha1.KDexTranslationSpec{})
	hh.FlushRebuild()
	hh.mu.RLock()
	after := hh.fnCache
	hh.mu.RUnlock()
	assert.Same(t, before, after, "only SetHost replaces the function cache")
	assert.Equal(t, map[string]int{"fn-b": 1}, parses.byName)
}

// A function the informer hands over without a generation (a test fixture,
// or a client that does not set one) cannot be told apart from an edited
// one, so every SetHost re-parses it. Still once per SetHost, not per
// rebuild.
func TestFunctionOps_NoGenerationReparsesPerSetHost(t *testing.T) {
	hh := newTestHostHandler(t, "en", []string{"en"})
	parses := countParses(hh)
	fns := []kdexv1alpha1.KDexFunction{opsFunction("fn-a", "/a", 0, "a:read")}

	setHostWithFunctions(t, hh, fns)
	hh.RebuildMux()
	setHostWithFunctions(t, hh, []kdexv1alpha1.KDexFunction{opsFunction("fn-a", "/a", 0, "a:write")})
	hh.RebuildMux()

	assert.Equal(t, 2, parses.total())
	hh.mu.RLock()
	defer hh.mu.RUnlock()
	assert.Equal(t, []string{"a:write"}, hh.oauth2ProtectedResources()["/a"].Scopes)
}

// oauthProtectedResourceHandler uses its snapshot after the unlock, so every
// caller gets its own map and its own Scopes: a caller's edit never reaches
// the cache or another caller.
func TestOAuth2ProtectedResources_CallersGetACopy(t *testing.T) {
	hh := newTestHostHandler(t, "en", []string{"en"})
	setHostWithFunctions(t, hh, threeFunctions())

	hh.mu.RLock()
	first := hh.oauth2ProtectedResources()
	hh.mu.RUnlock()
	res := first["/a"]
	res.Scopes[0] = "tampered"
	first["/a"] = res
	delete(first, "/b")

	hh.mu.RLock()
	second := hh.oauth2ProtectedResources()
	hh.mu.RUnlock()
	assert.Equal(t, []string{"a:read"}, second["/a"].Scopes)
	assert.Contains(t, second, "/b")
}

// A write to hh.functions that bypasses SetHost (the test fixtures do this)
// is never answered from a cache built for other functions: the cache is
// only used for the exact slice SetHost stored.
func TestOAuth2ProtectedResources_IgnoresACacheForOtherFunctions(t *testing.T) {
	hh := newTestHostHandler(t, "en", []string{"en"})
	setHostWithFunctions(t, hh, threeFunctions())

	hh.mu.Lock()
	hh.functions = []kdexv1alpha1.KDexFunction{opsFunction("fn-z", "/z", 1, "z:read")}
	got := hh.oauth2ProtectedResources()
	hh.mu.Unlock()

	assert.Equal(t, []string{"/z"}, keysOf(got))
}

func keysOf(m map[string]OAuth2Resource) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
