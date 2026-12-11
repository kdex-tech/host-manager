/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package host

import (
	"reflect"
	"slices"

	openapi "github.com/getkin/kin-openapi/openapi3"
	"k8s.io/apimachinery/pkg/types"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// functionOps is one KDexFunction's declared operations, keyed by spec.api
// path key, then by method. A method the path does not declare is absent.
//
// Immutable once built: SetHost shares one functionOps between every
// rebuild's reverseProxyHandler, which only reads the operations.
type functionOps map[string]map[string]*openapi.Operation

// parseFunctionOps decodes every operation fn's spec.api declares.
// PathItem.GetOp unmarshals the raw operation JSON on every call, so this is
// the expensive step (#325). A nil op (a method the path does not declare)
// is left out.
func (hh *HostHandler) parseFunctionOps(fn *kdexv1alpha1.KDexFunction) functionOps {
	if hh.onParseFunctionOps != nil {
		hh.onParseFunctionOps(fn)
	}
	out := make(functionOps, len(fn.Spec.API.Paths))
	for p, item := range fn.Spec.API.Paths {
		ops := map[string]*openapi.Operation{}
		for _, method := range httpMethods {
			if op := item.GetOp(method); op != nil {
				ops[method] = op
			}
		}
		out[p] = ops
	}
	return out
}

// parsedFunction is one function's parse, with what identifies the spec it
// was parsed from.
type parsedFunction struct {
	// uid and generation identify the spec across SetHosts: the API server
	// bumps metadata.generation on every spec change, and a status-only
	// change (the function going Ready, a new URL) leaves it alone, so a
	// resync re-uses the parse. A zero generation identifies nothing, so
	// such a function is re-parsed on every SetHost.
	uid        types.UID
	generation int64
	// paths is the identity of the spec.api.paths map the ops were parsed
	// from. A lookup must present the same map, so an object that was
	// edited in place, or a function the cache was not built for, is never
	// answered from it.
	paths uintptr
	ops   functionOps
}

// functionCache is everything SetHost derives from hh.functions that a mux
// rebuild used to re-derive on every pass: each function's parsed
// operations, and the oauth2-protected resources computed from them.
//
// Before this, every RebuildMux decoded every function's OpenAPI about F+1
// times (oauth2ProtectedResources inside each of the F reverseProxyHandler
// calls, once more for newOAuth2), and one KDexInternalHost status write
// fans out into dozens of rebuilds: about 1 CPU-s per rebuild and 47 CPU-s
// per restart with spike2's 18 functions (#325).
//
// Built only by SetHost, the only production writer of hh.functions, under
// hh.mu.Lock, and immutable afterwards: a new SetHost replaces it whole.
// Readers hold hh.mu and check that it was built for the exact slice in
// hh.functions (validForLocked), so a write that bypasses SetHost (test
// fixtures assign hh.functions directly) falls back to computing afresh and
// never reads a stale cache.
type functionCache struct {
	functions []kdexv1alpha1.KDexFunction
	issuer    string
	byName    map[string]*parsedFunction
	// oauth2 is oauth2ProtectedResources' result for functions and
	// issuer. Never handed out: callers get a copy (cloneOAuth2Resources).
	oauth2 map[string]OAuth2Resource
}

// pathsIdentity returns the identity of a spec.api.paths map: copies of a
// KDexFunction share it, an informer's fresh copy does not.
//
// The address is only a sound identity while the map is alive: a freed
// map's address can be reused by a new one. It is, for as long as it is
// compared: functionCache.functions holds the very KDexFunctions the cache
// was built from, and so their paths maps, until a SetHost replaces the
// whole cache.
func pathsIdentity(paths map[string]kdexv1alpha1.PathItem) uintptr {
	if paths == nil {
		return 0
	}
	return reflect.ValueOf(paths).Pointer()
}

func functionKey(fn *kdexv1alpha1.KDexFunction) string {
	return fn.Namespace + "/" + fn.Name
}

// sameFunctions reports whether a and b are the same slice (same backing
// array and length), not merely equal ones.
func sameFunctions(a, b []kdexv1alpha1.KDexFunction) bool {
	if len(a) != len(b) {
		return false
	}
	return len(a) == 0 || &a[0] == &b[0]
}

// buildFunctionCacheLocked builds the cache for hh.functions and the current
// issuer, re-using prev's parse of every function whose uid and (non-zero)
// generation are unchanged. Caller holds hh.mu.Lock, after SetHost has
// published hh.functions, hh.host and hh.scheme.
func (hh *HostHandler) buildFunctionCacheLocked(prev *functionCache) *functionCache {
	c := &functionCache{
		functions: hh.functions,
		issuer:    hh.issuerAddressLocked(),
		byName:    make(map[string]*parsedFunction, len(hh.functions)),
	}
	for i := range hh.functions {
		fn := &hh.functions[i]
		key := functionKey(fn)
		pf := &parsedFunction{uid: fn.UID, generation: fn.Generation, paths: pathsIdentity(fn.Spec.API.Paths)}
		if old := prev.lookupByName(key); old != nil && fn.Generation != 0 && old.sameGeneration(fn) {
			pf.ops = old.ops
		} else {
			pf.ops = hh.parseFunctionOps(fn)
		}
		c.byName[key] = pf
	}
	c.oauth2 = hh.computeOAuth2ProtectedResources(c)
	return c
}

// sameGeneration reports whether pf was parsed from the object and spec
// generation fn is: the same uid and metadata.generation. SetHost reuses a
// parse on that alone when the generation is non-zero; a lookup also
// requires the same paths map.
func (pf *parsedFunction) sameGeneration(fn *kdexv1alpha1.KDexFunction) bool {
	return pf.uid == fn.UID && pf.generation == fn.Generation
}

func (c *functionCache) lookupByName(key string) *parsedFunction {
	if c == nil {
		return nil
	}
	return c.byName[key]
}

// validForLocked reports whether c was built for hh's current functions and
// issuer. Caller holds hh.mu.
func (c *functionCache) validForLocked(hh *HostHandler) bool {
	return c != nil && sameFunctions(c.functions, hh.functions) && c.issuer == hh.issuerAddressLocked()
}

// functionOpsLocked returns fn's parsed operations: SetHost's parse when it
// was made from this very spec.api.paths map, otherwise a fresh parse (a
// function the cache was not built for). Caller must hold hh.mu.
func (hh *HostHandler) functionOpsLocked(fn *kdexv1alpha1.KDexFunction) functionOps {
	if pf := hh.fnCache.lookupByName(functionKey(fn)); pf != nil &&
		pf.paths == pathsIdentity(fn.Spec.API.Paths) && pf.sameGeneration(fn) {
		return pf.ops
	}
	return hh.parseFunctionOps(fn)
}

// cloneOAuth2Resources copies in, Scopes included, so a caller may keep or
// edit the result after hh.mu is released.
func cloneOAuth2Resources(in map[string]OAuth2Resource) map[string]OAuth2Resource {
	out := make(map[string]OAuth2Resource, len(in))
	for k, v := range in {
		v.Scopes = slices.Clone(v.Scopes)
		out[k] = v
	}
	return out
}
