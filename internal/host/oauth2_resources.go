/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package host

import (
	"slices"

	"github.com/kdex-tech/host-manager/internal/auth"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// OAuth2Resource describes a KDexFunction basePath that an operation has
// opted into protecting with the built-in "oauth2" security scheme.
type OAuth2Resource struct {
	BasePath string
	Resource string
	Scopes   []string
}

// oauth2ProtectedResources returns the set of oauth2-protected resources for
// this host, keyed by basePath. A function is included when ANY operation
// declares the "oauth2" scheme; Scopes is the de-duplicated union of that
// scheme's scope lists across the function's operations.
//
// The result is the caller's own copy (Scopes included), so it may be kept
// or edited after hh.mu is released. It is computed once per SetHost
// (functionCache, #325); this only copies it.
//
// Caller must hold hh.mu: it reads hh.functions and (via
// issuerAddressLocked) hh.host and hh.scheme, all rewritten under
// hh.mu.Lock on every reconcile.
func (hh *HostHandler) oauth2ProtectedResources() map[string]OAuth2Resource {
	return cloneOAuth2Resources(hh.oauth2ResourcesViewLocked())
}

// oauth2ResourcesViewLocked is oauth2ProtectedResources without the copy:
// SetHost's map itself when it was built for the current functions and
// issuer. The caller must only read it, and only while it holds hh.mu.
func (hh *HostHandler) oauth2ResourcesViewLocked() map[string]OAuth2Resource {
	if hh.fnCache.validForLocked(hh) {
		return hh.fnCache.oauth2
	}
	return hh.computeOAuth2ProtectedResources(nil)
}

// oauth2ResourceLocked is oauth2ProtectedResources()[basePath], without
// copying the whole map. Scopes is the caller's own copy. Caller must hold
// hh.mu.
func (hh *HostHandler) oauth2ResourceLocked(basePath string) (OAuth2Resource, bool) {
	res, ok := hh.oauth2ResourcesViewLocked()[basePath]
	res.Scopes = slices.Clone(res.Scopes)
	return res, ok
}

// computeOAuth2ProtectedResources walks hh.functions' operations, taking
// each function's parse from c when given (SetHost building the cache) and
// from functionOpsLocked otherwise. Caller must hold hh.mu.
func (hh *HostHandler) computeOAuth2ProtectedResources(c *functionCache) map[string]OAuth2Resource {
	out := map[string]OAuth2Resource{}
	issuer := hh.issuerAddressLocked()
	if issuer == "" {
		return out
	}
	for i := range hh.functions {
		fn := &hh.functions[i]
		if fn.Status.State != kdexv1alpha1.KDexFunctionStateReady || fn.Spec.Internal {
			continue
		}
		seen := map[string]bool{}
		var scopes []string
		protected := false
		var fnOps functionOps
		if pf := c.lookupByName(functionKey(fn)); pf != nil {
			fnOps = pf.ops
		} else {
			fnOps = hh.functionOpsLocked(fn)
		}
		for _, ops := range fnOps {
			for _, m := range httpMethods {
				op := ops[m]
				if op == nil || op.Security == nil {
					continue
				}
				for _, s := range *op.Security {
					sr := kdexv1alpha1.SecurityRequirement(s)
					if list, ok := sr[auth.SchemeOAuth2]; ok {
						protected = true
						for _, sc := range list {
							if !seen[sc] {
								seen[sc] = true
								scopes = append(scopes, sc)
							}
						}
					}
				}
			}
		}
		if protected {
			out[fn.Spec.API.BasePath] = OAuth2Resource{
				BasePath: fn.Spec.API.BasePath,
				Resource: issuer + fn.Spec.API.BasePath,
				Scopes:   scopes,
			}
		}
	}
	return out
}

// oauth2ResourceMetadataLocked maps each oauth2-protected basePath to that
// resource's RFC 9728 metadata URL — the same document oauthProtectedResourceHandler
// serves, so the two can never describe different locations.
//
// Handed to auth.Config as a snapshot (#180). The authentication middleware
// wraps the whole mux and cannot resolve a request path to a function, so it
// needs this mapping to name the resource in the 401 challenge it returns for
// an invalid bearer. A snapshot rather than a callback because the middleware
// reads it on every rejected request and must not reach back into HostHandler
// for a lock.
//
// Caller must hold hh.mu: oauth2ResourcesViewLocked reads hh.functions.
func (hh *HostHandler) oauth2ResourceMetadataLocked() map[string]string {
	resources := hh.oauth2ResourcesViewLocked()
	if len(resources) == 0 {
		return nil
	}
	issuer := hh.issuerAddressLocked()
	out := make(map[string]string, len(resources))
	for basePath := range resources {
		out[basePath] = resourceMetadataURL(issuer, basePath)
	}
	return out
}

// oauth2ResourceAudiences returns the set of acceptable RFC 8707 `resource`
// values for this host's oauth2-protected resources. Both the full resource
// URI (issuer + basePath, what clients send as `resource`) and the basePath
// form are included so the token endpoint can recognize either. The OAuth2
// token handler treats a `resource` present in this set as a request to mint
// an audience-bound PASETO PAT as the access_token.
//
// Caller must hold hh.mu: oauth2ResourcesViewLocked reads hh.functions.
func (hh *HostHandler) oauth2ResourceAudiences() map[string]bool {
	resources := hh.oauth2ResourcesViewLocked()
	out := make(map[string]bool, len(resources)*2)
	for _, r := range resources {
		out[r.Resource] = true
		out[r.BasePath] = true
	}
	return out
}

// exchangeTargetAudiences maps a token-exchange `resource` value to the target
// function's minted audience. Unlike oauth2ProtectedResources, it includes
// spec.Internal functions (the primary direct B-to-B targets) and does NOT
// require oauth2 protection — a token-exchange target only needs a resolvable
// audience, which every Ready function has. Both the basePath and the full
// issuer+basePath form are keys so a caller may send either as `resource`.
// The mapped value is fatAudienceFor(fn), the single source of truth the proxy
// FAT mint also uses, so exchange-minted and proxy-minted audiences never drift.
//
// Caller must hold hh.mu: it reads hh.functions and (via issuerAddressLocked)
// hh.host and hh.scheme.
func (hh *HostHandler) exchangeTargetAudiences() map[string]string {
	out := map[string]string{}
	issuer := hh.issuerAddressLocked()
	if issuer == "" {
		return out
	}
	for i := range hh.functions {
		fn := &hh.functions[i]
		if fn.Status.State != kdexv1alpha1.KDexFunctionStateReady {
			continue
		}
		aud := fatAudienceFor(fn)
		if aud == "" {
			continue
		}
		out[fn.Spec.API.BasePath] = aud
		out[issuer+fn.Spec.API.BasePath] = aud
	}
	return out
}
