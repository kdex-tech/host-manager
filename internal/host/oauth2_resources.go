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
	"slices"

	"github.com/kdex-tech/dmapper"
	"github.com/kdex-tech/host-manager/internal/auth"
	"k8s.io/apimachinery/pkg/types"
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

// functionTargets maps a token-exchange or client_credentials `resource`
// value to the target function: one map, built in one walk of hh.functions,
// for both grants. It does NOT require oauth2 protection — a target only
// needs a resolvable audience, which every Ready function has. A
// spec.Internal function is marked Internal: token exchange ignores it, as
// the host's routing does (host.go), and client_credentials reaches it,
// because each confidential client's AllowedResources already bounds what it
// may name, and internal functions are what direct service-to-service
// callers reach (e.g. a store behind /db/v1) (#332).
//
// Both the basePath and the full issuer+basePath form are keys so a caller
// may send either as `resource`. Where functions share a basePath, the
// non-internal one is the target for both grants, as it is the one the host
// routes that path to; between two of a kind, the first listed is. The
// audience is fatAudienceFor(fn), the single source of truth the proxy FAT
// mint also uses, so exchange-minted and proxy-minted audiences never drift.
// Permits is the proxy's function grant check for fn (functionGrantPermits),
// so neither mint reaches a function the proxy would refuse the caller
// (#332).
//
// Caller must hold hh.mu: it reads hh.functions, hh.authConfig and (via
// issuerAddressLocked) hh.host and hh.scheme. Permits reads hh.authChecker
// itself, per call, under hh.mu.
func (hh *HostHandler) functionTargets() map[string]auth.ExchangeTarget {
	out := map[string]auth.ExchangeTarget{}
	issuer := hh.issuerAddressLocked()
	if issuer == "" {
		return out
	}
	var hostRules []dmapper.MappingRule
	if hh.authConfig != nil {
		hostRules = hh.authConfig.ClaimMappings
	}
	// The FAT audience of each Ready function, by namespace and name, for
	// resolving a target's tokenExchange.from (exchangeFromAudiences).
	readyAudiences := map[types.NamespacedName]string{}
	for i := range hh.functions {
		fn := &hh.functions[i]
		if fn.Status.State != kdexv1alpha1.KDexFunctionStateReady {
			continue
		}
		if aud := fatAudienceFor(fn); aud != "" {
			readyAudiences[types.NamespacedName{Namespace: fn.Namespace, Name: fn.Name}] = aud
		}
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
		target := auth.ExchangeTarget{
			Audience:     aud,
			Internal:     fn.Spec.Internal,
			ExchangeFrom: exchangeFromAudiences(fn, readyAudiences),
		}
		// The mapper the proxy gates fn's callers on and signs its FAT
		// through: a mint for fn checks and signs the same claims (#332).
		// One that does not build refuses every mint (a nil Permits), as
		// the proxy answers every request to fn.
		if mapper, _, err := functionClaimMapper(hostRules, fn); err != nil {
			hh.log.Error(err, "failed to create mapper; the function is no token target", "function", fn.Name)
		} else {
			target.ClaimMapper = mapper
			target.Permits = functionGrantPermits(hh.functionAccessCheckerNow, fn.Spec.API.BasePath)
		}
		for _, key := range []string{fn.Spec.API.BasePath, issuer + fn.Spec.API.BasePath} {
			// Keep what is there unless it is internal and this is not.
			if prev, taken := out[key]; taken && (!prev.Internal || target.Internal) {
				hh.log.V(1).Info("functions share a token target; keeping the first, or the non-internal one",
					"resource", key, "kept", prev.Audience, "skipped", target.Audience)
				continue
			}
			out[key] = target
		}
	}
	return out
}

// exchangeFromAudiences resolves fn's spec.tokenExchange.from to the FAT
// audiences of the functions it names, in fn's namespace, from
// readyAudiences (each Ready function's fatAudienceFor): the sources token
// exchange admits into fn (auth.ExchangeTarget.ExchangeFrom, #334 item 6).
// No tokenExchange is nil, admitting any source. A tokenExchange with no
// from is an empty, non-nil list, admitting none. A listed name that does
// not exist or is not Ready contributes nothing, so a source function that
// is rebuilding or rolling out drops out of the allowlist and its
// still-valid FATs are refused until it is Ready again: it fails closed.
//
// The source of an exchange is known only by its FAT's audience, and
// Service-backed functions on one backend share one (fatAudienceFor), so
// listing one such function admits every sibling on that backend, as the
// CRD's description says.
func exchangeFromAudiences(fn *kdexv1alpha1.KDexFunction, readyAudiences map[types.NamespacedName]string) []string {
	te := fn.Spec.TokenExchange
	if te == nil {
		return nil
	}
	out := make([]string, 0, len(te.From))
	for _, name := range te.From {
		aud, ok := readyAudiences[types.NamespacedName{Namespace: fn.Namespace, Name: name}]
		if ok && !slices.Contains(out, aud) {
			out = append(out, aud)
		}
	}
	return out
}

// functionAccessCheckerNow is the gate's current checker, read under hh.mu
// as the proxy reads it per request; nil when the host has none.
func (hh *HostHandler) functionAccessCheckerNow() functionAccessChecker {
	hh.mu.RLock()
	defer hh.mu.RUnlock()
	if hh.authChecker == nil {
		return nil
	}
	return hh.authChecker
}

// functionClaimMapper is the mapper of fn's FAT: the host's claimMappings,
// then fn's own, compiled (host rules first; function rules refine, #138).
// The proxy gates and signs through it, and so does every token endpoint
// mint for fn (#332). No rules give a nil mapper. The rules are returned
// for the caller's error log.
func functionClaimMapper(hostRules []dmapper.MappingRule, fn *kdexv1alpha1.KDexFunction) (*dmapper.Mapper, []dmapper.MappingRule, error) {
	rules := append(slices.Clone(hostRules), fn.Spec.ClaimMappings...)
	if len(rules) == 0 {
		return nil, nil, nil
	}
	mapper, err := dmapper.NewMapper(rules)
	return mapper, rules, err
}

// functionGrantPermits is the proxy's function grant check
// (verifyFunctionAccess) for the function at basePath, as an
// auth.ExchangeTarget predicate over a token's entitlements. A mint names no
// operation, so no operation requirement applies: only the function-level
// grant, functions:<basePath>, judged as the gate judges it (the entitlements
// bucketed by GetParsedEntitlements, the anonymous entitlements for a caller
// holding none). checker yields the gate's checker at the time of the mint,
// as the proxy reads it per request, so a mux built before the checker
// changed still judges by the current one. No checker refuses the mint, as
// the proxy refuses every request without one.
func functionGrantPermits(checker func() functionAccessChecker, basePath string) func([]string) (bool, error) {
	return func(ents []string) (bool, error) {
		c := checker()
		if c == nil {
			return false, nil
		}
		ctx := auth.SetAuthContext(context.Background(), auth.AuthContext{"entitlements": ents})
		return verifyFunctionAccess(c, basePath, c.GetParsedEntitlements(ctx), c.ParseRequirements(nil))
	}
}
