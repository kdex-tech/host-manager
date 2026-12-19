package auth

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/go-logr/logr"
	entitlements "github.com/kdex-tech/entitlements/go"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// AuthorizationChecker validates whether a user has the required permissions.
type AuthorizationChecker struct {
	// anonymousEntitlements are the raw strings ec grants a caller with no
	// entitlements, kept for DominatesCheck. Never mutated after construction.
	anonymousEntitlements []string
	ec                    *entitlements.EntitlementsChecker
	log                   logr.Logger
	// scopeBuckets files a token's `scope` claim into the "oidc" or "oauth2"
	// scheme bucket by its auth_method. It is deliberately OFF, and nothing in
	// production turns it on. Until the DCR consent work, no token this host
	// signed carried auth_method, so the bucketing never ran and every gate
	// decision was made without it; auth_method is now signed for the consent
	// gate alone (isBrowserSession), and authorization must decide exactly as
	// before. Turning it on is a separate decision: it would let a
	// client_credentials client satisfy an oauth2 requirement with any scope
	// string it asks for (that grant's scope is not filtered against
	// SupportedScopes), and let any OAuth or OIDC token through an empty
	// {oauth2: []} / {oidc: []} requirement. Kept, not deleted, so that
	// decision starts from logic its tests still cover.
	scopeBuckets bool
}

// NewEntitlementsCheckerFor builds the entitlements checker the gate runs for
// a host with the given anonymous entitlements: the default scheme, no
// grant-ready default, no base entitlements. NewAuthorizationChecker uses it,
// and so do tests that compare a verdict against the gate's, so the two
// cannot drift apart.
func NewEntitlementsCheckerFor(anonymousEntitlements []string) *entitlements.EntitlementsChecker {
	return entitlements.NewEntitlementsChecker(anonymousEntitlements, "", false)
}

// NewAuthorizationChecker creates a new authorization checker.
func NewAuthorizationChecker(anonymousEntitlements []string, log logr.Logger) *AuthorizationChecker {
	return &AuthorizationChecker{
		anonymousEntitlements: slices.Clone(anonymousEntitlements),
		ec:                    NewEntitlementsCheckerFor(anonymousEntitlements).WithLogger(log.WithName("entitlements")),
		log:                   log,
	}
}

func (ac *AuthorizationChecker) CheckAccess(
	ctx context.Context,
	resource string,
	resourceName string,
	kdexreqs []kdexv1alpha1.SecurityRequirement,
	verbs ...string,
) (bool, error) {
	if resource == "" || resourceName == "" {
		return false, fmt.Errorf("resource and resourceName must not be empty")
	}

	parsedEntitlements := ac.GetParsedEntitlements(ctx)
	requirements := ac.ParseRequirements(kdexreqs)

	ac.log.V(2).Info("CheckAccess", "resource", resource, "resourceName", resourceName)

	return ac.VerifyResourceParsedEntitlements(resource, resourceName, parsedEntitlements, requirements, verbs...)
}

// HoldsScope reports whether the caller satisfies scope, verified as a
// requirement string with the gate's ordinary matching (contexts included);
// opaque scopes match only by exact name.
func (ac *AuthorizationChecker) HoldsScope(ctx context.Context, scope string) bool {
	return ac.HoldsScopeParsed(ac.GetParsedEntitlements(ctx), scope)
}

// HoldsScopeParsed is HoldsScope against entitlements the caller already
// parsed with GetParsedEntitlements, so a batch of scopes parses them once.
func (ac *AuthorizationChecker) HoldsScopeParsed(ent entitlements.ParsedEntitlements, scope string) bool {
	requirements := ac.ParseRequirements([]kdexv1alpha1.SecurityRequirement{{SchemeBearer: {scope}}})
	return ac.ec.VerifyParsedEntitlements(ent, requirements)
}

func (ac *AuthorizationChecker) CalculateRequirements(
	resource string,
	resourceName string,
	kdexreqs []kdexv1alpha1.SecurityRequirement,
	verbs ...string,
) ([]kdexv1alpha1.SecurityRequirement, error) {
	if resource == "" || resourceName == "" {
		return nil, fmt.Errorf("resource and resourceName must not be empty")
	}

	requirements := entitlements.Requirements{}
	for _, v := range kdexreqs {
		requirements = append(requirements, v)
	}

	requirements, err := ac.ec.CalculateResourceRequirements(resource, resourceName, requirements, verbs...)
	if err != nil {
		return nil, err
	}

	kreq := make([]kdexv1alpha1.SecurityRequirement, 0, len(requirements))
	for _, v := range requirements {
		kreq = append(kreq, v)
	}

	return kreq, nil
}

func (ac *AuthorizationChecker) GetParsedEntitlements(ctx context.Context) entitlements.ParsedEntitlements {
	return ac.ParseEntitlements(ac.userEntitlements(ctx))
}

// DominatesCheck reports whether some entitlement the caller holds DOMINATES
// check (entitlements.Dominates): wildcards count on the held side only, so a
// wildcard spelled in check -- tags::read, vector_stores:*@tags:t:read --
// passes only for a grant at least that broad, never for a narrower one
// (tags:one:read). The held set is HeldForDominance's. A batch resolves
// HeldForDominance once and loops entitlements.Dominates itself.
func (ac *AuthorizationChecker) DominatesCheck(ctx context.Context, check string) bool {
	for _, h := range ac.HeldForDominance(ctx) {
		if entitlements.Dominates(h, check) {
			return true
		}
	}
	return false
}

// HeldForDominance returns the raw entitlement strings a wildcard check is
// compared against with entitlements.Dominates: the caller's authContext
// "entitlements" as GetParsedEntitlements files them under the default
// "bearer" scheme (the scheme HoldsScope verifies; the PAT-bridge "oauth2"
// mirror carries the same strings), or the checker's anonymous entitlements
// when the caller holds none in any scheme. That is a copy of the library's
// private anonymity rule (it doesn't export one);
// TestAuthorizationChecker_HeldForDominanceAnonymityMatchesTheGate pins it to
// the gate's verdict. The result must not be mutated.
func (ac *AuthorizationChecker) HeldForDominance(ctx context.Context) []string {
	userEntitlements := ac.userEntitlements(ctx)
	for _, list := range userEntitlements {
		if len(list) > 0 {
			return userEntitlements[SchemeBearer]
		}
	}
	return ac.anonymousEntitlements
}

// userEntitlements buckets the caller's raw entitlement strings by scheme,
// the map GetParsedEntitlements parses.
func (ac *AuthorizationChecker) userEntitlements(ctx context.Context) entitlements.Entitlements {
	authContext, _ := GetAuthContext(ctx)

	userEntitlements := entitlements.Entitlements{}

	contextEntitlements, _ := authContext.GetEntitlements()
	if len(contextEntitlements) > 0 {
		userEntitlements[SchemeBearer] = contextEntitlements

		// PAT-bridge callers (proxy PASETO PAT -> authContext) authenticated
		// via the authorization-code (oauth2) flow: a PAT IS an oauth2
		// authentication, so the SAME role-resolved entitlements must also
		// satisfy operation requirements declared under the "oauth2" scheme
		// (e.g. {oauth2: ["functions:/api/v1/mcp:read"]}). We mirror them
		// into the "oauth2" bucket here.
		//
		// This is guarded on the PATBridgeClaim marker, which is set ONLY by
		// the proxy PAT bridge — NOT on auth_method=="oauth2" (an ordinary
		// JWT-cookie user who logged in via oauth2 also carries that method
		// but must keep bearer-only bucketing). JWT/cookie/apiKey callers do
		// not carry this marker, so their bucketing is byte-for-byte
		// unchanged. See kdex-tech/host-manager §4.
		if authContext.IsPATBridge() {
			userEntitlements[SchemeOAuth2] = contextEntitlements
		}
	}

	// Off: see AuthorizationChecker.scopeBuckets.
	contextScopes, _ := authContext.GetScopes()
	if ac.scopeBuckets && len(contextScopes) > 0 {
		authMethod, _ := authContext.GetAuthMethod()
		switch authMethod {
		case AuthMethodOIDC:
			userEntitlements["oidc"] = contextScopes
		case AuthMethodOAuth2:
			// APPEND, never assign. This is the second write to the "oauth2"
			// bucket: the first, above, is the PAT-bridge mirror that puts the
			// caller's role-resolved entitlements here so a PAT can satisfy an
			// operation declaring only {oauth2: [...]} — the mirror that makes
			// `Authorization: Bearer <api key>` work on an oauth2-protected
			// function (aa73843).
			//
			// Assigning clobbered it. Nothing carries both a PATBridgeClaim and
			// a scope claim today, and scope bucketing is off (scopeBuckets),
			// so this does not run in production; but the two writes describe
			// different things about the SAME caller, and turning bucketing on
			// with an assignment here would silently un-fix aa73843.
			userEntitlements[SchemeOAuth2] = append(userEntitlements[SchemeOAuth2], contextScopes...)
		}
	}

	return userEntitlements
}

func (ac *AuthorizationChecker) ParseEntitlements(e entitlements.Entitlements) entitlements.ParsedEntitlements {
	return ac.ec.ParseEntitlements(e)
}

func (ac *AuthorizationChecker) ParseRequirements(kdexreqs []kdexv1alpha1.SecurityRequirement) (result entitlements.ParsedRequirements) {
	// Defensive recover: a corrupted slice header (nil data + non-zero len,
	// as observed in production via a DeepCopy edge case on a value-struct
	// SecurityRequirements field) makes `range kdexreqs` segfault. The
	// caller is typically holding a read lock (RebuildMux); a panic here
	// must not propagate up far enough to leak that lock. Returning an
	// empty parsed-requirements set on panic preserves liveness — the
	// affected page falls through to anonymous-access semantics, but the
	// host as a whole keeps reconciling. See kdex-tech/host-manager#26.
	defer func() {
		if r := recover(); r != nil {
			ac.log.Error(nil, "ParseRequirements panic recovered", "panic", r)
			result = ac.ec.ParseRequirements(entitlements.Requirements{})
		}
	}()
	if len(kdexreqs) == 0 {
		return ac.ec.ParseRequirements(entitlements.Requirements{})
	}
	requirements := make(entitlements.Requirements, 0, len(kdexreqs))
	for i := range kdexreqs {
		requirements = append(requirements, kdexreqs[i])
	}
	return ac.ec.ParseRequirements(requirements)
}

// BindRequirements substitutes each {placeholder} in reqs with its bound
// value: a resourceName, and since entitlements v0.7.0 a context name too
// (vector_stores:{vs}@tags:{tag}:read binds both). Delegates to the
// entitlements checker; see its doc comment for the error contract
// (ErrUnboundPlaceholder / ErrInvalidBoundValue / ErrWildcardRequirement).
func (ac *AuthorizationChecker) BindRequirements(
	reqs entitlements.ParsedRequirements,
	binding entitlements.Binding,
) (entitlements.ParsedRequirements, error) {
	return ac.ec.BindRequirements(reqs, binding)
}

// VerifyResourceParsedEntitlements checks the caller against the identity
// "<resource>:<resourceName>:<verb>" plus parsedRequirements.
//
// An identity part containing ':' is an ordinary denial here, (false, nil).
// entitlements v0.7.0 returns an error for it, because joined into the
// identity it would re-split into another shape (since 0.7.0 possibly a
// contextual check on a different resource type). Under v0.6.0 the same
// identity was an opaque string no valid grant could match. A ':' only ever
// arrives from the caller's request (a /-/roles path value, an apitokens sub)
// or from a CR field nothing forbids it in (a page basePath), so every caller
// treating the error as a server fault would answer a caller-triggerable 500
// (#195). The check stays here rather than at each call site because the
// library's error is untyped: it names no sentinel callers could test for.
// Remove this guard once kdex-entitlements exports one (kdex-tech/entitlements#11)
// and callers map it to a denial.
func (ac *AuthorizationChecker) VerifyResourceParsedEntitlements(
	resource string,
	resourceName string,
	parsedEntitlements entitlements.ParsedEntitlements,
	parsedRequirements entitlements.ParsedRequirements,
	verbs ...string,
) (bool, error) {
	if identityHasColon(resource, resourceName, verbs) {
		ac.log.V(1).Info("identity contains ':'; denied", "resource", resource, "resourceName", resourceName)
		return false, nil
	}
	return ac.ec.VerifyResourceParsedEntitlements(resource, resourceName, parsedEntitlements, parsedRequirements, verbs...)
}

// identityHasColon reports whether any identity part contains ':'. An empty
// resource or resourceName is still the library's error to report.
func identityHasColon(resource, resourceName string, verbs []string) bool {
	if strings.Contains(resource, ":") || strings.Contains(resourceName, ":") {
		return true
	}
	return len(verbs) > 0 && strings.Contains(verbs[0], ":")
}
