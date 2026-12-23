package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/sign"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// grantGeneration returns the current shared grant-generation token, "" when
// no membership mutation has been observed yet (the stable sentinel), and
// whether it could be read. A read that fails or times out (bounded by
// grantResolveTimeout) reports false, and the caller then neither reads nor
// writes the grant cache: it cannot tell a current entry from one a bump it
// missed made stale (#313 SEC-1).
//
// A missing key is the "" sentinel only until this replica has seen a
// bumped generation. After that, a missing key means the generation was lost
// (a Valkey failover to a replica that missed the bump, a flush), and ""
// would serve entries cached before the first bump past a revocation, so it
// too reports false until a generation is readable again (#313 R-6b).
func (e *Exchanger) grantGeneration(ctx context.Context) (string, bool) {
	if e == nil || e.grantGenCache == nil {
		return "", true
	}
	readCtx, cancel := context.WithTimeout(ctx, grantResolveTimeout)
	defer cancel()
	raw, found, _, err := e.grantGenCache.Get(readCtx, grantGenKey)
	if err != nil {
		return "", false
	}
	if !found || raw == "" {
		if e.grantGenSeen.Load() {
			log := logf.FromContext(ctx).V(1)
			if e.grantGenLossLog.allow(time.Now()) {
				log = logf.FromContext(ctx)
			}
			log.Info("the grant generation is missing after a bump was seen; resolving grants live")
			return "", false
		}
		return "", true
	}
	e.grantGenSeen.Store(true)
	return raw, true
}

// BumpGrantGeneration advances the shared grant generation so every cached
// live grant resolve (a browser session's, a bearer JWT's or a PAT's)
// becomes stale and is re-resolved on the next request.
// Called from the proxy when a membership mutation succeeds (#203).
//
// A failed write is logged and not returned: the proxy cannot undo the
// mutation it is reporting, and the grant TTL bounds how long a cached
// resolve can lag it. A caller that can retry uses TryBumpGrantGeneration.
func (e *Exchanger) BumpGrantGeneration(ctx context.Context) {
	if err := e.TryBumpGrantGeneration(ctx); err != nil {
		logf.FromContext(ctx).Error(err, "could not bump the grant generation; cached grants may lag until they expire",
			"grantTTL", sessionGrantTTL)
	}
}

// TryBumpGrantGeneration is BumpGrantGeneration, returning a failed write
// instead of logging it. The KDexInternalHost reconcile calls it after the
// host swap when a grant input changed, and records the change as done only
// when it returns nil, so the next reconcile retries a failed bump (#319).
// A nil Exchanger, or one without a generation cache, has nothing to bump.
//
// The token is a per-process random nonce plus a monotonic counter, NOT a
// wall-clock stamp: the value is used as an equality/cache-key token and must be
// unique across the 60s TTL window regardless of clock behaviour, so a backward
// clock step can never reproduce a still-cached generation value (DI-F2/SEC-S4).
func (e *Exchanger) TryBumpGrantGeneration(ctx context.Context) error {
	if e == nil || e.grantGenCache == nil {
		return nil
	}
	gen := e.grantGenNonce + "-" + strconv.FormatUint(e.grantGenSeq.Add(1), 10)
	if e.grantGenNonce == "" {
		// An Exchanger built without NewExchanger (e.g. &Exchanger{} in a test)
		// has no nonce; fall back to a wall-clock seed so the token is still
		// non-empty and advances on every call.
		gen = strconv.FormatInt(time.Now().UnixNano(), 10) + "-" + strconv.FormatUint(e.grantGenSeq.Add(1), 10)
	}
	// This replica now knows a bumped generation exists, so from here a
	// missing key is a lost generation, even if this write failed.
	e.grantGenSeen.Store(true)
	return e.grantGenCache.Set(ctx, grantGenKey, gen)
}

// takesBackendLookup reports whether a subject bound as bs takes backend
// Lookup claims. A Client does not: its grants come from its
// KDexRoleBindings only, and the backend Lookup is for users. This is the
// one place the rule is written; every resolve of a subject's backend
// claims asks it first.
//
// It has to hold for the mint as well as the proxy. In 0.40.4 the
// client_credentials+resource mint looked its client up (#332 quad G3).
// When the host's Lookup backend is itself a client (eum, as
// eum-blobsqlite) whose Lookup handler needs the very token being minted,
// that mint waited on a Lookup the backend could answer only once the mint
// was done, until the Lookup timed out, and the host request that made the
// backend mint failed with it. The kind comes from the verified binding
// subject, never from request input.
func takesBackendLookup(bs BindingSubject) bool {
	return bs.Kind != kdexv1alpha1.SubjectKindClient
}

// ResolveSubjectClaimsLive resolves a subject's backend Lookup claims live
// through the provider, with no cache. It is the core of the cached
// ResolveSubjectClaims, and is called directly for a decision that must not
// lag a change: the live grant resolve (whose grant cache is its coalescing
// layer) and the provisioned-subject mint (#237). A non-nil error means a
// configured Lookup was unavailable, so the result cannot be trusted as
// complete; each caller chooses its outage behaviour (the live grant resolve
// withholds every grant, #313; the mint answers 503). Providers that only
// implement the no-error ResolveClaims (test stubs) never error here.
func (e *Exchanger) ResolveSubjectClaimsLive(subject string) (jwt.MapClaims, error) {
	if e == nil || e.sp == nil || subject == "" {
		return nil, nil
	}
	if resolver, ok := e.sp.(interface {
		ResolveClaimsWithError(string) (jwt.MapClaims, error)
	}); ok {
		return resolver.ResolveClaimsWithError(subject)
	}
	if resolver, ok := e.sp.(interface {
		ResolveClaims(string) jwt.MapClaims
	}); ok {
		return resolver.ResolveClaims(subject), nil
	}
	return nil, nil
}

// refreshSessionGrants resolves the roles/entitlements of a host JWT, a
// cookie's or a bearer's, live, and puts them on ac: a host token carries
// none (#313), and a grant or revocation takes effect on the next request
// (#203). A capability token is skipped: its attenuated entitlements are its
// whole authority. The resolve itself is resolveLiveGrants, the one live
// grant path, which a PAT takes too (PATAuthContext).
//
// The binding subject follows the token's kind (ContextSubjectKind, #255):
//   - A User binds on the configured binding key (e.g. email)
//     (jwtBindingSubject). On a host binding on sub, that is its sub. An
//     OIDC session (isOIDCSession) carrying the claim, on a host whose
//     claimMappings write no claim the key depends on, recomputes it from
//     its own claims, as its login resolved it from the IdP's (#215). Any
//     other token binds on the key its user's last sign-in or refresh
//     recorded, else its sub (#312); but where a claimMappings rule writes
//     a claim the key depends on, only an OIDC session reads that record,
//     and every other token (an OAuth client's, #311; a local login's)
//     binds on its sub (bindingKeyReadable, #313 R2).
//   - A Client binds on its client, as a Client, as the client_credentials
//     mint does, so a binding narrowed to [User] grants it nothing. It
//     takes no backend Lookup claims (takesBackendLookup).
//   - LEGACY(#268): a kind-less token classified as a Client is one named
//     like a client: a user session from before the client existed, or a
//     client's token in a cookie. It gets no grants (#243).
//   - A kind this release does not know gets no grants: it fails closed.
//
// A session refused a binding (named like a client) is not an outage, so
// it is logged at V(1) and gets no grants either. Neither line names the
// sub or the binding key, which may be an email (#215).
//
// A User whose token's scope allows entitlements also gets the backend
// Lookup claims the resolve fetched merged onto ac, as a PAT does, so the
// function rules the proxy runs read them (#334 item 8).
func (c *Config) refreshSessionGrants(reqCtx context.Context, ac AuthContext, e *Exchanger) {
	if ac == nil || e == nil {
		return
	}
	if ac.IsCapability() {
		return // never re-inflate an attenuated capability token
	}
	// A token whose scope withholds a grant family acts here with fewer
	// grants than its subject holds, so it is attenuated: the FAT minted for
	// it is marked and cannot be exchanged up to the full set (#332). The
	// marker is decided here, from the token's scope, never carried from
	// the token (the gate drops it on parse).
	if s := jwtGrantScope(ac); !s.allows("roles") || !s.allows("entitlements") {
		ac.MarkAttenuated()
	} else {
		delete(ac, ClaimAttenuated)
	}
	subject, err := ac.GetSubject()
	if err != nil || subject == "" {
		// The gate refuses a subjectless credential (ErrSubjectlessCredential);
		// one that gets here anyway keeps none of the grants it carries.
		clearGrants(ac)
		return
	}
	bs, err := e.jwtBindingSubject(ac, subject)
	if err != nil {
		logf.FromContext(reqCtx).V(1).Info("withholding the grants of a host token", "reason", grantRefusalReason(err))
		clearGrants(ac)
		return
	}
	scope := jwtGrantScope(ac)
	backend, ok := e.resolveLiveGrants(reqCtx, ac, bs, scope, c.Signer.Project)
	if ok && scope.allows("entitlements") {
		// The function rules the proxy runs on ac (EnrichAuthContext) see
		// the subject's backend Lookup claims, as they do at the mint and
		// for a PAT, so one User is granted or refused alike on all three
		// paths (#334 item 8). They are the claims the resolve's own Lookup
		// returned (one Lookup per resolve; a Client takes none), merged
		// only where the token's scope lets it act with entitlements, the
		// condition the mint merges them on. mergeBackendClaims never
		// overwrites a claim the token carries nor sets a reserved one, and
		// a FAT signed from ac carries only allowlisted and mapped claims.
		//
		// The token's scope confines them as it confined the token at
		// signing: a backend email or profile claim merges only where the
		// scope grants that family, so a client the user did not grant
		// `email` or `profile` cannot get them back from the backend, in
		// whoami or in a FAT. A scope-less client_credentials token (all)
		// signed unconfined, and a Client takes no Lookup anyway. The rule
		// is consentedBackendClaims, shared with token exchange.
		mergeBackendClaims(jwt.MapClaims(ac), consentedBackendClaims(backend, ac))
	}
}

// errNoGrantsForKind refuses the grants of a credential whose kind gets none.
var errNoGrantsForKind = errors.New("a credential of this kind gets no grants")

// grantRefusalReason is the fixed reason a binding refusal is logged by: a
// refusal's error text names the binding key, which may be an email (#215).
func grantRefusalReason(err error) string {
	switch {
	case errors.Is(err, ErrSubjectNamesClient):
		return ErrSubjectNamesClient.Error()
	case errors.Is(err, errNoGrantsForKind):
		return errNoGrantsForKind.Error()
	default:
		return "binding refused"
	}
}

// grantStageError is a live resolve's failure at one stage: membership,
// the backend Lookup or the projection. Only the stage is logged; the
// failure's text may carry a backend's URL or answer.
type grantStageError struct {
	stage string
	err   error
}

func (e *grantStageError) Error() string { return e.stage + ": " + e.err.Error() }
func (e *grantStageError) Unwrap() error { return e.err }

// grantStageProjection is the projection stage, and the stage of a failure
// that names none.
const grantStageProjection = "projection"

// grantStage is the stage err failed at.
func grantStage(err error) string {
	if se, ok := errors.AsType[*grantStageError](err); ok {
		return se.stage
	}
	return grantStageProjection
}

// jwtBindingSubject is the binding subject a host JWT's grants resolve on
// live. See refreshSessionGrants.
func (e *Exchanger) jwtBindingSubject(ac AuthContext, subject string) (BindingSubject, error) {
	recorded, _ := ac[ClaimSubjectKind].(string)
	switch kind := e.ContextSubjectKind(ac); {
	case kind == kdexv1alpha1.SubjectKindClient && recorded != "":
		bs := clientBindingSubject(subject)
		bs.Site = SiteSessionGrantRefresh
		return bs, nil
	case kind == kdexv1alpha1.SubjectKindClient: // LEGACY(#268)
		return BindingSubject{}, ErrSubjectNamesClient
	case kind != kdexv1alpha1.SubjectKindUser:
		return BindingSubject{}, fmt.Errorf("%w: %q", errNoGrantsForKind, kind)
	}
	claims := jwt.MapClaims(ac)
	oidcSession := isOIDCSession(ac)
	if e.bindsOnSub() || (oidcSession && e.carriesBindingClaim(claims) && len(e.mappedBindingClaims()) == 0) {
		return e.userBindingSubject(claims, subject, SiteSessionGrantRefresh)
	}
	if err := e.refuseClientNamedIdentity(subject); err != nil {
		return BindingSubject{}, err
	}
	// On a host whose claimMappings write a claim the key depends on, only
	// an OIDC session reads its login's record: the raw id_token's key. An
	// authorization-code session there binds on its sub (#311).
	return e.recordedBindingSubject(subject, kdexv1alpha1.SubjectKindUser, SiteSessionGrantRefresh, oidcSession)
}

// isOIDCSession reports whether ac is a session an OIDC login minted, or a
// refresh of one: its claims, the binding claim among them, are what the IdP
// asserted. auth_method and idp are mint-decided and reserved, so neither a
// token's issuer-side claims nor a claimMappings rule can forge them. Any
// other token (a local or LDAP login, whose subject Secret may supply an
// email; an OAuth client's token) binds on the key its user's last sign-in
// or refresh recorded, else its sub, and on its sub wherever a
// claimMappings rule writes a claim the key depends on (bindingKeyReadable,
// #313 R2).
func isOIDCSession(ac AuthContext) bool {
	method, _ := ac.GetAuthMethod()
	idp, _ := ac[ClaimIDP].(string)
	return method == AuthMethodOIDC && idp == IDPOIDC
}

// bindsOnSub reports whether the host binds roles on `sub`, so a token's
// claims alone decide the key.
func (e *Exchanger) bindsOnSub() bool {
	return len(bindingKeyInputs(e.config.OIDC.RoleBindingClaim, e.config.OIDC.RequireEmailVerified)) == 0
}

// carriesBindingClaim reports whether claims hold the configured binding
// claim.
func (e *Exchanger) carriesBindingClaim(claims jwt.MapClaims) bool {
	_, ok := claims[e.config.OIDC.RoleBindingClaim]
	return ok
}

// grantScope is which grant claims a credential may act with: all of them,
// or those its OAuth scope names.
type grantScope struct {
	all    bool
	scopes []string
}

// allGrants is the grant scope of a credential with no OAuth scope: a PAT,
// whose static scp authorizes nothing here.
var allGrants = grantScope{all: true}

// jwtGrantScope is a host JWT's grant scope: its `scope` claim. A
// client_credentials token minted with no scope acts with both families, as
// its mint defaulted to; any other token without one acts with neither.
func jwtGrantScope(ac AuthContext) grantScope {
	if _, scoped := ac[ClaimScope]; !scoped {
		if _, ok := ac.ClientCredentialsSubject(); ok {
			return allGrants
		}
	}
	scopes, _ := ac.GetScopes()
	return grantScope{scopes: scopes}
}

// allows reports whether the scope lets a credential act with claim.
func (s grantScope) allows(claim string) bool {
	return s.all || slices.Contains(s.scopes, claim)
}

// patMintScopes are the scope families a PAT carries in full: its
// subject's roles and entitlements (allGrants) and the backend's email and
// profile claims, unconfined (PATAuthContext).
var patMintScopes = []string{"roles", "entitlements", "email", "profile"}

// PATMintWithheldScope reports the first of patMintScopes a user host JWT's
// OAuth scope withholds, and true, when it does: such a token may not mint
// a PAT, which would carry what the user did not consent its client (#334).
// It is false for every other caller:
//   - a first-party browser session, granted defaultSessionScopes, which
//     holds all four;
//   - a client_credentials token, governed by its own client's grants (the
//     provisioned-subject mint included);
//   - a PAT context, which carries `scp` and no `scope` (and is no identity
//     at /-/apitokens/mint anyway);
//   - a user host JWT with no `scope`: it acts with no grants at all
//     (jwtGrantScope) and is marked attenuated (refreshSessionGrants), so
//     the mint's own entitlement check refuses it.
func PATMintWithheldScope(ac AuthContext) (string, bool) {
	if _, scoped := ac[ClaimScope]; !scoped {
		return "", false
	}
	if _, ok := ac.ClientCredentialsSubject(); ok {
		return "", false
	}
	scope := jwtGrantScope(ac)
	for _, family := range patMintScopes {
		if !scope.allows(family) {
			return family, true
		}
	}
	return "", false
}

// consentedBackendClaims is the one consent rule for backend Lookup claims
// (#334 item 8): the backend claims a credential whose claims are token may
// take. A token that carries a `scope` claim (ClaimScope: a host JWT, or a
// FAT minted for one) acts under its OAuth consent, so backend loses the
// scope-controlled identity families (email, profile) that scope does not
// grant, confined as SignIdentity confines a token it signs
// (sign.ConfineToScope); every other backend claim is kept. A token without
// one takes backend unconfined: a PAT (scp, no OAuth consent), its FAT, and
// a scope-less client_credentials token (which takes no Lookup anyway). A
// scope-less user host JWT never gets here: it acts with no grants
// (jwtGrantScope), so refreshSessionGrants merges nothing for it, and the
// FAT minted for it is attenuated, so token exchange refuses it.
//
// Both merge sites decide through it: refreshSessionGrants (the proxy) and
// ExchangeForSubject (token exchange). It confines a copy: the resolve
// caches the backend map it returns, and a PAT reads the same map
// unconfined.
func consentedBackendClaims(backend jwt.MapClaims, token AuthContext) jwt.MapClaims {
	if backend == nil {
		return nil
	}
	if _, scoped := token[ClaimScope]; !scoped {
		return backend
	}
	scopes, _ := token.GetScopes()
	confined := maps.Clone(backend)
	sign.ConfineToScope(confined, scopes)
	return confined
}

// resolveLiveGrants resolves bs's roles/entitlements against live membership
// and puts them on ac, narrowed by scope, replacing whatever ac carried: a
// token minted before #313 still carries grants, and they are never
// trusted. It is the one live grant path: every credential the host gate
// accepts takes it (#313). It returns the backend Lookup claims the resolve
// used, which a PAT merges onto its context, and a host JWT too when its
// scope allows entitlements (one Lookup per resolve), and
// whether the grants resolved.
//
// The membership resolve, the backend Lookup (a User's only; a Client takes
// none, takesBackendLookup) and the projection through the host
// claimMappings (project) run as at mint, so mapper-folded grants (for
// example `vs_entitlements`) are unchanged. Results are coalesced in the
// shared grant cache (grantCacheKey), keyed by generation so a membership
// mutation (which bumps the generation) forces a fresh resolve. When the
// generation cannot be read, the cache is neither read nor written: an entry
// may predate a bump this request cannot see. On a cache miss the resolve
// itself is additionally coalesced in-process via a singleflight.Group keyed
// the same way, so a parallel fan-out of requests for one subject fires
// exactly one live resolve instead of one per request.
//
// Every shared-cache call is bounded by grantResolveTimeout, each on its own
// context, so a slow shared cache cannot hang the surface; the write runs
// detached from the request, so a resolve slower than the bound (a slow
// backend Lookup) still caches its result.
//
// A failed resolve (membership, backend Lookup or projection) is ANONYMOUS:
// ac gets empty roles and entitlements, and only the anonymous entitlements
// apply. It replaces #203's fail-open to the frozen token (SEC-S3). The
// failure is remembered for grantFailureTTL on this replica, so an outage
// costs one Lookup per credential per window, and logged at V(0) at most once
// per window per replica (V(1) otherwise). The line names the stage, the
// site and the kind only: never the sub, the binding key or the failure's
// text, which may carry a backend's URL or answer.
func (e *Exchanger) resolveLiveGrants(
	reqCtx context.Context, ac AuthContext, bs BindingSubject, scope grantScope,
	project func(jwt.MapClaims) (jwt.MapClaims, error),
) (jwt.MapClaims, bool) {
	// The marker is the resolver's to set, never an input to it.
	delete(ac, sign.ClaimGrantsWithheld)
	subject, _ := ac.GetSubject()
	if bs.Kind != kdexv1alpha1.SubjectKindUser && bs.Kind != kdexv1alpha1.SubjectKindClient {
		logf.FromContext(reqCtx).V(1).Info("withholding the grants of a credential",
			"reason", errNoGrantsForKind.Error(), "kind", string(bs.Kind))
		clearGrants(ac)
		return nil, false
	}

	gen, genRead := e.grantGeneration(reqCtx)
	key, hashed := grantCacheKey(gen, ac, bs)
	cacheable := genRead && hashed && e.grantCache != nil
	if !genRead {
		key = grantKeyNoGeneration + key
	}

	if e.grantFailures.recent(key, time.Now()) {
		clearGrants(ac)
		return nil, false
	}

	// Fast path: current-generation cache hit.
	if cacheable {
		if grants, ok := e.cachedGrants(reqCtx, key); ok {
			overlayScopedClaims(ac, grants.Projected, scope)
			return grants.Backend, true
		}
	}

	// Miss / stale generation: resolve fresh against live membership. Coalesced
	// per key so a parallel fan-out of requests from one credential (e.g.
	// right after a generation bump) collapses to a single live resolve; each
	// caller still overlays onto its own ac/scope below.
	result, rerr, _ := e.grantGroup.Do(key, func() (any, error) {
		grants, err := e.resolveGrants(ac, subject, bs, project)
		if err != nil {
			return nil, err
		}
		if cacheable {
			e.cacheGrants(reqCtx, key, grants)
		}
		return grants, nil
	})
	grants, ok := result.(*resolvedGrants)
	if rerr != nil || !ok {
		now := time.Now()
		e.grantFailures.remember(key, now)
		log := logf.FromContext(reqCtx).V(1)
		if e.grantFailures.shouldLog(now) {
			log = logf.FromContext(reqCtx)
		}
		log.Info("could not resolve the grants of a credential; it acts with none",
			"stage", grantStage(rerr), "site", bs.Site, "kind", string(bs.Kind))
		clearGrants(ac)
		return nil, false
	}
	overlayScopedClaims(ac, grants.Projected, scope)
	// Coalesced callers share the leader's result: each gets its own copy
	// of the backend claims, so no request can change what another merges.
	return cloneClaims(grants.Backend), true
}

// cloneClaims deep-copies claims (cloneClaimValue); nil stays nil.
func cloneClaims(claims jwt.MapClaims) jwt.MapClaims {
	if claims == nil {
		return nil
	}
	out := make(jwt.MapClaims, len(claims))
	for k, v := range claims {
		out[k] = cloneClaimValue(v)
	}
	return out
}

// resolvedGrants is one live resolve's result, as the grant cache holds it: the
// projection the grants are read from, and the backend Lookup claims it
// folded, which a PAT merges onto its context.
type resolvedGrants struct {
	Projected jwt.MapClaims `json:"projected"`
	Backend   jwt.MapClaims `json:"backend,omitempty"`
}

// resolveGrants is the uncached live resolve: membership, the backend
// Lookup (a User's only: takesBackendLookup), then the projection through
// the host claimMappings.
func (e *Exchanger) resolveGrants(
	ac AuthContext, subject string, bs BindingSubject, project func(jwt.MapClaims) (jwt.MapClaims, error),
) (*resolvedGrants, error) {
	roles, ents, err := e.ResolveInternalRolesAndEntitlements(bs)
	if err != nil {
		return nil, &grantStageError{stage: "membership resolve", err: err}
	}
	var backend jwt.MapClaims
	if takesBackendLookup(bs) {
		backend, err = e.ResolveSubjectClaimsLive(subject)
		if err != nil {
			return nil, &grantStageError{stage: "backend lookup", err: err}
		}
	}

	if roles == nil {
		roles = []string{}
	}
	if ents == nil {
		ents = []string{}
	}
	// Seed the signing context from the credential's own claims so the
	// claim-mapping sees the same input shape it saw at mint (email, idp,
	// and any other minted claim). Then override the freshly-resolved
	// authoritative claims and merge backend Lookup claims through the
	// same guarded helper the mint path uses: mergeBackendClaims skips
	// reservedMintClaims (incl. sub) and never overwrites an existing
	// key, so a backend Lookup response can neither rebind identity
	// (#140) nor bypass the internal role resolver, and re-projection
	// stays faithful to mint for non-membership-only mappers (#203 quad
	// DI-F1 / SEC-S1).
	signingContext := jwt.MapClaims{}
	maps.Copy(signingContext, ac)
	signingContext["sub"] = subject
	signingContext["roles"] = roles
	signingContext["entitlements"] = ents
	mergeBackendClaims(signingContext, backend)

	projected, err := project(signingContext)
	if err != nil {
		return nil, &grantStageError{stage: grantStageProjection, err: err}
	}
	if projected == nil {
		return nil, &grantStageError{stage: grantStageProjection, err: errors.New("no claims")}
	}
	return &resolvedGrants{Projected: projected, Backend: backend}, nil
}

// cachedGrants reads key from the grant cache, under its own bounded
// context.
func (e *Exchanger) cachedGrants(reqCtx context.Context, key string) (*resolvedGrants, bool) {
	ctx, cancel := context.WithTimeout(reqCtx, grantResolveTimeout)
	defer cancel()
	raw, found, _, err := e.grantCache.Get(ctx, key)
	if err != nil || !found || raw == "" {
		return nil, false
	}
	var grants resolvedGrants
	if json.Unmarshal([]byte(raw), &grants) != nil || grants.Projected == nil {
		return nil, false
	}
	return &grants, true
}

// cacheGrants writes grants under key, bounded but detached from the
// request: the resolve may have outlived the bound (a slow Lookup), and a
// singleflight leader's cancelled request must not fail the write for its
// followers (#313 PERF-1).
func (e *Exchanger) cacheGrants(reqCtx context.Context, key string, grants *resolvedGrants) {
	payload, err := json.Marshal(grants)
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(reqCtx), grantResolveTimeout)
	defer cancel()
	_ = e.grantCache.Set(ctx, key, string(payload), cache.WithTTL(jitteredGrantTTL()))
}

// grantKeyIgnoredClaims are the claims of a credential's context a cached
// projection does not depend on: its timing and id, the grants the resolve
// replaces, the host's markers, and the per-request snapshots the proxy adds
// later. ClaimAttenuated is among the markers: whether a context is
// attenuated does not change which grants resolve. The FAT cache keys on it
// separately (it is a projected claim), so an attenuated and a normal caller
// never share a FAT.
var grantKeyIgnoredClaims = slices.Concat(
	[]string{"exp", "iat", "nbf", "jti", "auth_time"},
	sign.HostMarkerClaims(),
	[]string{"headers", "cookies"},
	grantClaims,
)

// grantCacheKey is the grant cache's key for a credential's context: the
// generation, the subject, the client (a rule deriving a grant from it must
// not hand one client's grants to another's session, #295), the kind and the
// binding key (hashed, as it may be an email), which decide what the resolve
// matches, and a hash of every other claim the projection reads, so two
// credentials of one subject that a claimMappings rule reads differently
// (auth_method, idp, email_verified, scope...) never share one (#313
// INTEGRITY-6). Every part is quoted so no subject or client id can forge
// another tuple's key. It reports false when the context cannot be hashed;
// such a resolve is not cached.
func grantCacheKey(gen string, ac AuthContext, bs BindingSubject) (string, bool) {
	subject, _ := ac.GetSubject()
	clientID, _ := ac[ClaimClientID].(string)
	bindingKey := sha256.Sum256([]byte(bs.Key))
	key := gen + "|" + strconv.Quote(subject) + "|" + strconv.Quote(clientID) +
		"|" + strconv.Quote(string(bs.Kind)) + "|" + hex.EncodeToString(bindingKey[:8])

	inputs := make(map[string]any, len(ac))
	for k, v := range ac {
		if !slices.Contains(grantKeyIgnoredClaims, k) {
			inputs[k] = v
		}
	}
	raw, err := json.Marshal(inputs) // map keys marshal sorted
	if err != nil {
		return key, false
	}
	sum := sha256.Sum256(raw)
	return key + "|" + hex.EncodeToString(sum[:12]), true
}

// grantFailureTTL is how long a replica remembers a failed live resolve:
// short, so a recovered backend is seen within seconds.
const grantFailureTTL = 5 * time.Second

// grantKeyNoGeneration prefixes the failure-memory and singleflight key of a
// resolve whose generation could not be read (never cached), so it can
// share neither with a resolve that read one. A generation is a hex nonce
// and a counter, or empty, so no real key starts with it.
const grantKeyNoGeneration = "!gen|"

// maxGrantFailures bounds the remembered failures. Past it, expired entries
// are swept, and if none had expired the memory starts over.
const maxGrantFailures = 10_000

// grantFailures is one replica's memory of failed live resolves, by grant
// cache key, and of when it last logged one at V(0). The zero value is ready
// to use.
type grantFailures struct {
	mu    sync.Mutex
	until map[string]time.Time
	log   logWindow
}

// recent reports whether a resolve for key failed within grantFailureTTL.
func (f *grantFailures) recent(key string, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	until, ok := f.until[key]
	return ok && now.Before(until)
}

// remember records a failed resolve for key.
func (f *grantFailures) remember(key string, now time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.until == nil {
		f.until = map[string]time.Time{}
	}
	if _, ok := f.until[key]; !ok && len(f.until) >= maxGrantFailures {
		for k, until := range f.until {
			if !now.Before(until) {
				delete(f.until, k)
			}
		}
		if len(f.until) >= maxGrantFailures {
			clear(f.until)
		}
	}
	f.until[key] = now.Add(grantFailureTTL)
}

// shouldLog reports whether a failure may be logged at V(0): once per
// grantFailureTTL per replica, so an outage is one line per window, not one
// per request (#181).
func (f *grantFailures) shouldLog(now time.Time) bool {
	return f.log.allow(now)
}

// logWindow rate-limits one condition's V(0) log line to once per
// grantFailureTTL per replica. The zero value is ready to use.
type logWindow struct {
	mu   sync.Mutex
	last time.Time
}

// allow reports whether the condition may be logged at V(0) now.
func (w *logWindow) allow(now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if now.Before(w.last.Add(grantFailureTTL)) {
		return false
	}
	w.last = now
	return true
}

// clearGrants leaves ac with no roles and no entitlements: anonymous, as
// far as its grants go (#313). It marks ac (sign.ClaimGrantsWithheld) so
// nothing later adds one back: no claimMappings run (EnrichAuthContext, a
// FAT's Project) and no backend claim.
func clearGrants(ac AuthContext) {
	for _, claim := range grantClaims {
		ac[claim] = []string{}
	}
	ac[sign.ClaimGrantsWithheld] = true
}

// overlayScopedClaims replaces roles/entitlements on ac with the freshly
// projected values, but only for a claim scope allows, so the live resolve
// can only narrow to what the credential was scoped for, never widen it.
//
// It intentionally overlays ONLY the grant claims (sign.GrantClaims) — the
// only claims the live resolve derives. The other scope-controlled families
// (email, profile) stay exactly as the token carried them; those were
// already scope-confined at mint by sign.ConfineToScope, so re-confining
// them here would be redundant. The overlay, clearGrants and the signer's
// grant strip share sign.GrantClaims, so a new grant family is added there
// once (#313 DRY-5).
func overlayScopedClaims(ac AuthContext, projected jwt.MapClaims, scope grantScope) {
	delete(ac, sign.ClaimGrantsWithheld)
	for _, claim := range grantClaims {
		delete(ac, claim)
		if scope.allows(claim) {
			if v, ok := projected[claim]; ok {
				ac[claim] = cloneClaimValue(v)
			}
		}
	}
}

// cloneClaimValue returns a deep copy of a JSON-shaped claim value (maps,
// slices and scalars) so callers that share one resolve's claims
// (singleflight coalescing) each own every map and slice they can reach
// (#203 quad DI-F4/SEC-S6, #313 R-3). Scalars and other types are returned
// as-is.
func cloneClaimValue(v any) any {
	switch s := v.(type) {
	case []string:
		return slices.Clone(s)
	case []any:
		if s == nil {
			return s
		}
		out := make([]any, len(s))
		for i, e := range s {
			out[i] = cloneClaimValue(e)
		}
		return out
	case map[string]any:
		if s == nil {
			return s
		}
		out := make(map[string]any, len(s))
		for k, e := range s {
			out[k] = cloneClaimValue(e)
		}
		return out
	case jwt.MapClaims:
		return cloneClaims(s)
	default:
		return v
	}
}

// jitteredGrantTTL returns sessionGrantTTL with ±15% jitter so grant-cache entries
// written together expire spread out, avoiding a synchronised-expiry stampede
// (#203 quad PERF-F3).
func jitteredGrantTTL() time.Duration {
	delta := (rand.Float64()*2 - 1) * 0.15
	return time.Duration(float64(sessionGrantTTL) * (1 + delta))
}
