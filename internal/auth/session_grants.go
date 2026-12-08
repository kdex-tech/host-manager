package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strconv"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/sign"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// grantGeneration returns the current shared grant-generation token, or "" when
// no membership mutation has been observed yet (the stable sentinel).
func (e *Exchanger) grantGeneration(ctx context.Context) string {
	if e == nil || e.grantGenCache == nil {
		return ""
	}
	if raw, found, _, err := e.grantGenCache.Get(ctx, grantGenKey); err == nil && found {
		return raw
	}
	return ""
}

// BumpGrantGeneration advances the shared grant generation so every cached
// browser-session grant becomes stale and is re-resolved on the next request.
// Called from the proxy when a membership mutation succeeds (#203).
//
// The token is a per-process random nonce plus a monotonic counter, NOT a
// wall-clock stamp: the value is used as an equality/cache-key token and must be
// unique across the 60s TTL window regardless of clock behaviour, so a backward
// clock step can never reproduce a still-cached generation value (DI-F2/SEC-S4).
func (e *Exchanger) BumpGrantGeneration(ctx context.Context) {
	if e == nil || e.grantGenCache == nil {
		return
	}
	gen := e.grantGenNonce + "-" + strconv.FormatUint(e.grantGenSeq.Add(1), 10)
	if e.grantGenNonce == "" {
		// An Exchanger built without NewExchanger (e.g. &Exchanger{} in a test)
		// has no nonce; fall back to a wall-clock seed so the token is still
		// non-empty and advances on every call.
		gen = strconv.FormatInt(time.Now().UnixNano(), 10) + "-" + strconv.FormatUint(e.grantGenSeq.Add(1), 10)
	}
	_ = e.grantGenCache.Set(ctx, grantGenKey, gen)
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
//   - A User binds on the configured binding key (e.g. email), recomputed
//     from the token's own claims, as the logins resolve it from their IdP
//     claims (#215), so an email-keyed KDexRoleBinding holds per request. A
//     token that does not carry the claim, or one issued to an OAuth client
//     whose claim a claimMappings rule writes (#311), binds on the key its
//     user's last login recorded instead, as a PAT does (#312).
//   - A Client binds on its client, as a Client, as the client_credentials
//     mint does, so a binding narrowed to [User] grants it nothing.
//   - LEGACY(#268): a kind-less token classified as a Client is one named
//     like a client: a user session from before the client existed, or a
//     client's token in a cookie. It gets no grants (#243).
//   - A kind this release does not know gets no grants: it fails closed.
//
// A session refused a binding (named like a client) is not an outage, so
// it is logged at V(1) and gets no grants either. Neither line names the
// sub or the binding key, which may be an email (#215).
func (c *Config) refreshSessionGrants(reqCtx context.Context, ac AuthContext, e *Exchanger) {
	if ac == nil || e == nil {
		return
	}
	if marker, _ := ac[CapUsesClaim].(bool); marker {
		return // never re-inflate an attenuated capability token
	}
	subject, err := ac.GetSubject()
	if err != nil || subject == "" {
		return
	}
	bs, err := e.jwtBindingSubject(ac, subject)
	if err != nil {
		logf.FromContext(reqCtx).V(1).Info("withholding the grants of a host token", "reason", err.Error())
		clearGrants(ac)
		return
	}
	e.resolveLiveGrants(reqCtx, ac, bs, jwtGrantScope(ac), c.Signer.Project)
}

// errNoGrantsForKind refuses the grants of a credential whose kind gets none.
var errNoGrantsForKind = errors.New("a credential of this kind gets no grants")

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
// email; an OAuth client's token) binds on what its login recorded (#313).
func isOIDCSession(ac AuthContext) bool {
	method, _ := ac["auth_method"].(string)
	idp, _ := ac["idp"].(string)
	return method == string(AuthMethodOIDC) && idp == IDPOIDC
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
	if _, scoped := ac["scope"]; !scoped {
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

// resolveLiveGrants resolves bs's roles/entitlements against live membership
// and puts them on ac, narrowed by scope, replacing whatever ac carried: a
// token minted before #313 still carries grants, and they are never
// trusted. It is the one live grant path: every credential the host gate
// accepts takes it (#313). It reports whether the grants resolved.
//
// The membership resolve, the backend Lookup and the projection through the
// host claimMappings (project) run as at mint, so mapper-folded grants (for
// example `vs_entitlements`) are unchanged. Results are coalesced in the
// shared grant cache, keyed by generation so a membership mutation (which
// bumps the generation) forces a fresh resolve. On a cache miss the resolve
// itself is additionally coalesced in-process via a singleflight.Group keyed
// the same way, so a parallel fan-out of requests for one subject fires
// exactly one live resolve instead of one per request.
//
// A failed resolve (membership, backend Lookup or projection) is ANONYMOUS:
// ac gets empty roles and entitlements, and only the anonymous entitlements
// apply. It replaces #203's fail-open to the frozen token (SEC-S3). The
// line names the stage, never the sub or the binding key.
func (e *Exchanger) resolveLiveGrants(
	reqCtx context.Context, ac AuthContext, bs BindingSubject, scope grantScope,
	project func(jwt.MapClaims) (jwt.MapClaims, error),
) bool {
	// The marker is the resolver's to set, never an input to it.
	delete(ac, sign.ClaimGrantsWithheld)
	subject, _ := ac.GetSubject()
	if bs.Kind != kdexv1alpha1.SubjectKindUser && bs.Kind != kdexv1alpha1.SubjectKindClient {
		logf.FromContext(reqCtx).V(1).Info("withholding the grants of a credential",
			"reason", errNoGrantsForKind.Error(), "kind", string(bs.Kind))
		clearGrants(ac)
		return false
	}

	// Bound every shared-cache (Valkey) call so a slow shared cache can't hang
	// the whole surface (PERF-F2). A Get/Set error under the timed-out ctx
	// falls through to a fresh resolve. The backend HTTP Lookup keeps its own
	// (2s) timeout; bounding that is out of scope here.
	ctx, cancel := context.WithTimeout(reqCtx, grantResolveTimeout)
	defer cancel()

	// The client is part of the key: the cached projection ran the host
	// claimMappings over the credential's whole context, client_id included,
	// so a rule deriving a grant from it must not hand one client's grants to
	// another client's session, or to a browser session, which has none
	// (#295). So are the kind and the binding key (hashed, as it may be an
	// email), which decide what the resolve matches. Every part is quoted so
	// no subject or client id can forge another tuple's key.
	clientID, _ := ac[ClaimClientID].(string)
	bindingKey := sha256.Sum256([]byte(bs.Key))
	key := e.grantGeneration(ctx) + "|" + strconv.Quote(subject) + "|" + strconv.Quote(clientID) +
		"|" + strconv.Quote(string(bs.Kind)) + "|" + hex.EncodeToString(bindingKey[:8])

	// Fast path: current-generation cache hit.
	if e.grantCache != nil {
		if raw, found, _, gerr := e.grantCache.Get(ctx, key); gerr == nil && found && raw != "" {
			var projected jwt.MapClaims
			if json.Unmarshal([]byte(raw), &projected) == nil {
				overlayScopedClaims(ac, projected, scope)
				return true
			}
		}
	}

	// Miss / stale generation: resolve fresh against live membership. Coalesced
	// per key so a parallel fan-out of requests from one credential (e.g.
	// right after a generation bump) collapses to a single live resolve; each
	// caller still overlays onto its own ac/scope below.
	result, rerr, _ := e.grantGroup.Do(key, func() (any, error) {
		roles, ents, rerr := e.ResolveInternalRolesAndEntitlements(bs)
		if rerr != nil {
			return nil, fmt.Errorf("membership resolve: %w", rerr)
		}
		backend, berr := e.ResolveSubjectClaimsLive(subject)
		if berr != nil {
			return nil, fmt.Errorf("backend lookup: %w", berr)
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
		for k, v := range ac {
			signingContext[k] = v
		}
		signingContext["sub"] = subject
		signingContext["roles"] = roles
		signingContext["entitlements"] = ents
		mergeBackendClaims(signingContext, backend)

		projected, perr := project(signingContext)
		if perr != nil {
			return nil, fmt.Errorf("projection: %w", perr)
		}
		if e.grantCache != nil {
			if payload, merr := json.Marshal(projected); merr == nil {
				_ = e.grantCache.Set(ctx, key, string(payload), cache.WithTTL(jitteredGrantTTL()))
			}
		}
		return projected, nil
	})
	projected, ok := result.(jwt.MapClaims)
	if rerr != nil || !ok {
		if rerr == nil {
			rerr = errors.New("projection: no claims")
		}
		logf.FromContext(reqCtx).Info("could not resolve the grants of a credential; it acts with none",
			"reason", rerr.Error(), "site", bs.Site, "kind", string(bs.Kind))
		clearGrants(ac)
		return false
	}
	overlayScopedClaims(ac, projected, scope)
	return true
}

// clearGrants leaves ac with no roles and no entitlements: anonymous, as
// far as its grants go (#313). It marks ac (sign.ClaimGrantsWithheld) so
// nothing later adds one back: no claimMappings run (EnrichAuthContext, a
// FAT's Project) and no backend claim.
func clearGrants(ac AuthContext) {
	ac["roles"] = []string{}
	ac["entitlements"] = []string{}
	ac[sign.ClaimGrantsWithheld] = true
}

// GrantsWithheld reports whether ac's grants were withheld (a failed live
// resolve, #313): it is anonymous, and nothing may grant it more.
func GrantsWithheld(ac AuthContext) bool {
	return sign.GrantsWithheld(ac)
}

// overlayScopedClaims replaces roles/entitlements on ac with the freshly
// projected values, but only for a claim scope allows, so the live resolve
// can only narrow to what the credential was scoped for, never widen it.
//
// It intentionally overlays ONLY roles/entitlements — the only claims the
// live resolve derives. The other scope-controlled families (email, profile)
// stay exactly as the token carried them; those were already scope-confined
// at mint by sign.confineByScope, so re-confining them here would be
// redundant. If a future scope-controlled family is added to confineByScope,
// it must be considered here too (#203 DRY-1).
func overlayScopedClaims(ac AuthContext, projected jwt.MapClaims, scope grantScope) {
	delete(ac, sign.ClaimGrantsWithheld)
	for _, claim := range []string{"roles", "entitlements"} {
		delete(ac, claim)
		if scope.allows(claim) {
			if v, ok := projected[claim]; ok {
				ac[claim] = cloneClaimValue(v)
			}
		}
	}
}

// cloneClaimValue returns a shallow copy of a slice claim value so callers that
// share one projected map (singleflight coalescing) each own their slice header
// (#203 quad DI-F4/SEC-S6).
func cloneClaimValue(v any) any {
	switch s := v.(type) {
	case []string:
		return slices.Clone(s)
	case []any:
		return slices.Clone(s)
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
