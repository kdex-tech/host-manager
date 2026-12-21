package sign

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/dmapper"
	entitlements "github.com/kdex-tech/entitlements/go"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// signerLog is a dedicated logger for token-mint diagnostics, independently
// controllable via --named-log-level=signer=<N>. Every JWT this package issues
// (FAT, session/access, mint_token) flows through SignProjected, so raising it
// surfaces exactly what claims went into every minted token.
var signerLog = logf.Log.WithName("signer")

// ErrSubjectlessCredential is the one error for a credential that names
// nobody. A subject-less credential is NOT a supported configuration: every
// gate in host-manager is keyed on who the caller is, so a token whose `sub`
// is empty is attributable to no one, authorizable against nothing, and
// auditable as nobody.
//
// It is reachable, which is why this is a check and not a comment.
// jwt.MapClaims.GetSubject reports a MISSING `sub` as ("", nil) -- only a
// wrong-TYPED `sub` errors (golang-jwt v5 map_claims.go) -- so a credential
// source that vouches for a login without naming a subject silently produces
// `sub: ""`. Two real sources do exactly that:
//
//   - a subject Secret keyed only by `email` (internal/auth/roles.go): the
//     matcher accepts `email == subject`, and the claims it returns are the
//     Secret's data keys minus `password`, so no `sub` key exists at all;
//   - an http-lookup backend answering `{"ok":true}` or
//     `{"ok":true,"claims":{}}` (internal/auth/lookup_http.go): the backend's
//     `claims` object is returned verbatim, with an EMPTY MapClaims
//     substituted when it is omitted.
//
// LoginLocal never derives a subject from `username`, so nothing downstream
// repairs it.
//
// It lives HERE, in the mint package, because this is where the empty subject
// is first manufactured and because internal/sign is the lowest package every
// token path can reach: internal/auth and internal/auth/apitoken both depend
// on it, and the dependency cannot run back. One sentinel means an operator
// grepping for one message finds every site that refused.
// ErrNonExpiringToken is returned when the final claim set would yield a token
// that never expires: `exp` missing, null, non-numeric, or zero. golang-jwt
// reads `exp: 0` as absent, and a verifier without WithExpirationRequired
// accepts an absent `exp` forever. The signer's default exp can only be lost
// this way through a projection a caller built and handed to SignProjected; a
// claimMappings rule cannot write `exp` (it is reserved, #211). A past exp is
// NOT refused: an already-expired token is harmless. See
// kdex-tech/host-manager#227.
var ErrNonExpiringToken = errors.New("refusing to sign a token that never expires: `exp` is missing, null, non-numeric or zero")

var ErrSubjectlessCredential = errors.New(
	"subject-less credential: the credential source resolved without a `sub` claim")

// SubjectlessRemedy is the operator-facing half of every subject-less
// rejection: what to FIX, not what went wrong. Kept as one exported constant
// so the JWT mint, the PASETO mint, and both validation paths give an
// operator reading the logs the same instruction.
const SubjectlessRemedy = "a credential that names nobody is not a supported configuration; " +
	"fix the credential source so it supplies a subject -- add a `sub` key to the subject Secret, " +
	"or return a non-empty `claims.sub` from the credential-check backend"

// ClaimSubjectKind is the claim recording the kind of a credential's subject
// (kdexv1alpha1.SubjectKind: User or Client), decided once, when the
// credential is issued, and carried from then on. It is defined here, the
// lowest package that signs it, so the JWT signer, the PASETO mint and the
// auth context spell it one way. See kdex-tech/host-manager#255.
const ClaimSubjectKind = "knd"

// ClaimClientID is the RFC 9068 client_id claim: the client a token was
// issued to (an OAuth client's id, or "pat:<jti>" for an API token and
// "cap:<jti>" for a capability, which each act as their own client). The mint decides it, and a backend partitions
// per-client state by it. See kdex-tech/host-manager#295.
const ClaimClientID = "client_id"

// ClaimAuthMethod is how a credential was obtained (local, oidc, oauth2):
// mint-decided and reserved.
const ClaimAuthMethod = "auth_method"

// ClaimIDP is the identity provider a session's identity claims came from:
// set by the mint after any IdP claim replay, and reserved.
const ClaimIDP = "idp"

// ClaimScope is the OAuth scope (RFC 8693 §4.2, RFC 9068 §2.2.3) a host JWT
// was granted, space-separated: mint-decided and reserved. It decides which
// grant and identity claim families the credential acts with.
const ClaimScope = "scope"

// ClaimScp is the static scope of an API token (PAT), carried under its own
// key so it is never read as an OAuth consent: reserved.
const ClaimScp = "scp"

// mintDecidedClaims are the claims the mint decides and a claimMappings rule
// can neither change, add nor remove: Project carries them from the signing
// context, and they are reserved, so a rule's write to one is dropped
// (DropReservedClaims):
//   - auth_method: the DCR consent gate admits only a browser session by it,
//     so a rule that wrote "local" into an OAuth client's token would make it
//     pass as one;
//   - ClaimSubjectKind: roles are resolved with it, so a rule that wrote
//     "User" into a client's token would hand it every [User] binding;
//   - ClaimClientID: a backend partitions per-client state by it (knowdb's
//     watches), so a rule that wrote another client's id would read that
//     client's state (#295).
var mintDecidedClaims = []string{ClaimAuthMethod, ClaimSubjectKind, ClaimClientID}

// projectedClaims are the inline claims Project copies from the signing
// context (see Project): every mint-decided claim, every identity claim,
// plus the rest.
var projectedClaims = slices.Concat(mintDecidedClaims, identityClaims,
	[]string{"entitlements", ClaimIDP, "roles", ClaimScope, ClaimScp, "grant_type", "act", ClaimAttenuated})

// emailClaims is the OIDC email-scope family. email_verified rides with email.
var emailClaims = []string{"email", "email_verified"}

// identityClaims are the claims a token carries from its signing context
// that describe the subject: the email-scope family and the profile-scope
// allow-list. See IdentityClaims.
var identityClaims = slices.Concat(emailClaims, profileClaims)

// MintDecidedClaims returns a copy of the claims the mint decides, so a test
// outside this package can pin each one as reserved and carried through
// Project; the copy keeps the signer's list out of any caller's reach.
func MintDecidedClaims() []string {
	return slices.Clone(mintDecidedClaims)
}

// reservedClaims are the claims the mint and the host control
// authoritatively. A credential store, a backend lookup and a claimMappings
// rule may supplement ANY other claim -- that is the feature -- but never
// these: the JWT envelope (sub/iss/aud and the mint-time exp/nbf/iat/jti),
// the auth-flow claims (scope/scp, grant_type, the identity provider and the
// RFC 8693 delegation actor), every mint-decided claim, and the auth-context
// markers the host trusts on a request (pat_bridge, kdx_cap). The list is
// kdex-crds' ReservedClaimTargets, which the claimMappings admission rules on
// KDexHost, KDexFunction and KDexHostExtension are pinned to, so admission and
// the mint refuse the same targets. See kdex-tech/host-manager#140 and #211.
var reservedClaims = kdexv1alpha1.ReservedClaimTargets()

// claimIssuer is the JWT issuer claim, which Project sets authoritatively.
const claimIssuer = "iss"

// ReservedClaims returns a copy of the claims nothing but the mint may set.
func ReservedClaims() []string {
	return slices.Clone(reservedClaims)
}

// ClaimGrantsWithheld marks an auth context whose live grant resolve failed,
// so it acts with no grants (#313). Nothing may then add a role or an
// entitlement to it: no claimMappings run (EnrichAuthContext, Project for a
// FAT) and no backend claim. Only the host's resolver sets it, on the
// request's own context: the gate drops it from every token it parses,
// DropReservedClaims drops it from every claimMappings result, and the
// backend merge skips it, so neither a token, a rule nor a Lookup can set or
// clear it. It is never a claim a token carries: it is the host's own, per
// request. kdex-crds lists it among ReservedClaimTargets (since v0.14.268),
// so claimMappings admission refuses a rule targeting it as well.
const ClaimGrantsWithheld = "kdx_grants_withheld"

// ClaimAttenuated marks a FAT minted for a caller whose credential is
// narrower than its subject: a capability (a bearer kdx_cap token or a
// /-/transfer/ link), a token whose scope withholds a grant family, or an
// API token bound to one resource. Token exchange refuses such a FAT, as it
// refuses a capability, since the exchanged token would carry the subject's
// full grants (#332). Only the host sets it, on the request's auth context;
// the gate drops it from every token it parses, Project carries it into the
// FAT, and DropReservedClaims drops it from every claimMappings result, so
// neither a token, a rule nor a backend Lookup can set or clear it. Like
// ClaimGrantsWithheld it is among kdex-crds' ReservedClaimTargets (since
// v0.14.268), so claimMappings admission refuses a rule targeting it.
const ClaimAttenuated = "kdx_attenuated"

// hostMarkerClaims are the host's own per-request markers: reserved
// alongside reservedClaims, and dropped from every claimMappings result.
var hostMarkerClaims = []string{ClaimGrantsWithheld, ClaimAttenuated}

// HostMarkerClaims returns a copy of hostMarkerClaims.
func HostMarkerClaims() []string {
	return slices.Clone(hostMarkerClaims)
}

// GrantsWithheld reports whether claims carry ClaimGrantsWithheld.
func GrantsWithheld(claims map[string]any) bool {
	withheld, _ := claims[ClaimGrantsWithheld].(bool)
	return withheld
}

// DropReservedClaims deletes every reserved claim from a claimMappings
// result, so whatever the mapping's input held for it stands. A mapper's
// result is keyed by each rule's top-level target, so a rule writing beneath
// a reserved claim (act.sub) is dropped with it. The host's markers
// (hostMarkerClaims: ClaimGrantsWithheld, ClaimAttenuated) go with them: no
// rule may set or clear one.
func DropReservedClaims(mapped map[string]any) {
	for _, claim := range droppedClaims {
		delete(mapped, claim)
	}
}

// droppedClaims are the claims no claimMappings rule may write: the
// reserved claims and the host's markers, each once. DropReservedClaims
// drops them and ReservedTargets warns of a rule writing one, from this one
// list. kdex-crds' ReservedClaimTargets lists the markers too (since
// v0.14.268, so admission refuses a rule writing one); they are added here
// as well, so the host drops them whatever the crds list holds.
var droppedClaims = func() []string {
	out := slices.Clone(reservedClaims)
	for _, marker := range hostMarkerClaims {
		if !slices.Contains(out, marker) {
			out = append(out, marker)
		}
	}
	return out
}()

// DropForbiddenMapped deletes from a claimMappings result (mapped) every
// claim no rule may write for the mapping's input: the reserved claims and
// the marker (DropReservedClaims), and, when input carries
// ClaimGrantsWithheld, the grant claims, as a failed live resolve is
// anonymous whatever a rule derives from an identity claim (#313). Every
// site that runs a mapper (Project, auth.EnrichAuthContext) calls it.
func DropForbiddenMapped(input, mapped map[string]any) {
	DropReservedClaims(mapped)
	if !GrantsWithheld(input) {
		return
	}
	for _, claim := range grantClaims {
		delete(mapped, claim)
	}
}

// ReservedTargets returns the targetPropPath of every rule that writes a
// reserved claim or a host marker, or beneath one -- the rules
// DropReservedClaims will discard.
func ReservedTargets(rules []dmapper.MappingRule) []string {
	var targets []string
	for _, rule := range rules {
		if slices.Contains(droppedClaims, TargetClaim(rule)) {
			targets = append(targets, rule.TargetPropPath)
		}
	}
	return targets
}

// TargetClaim is the top-level claim a claimMappings rule writes: a mapper's
// result is keyed by it, so a rule writing beneath a claim (email.alias)
// replaces that claim (email).
func TargetClaim(rule dmapper.MappingRule) string {
	top, _, _ := strings.Cut(rule.TargetPropPath, ".")
	return top
}

// WarnReservedTargets logs the rules among these that write a reserved claim,
// once per process for each distinct configuration and target set. Call it
// where a mapper is built from configuration: the mint drops such a rule's
// output on every token, and this is where an operator learns why it has no
// effect. keysAndValues name the configuration. Mappers are rebuilt on every
// page change and host reconcile, so without the once a single stored rule
// would repeat the error on each of them.
func WarnReservedTargets(rules []dmapper.MappingRule, keysAndValues ...any) {
	if targets := ReservedTargets(rules); len(targets) > 0 {
		if _, warned := warnedReservedTargets.LoadOrStore(fmt.Sprint(targets, keysAndValues), struct{}{}); warned {
			return
		}
		signerLog.Error(errReservedTarget, "claimMappings rules target a reserved claim and have no effect",
			append([]any{"targets", targets, "reserved", droppedClaims}, keysAndValues...)...)
	}
}

// warnedReservedTargets holds what WarnReservedTargets has already reported.
var warnedReservedTargets sync.Map

var errReservedTarget = errors.New("a claimMappings rule may not set a claim the mint decides")

type Signer struct {
	audience   string
	duration   time.Duration
	issuer     string
	privateKey *crypto.Signer
	kid        string
	mapper     *dmapper.Mapper
}

// NewSigner creates a new signer.
func NewSigner(
	audience string,
	duration time.Duration,
	issuer string,
	privateKey *crypto.Signer,
	kid string,
	mapper *dmapper.Mapper,
) (*Signer, error) {
	if audience == "" {
		return nil, fmt.Errorf("signer requires an audience")
	}
	if duration == 0 {
		return nil, fmt.Errorf("signer requires a duration")
	}
	if issuer == "" {
		return nil, fmt.Errorf("signer requires an issuer")
	}
	if privateKey == nil {
		return nil, fmt.Errorf("signer requires a private key")
	}
	if kid == "" {
		return nil, fmt.Errorf("signer requires a key id")
	}
	return &Signer{
		audience:   audience,
		duration:   duration,
		issuer:     issuer,
		privateKey: privateKey,
		kid:        kid,
		mapper:     mapper,
	}, nil
}

// profileClaims is the OIDC profile-scope allow-list copied through from
// signingContext to the signed token.
var profileClaims = []string{
	"birthdate",
	"family_name",
	"gender",
	"given_name",
	"locale",
	"middle_name",
	"name",
	"nickname",
	"picture",
	"preferred_username",
	"profile",
	"updated_at",
	"website",
	"zoneinfo",
}

// IdentityClaims returns a copy of the identity claims a signed token carries
// from its signing context: the email-scope family and the profile-scope
// allow-list. Every other claim a token carries is the mint's own (the
// reserved claims, roles, entitlements) or a claimMappings rule's output. An
// already-minted token's identity claims came from whoever authenticated the
// subject UNLESS a claimMappings rule wrote them: the mapper runs after the
// copy, and none of these is reserved. So a caller carrying them forward from
// a minted token (the authorization-code mint does) must drop the ones the
// host's rules target. See kdex-tech/host-manager#311.
func IdentityClaims() []string {
	return slices.Clone(identityClaims)
}

// Project derives the deterministic claim set that will be signed for a
// given signingContext. iat/exp/jti are deliberately omitted: they identify
// the token, not the identity, and putting them in the projection defeats
// the caller's ability to use the projection as a cache key.
//
// The signer's audience is the AUTHORITATIVE outbound aud: Project is
// always called to re-issue a token for a SPECIFIC downstream target (the
// per-function FAT path in proxy.go), and re-using the inbound aud would
// make the issued token transferable to a different audience than the
// signer was configured for. Concretely: a user logs in at the host
// (aud=["https://<host>"]) and then calls a function; proxy.go builds a
// signer with audience=fn.Status.URL, but the previous logic reused the
// inbound host aud, so the function rejected the FAT with "token has
// invalid audience". Always use s.audience.
func (s *Signer) Project(signingContext jwt.MapClaims) (jwt.MapClaims, error) {
	sub, err := signingContext.GetSubject()
	if err != nil {
		return nil, fmt.Errorf("failed to get subject from claims: %w", err)
	}
	// FAIL CLOSED. GetSubject cannot tell "no `sub`" from "sub: \"\"" -- both
	// arrive here as ("", nil) -- and until this check existed the empty
	// string was copied straight into the signed token. See
	// ErrSubjectlessCredential for the credential sources that produce it.
	//
	// This is the FIRST of the mint chokepoints: it names the failure where
	// the empty subject is manufactured, so the log line points at the
	// credential source rather than at a signature that never happened.
	// SignProjected below is the second, for the callers that hold a
	// projection and never come back through here.
	if sub == "" {
		signerLog.Error(ErrSubjectlessCredential,
			"refusing to project a token for a credential that names nobody; "+SubjectlessRemedy,
			"issuer", s.issuer, "audience", s.audience)
		return nil, ErrSubjectlessCredential
	}

	projected := jwt.MapClaims{
		"sub":       sub,
		claimIssuer: s.issuer,
		"aud":       []string{s.audience},
	}

	// custom claims
	// "scp" carries the static scope of a PASETO API token bridged into the
	// authContext by the proxy so the FAT preserves it alongside the
	// structured entitlements. See kdex-tech/host-manager#103.
	//
	// "email_verified" rides alongside "email" (standard OIDC): without it, a
	// SESSION token minted via SignIdentity never carries email_verified, so
	// anything built FROM that session token later -- notably the
	// authorization-code mint's IDPClaims snapshot (oauth2.go
	// AuthorizeHandler) -- can never see it either. Under the RoleBindingClaim
	// feature's default secure config (RequireEmailVerified unset => true),
	// that silently forced every auth-code redemption's binding-key
	// resolution to fall back to `sub`, under-granting email-keyed roles for
	// OAuth2/MCP/PKCE clients even though OIDC login/refresh (which resolve
	// the binding key from the raw, pre-projection id_token) granted them
	// correctly. See kdex-tech/host-manager#189 and the Task 8 fix.
	//
	// "auth_method" is how the token was obtained (local or OIDC browser
	// login, or an OAuth grant). The DCR consent gate admits only a browser
	// session, and a token handed to an OAuth client can be put in the session
	// cookie, so the method has to travel in the signature.
	//
	// ClaimSubjectKind is the subject's kind, which every resolution of roles
	// from this token (the FAT, a token exchange of it) uses (#255).
	//
	// ClaimClientID is the client the token was issued to (RFC 9068), which a
	// backend partitions per-client state by (#295).
	//
	// All three are mint-decided (mintDecidedClaims), which projectedClaims is
	// built from, so a claim the mint decides is always carried through, and
	// reserved, so the mapper below cannot overwrite it. projectedClaims also
	// holds every identity claim (email family, profile allow-list), so the
	// claims the authorization-code mint carries (IdentityClaims) are by
	// construction the ones copied here.
	for _, claim := range projectedClaims {
		if val, ok := signingContext[claim]; ok {
			projected[claim] = val
		}
	}

	if s.mapper != nil {
		// The mapper sees the token being built for the claims Project sets
		// authoritatively (sub/iss/aud), not the inbound context's values. On
		// the FAT path the signing context is the caller's host session, so
		// without this a rule targeting aud would accumulate the HOST audience
		// into the FAT (dmapper unions list targets by default), making it
		// replayable against the host. See kdex-tech/host-manager#229.
		mapperInput := maps.Clone(signingContext)
		maps.Copy(mapperInput, jwt.MapClaims{"sub": projected["sub"], claimIssuer: projected[claimIssuer], "aud": projected["aud"]})
		extra, err := s.mapper.Execute(mapperInput)
		if err != nil {
			return nil, fmt.Errorf("failed to map claims: %w", err)
		}

		// The mint decides the reserved claims, never a claimMappings rule: a
		// host or KDexFunction rule that wrote aud would make a FAT
		// replayable against the host, and one that wrote sub would rename
		// the caller. Every mint-decided claim is reserved, and was copied
		// from the signing context above, so it stands as the mint set it.
		// See kdex-tech/host-manager#211.
		// A context whose grants were withheld (a failed live resolve,
		// #313) gets none from a rule either, in a FAT above all.
		DropForbiddenMapped(signingContext, extra)
		maps.Copy(projected, extra)
	}

	// Compact the entitlements claim before it is signed. Role flattening (a
	// subject bound to several roles that share grants) and the claimMappings
	// concat routinely produce duplicates AND dominated redundancy (e.g.
	// pages:home:read alongside pages:*:read). entitlements.Compact is a
	// lossless, Dominates-defined reduction: it drops strictly-dominated and
	// equivalent-form entries so every minted token carries a minimal set that
	// grants identical authority, and — being defined purely via Dominates — its
	// notion of "broader than" can never drift from attenuation. See
	// kdex-tech/host-manager#138, #140.
	if ent, ok := projected["entitlements"]; ok {
		projected["entitlements"] = compactEntitlements(ent)
	}

	return projected, nil
}

// compactEntitlements losslessly reduces the entitlements claim via
// entitlements.Compact (drop strictly-dominated + equivalent-form entries,
// preserving original strings and first-seen order). It handles the two shapes
// the claim takes — []string (role flattening) and []any (JSON round-trip / CEL
// mapper output) — preserving the shape it was given, and returns v unchanged
// for any other type or if a []any carries a non-string element (malformed).
func compactEntitlements(v any) any {
	switch list := v.(type) {
	case []string:
		return entitlements.Compact(list)
	case []any:
		strs := make([]string, 0, len(list))
		for _, e := range list {
			s, ok := e.(string)
			if !ok {
				return v // malformed (non-string entitlement); leave untouched
			}
			strs = append(strs, s)
		}
		compacted := entitlements.Compact(strs)
		out := make([]any, len(compacted))
		for i, s := range compacted {
			out[i] = s
		}
		return out
	default:
		return v
	}
}

// SignProjected attaches the per-token identifiers (iat/exp/jti) to an
// already-projected claim set and signs it. Use this in tandem with
// Project when caching to skip the projection step on a cache hit.
//
// The projection has the LAST WORD on every field — including iat/exp/jti.
// The original Sign emitted mapper output last via maps.Copy, and several
// call sites depend on that semantic (e.g. dev-mode tests that inject
// exp=-1 via a ClaimMappings rule to synthesize an expired token). Default
// iat/exp/jti are written first, then maps.Copy(outboundClaims, projected)
// overrides anything the projection already carries.
func (s *Signer) SignProjected(projected jwt.MapClaims) (string, error) {
	// The LAST gate before a signature, and the reason the mint check is not
	// only in Project: internal/host/mint_token.go and the FAT path in
	// internal/host/proxy.go call SignProjected directly, the latter with a
	// CACHED projection that was produced by some earlier request. Nothing
	// signed by this Signer can bypass this line, so "we do not mint tokens
	// nobody can be attributed to" is an invariant of the package rather than
	// a property of its callers. See ErrSubjectlessCredential.
	if sub, err := projected.GetSubject(); err != nil || sub == "" {
		signerLog.Error(ErrSubjectlessCredential,
			"refusing to sign a token for a credential that names nobody; "+SubjectlessRemedy,
			"issuer", s.issuer, "audience", s.audience)
		return "", ErrSubjectlessCredential
	}

	outboundClaims := make(jwt.MapClaims, len(projected)+3)
	outboundClaims["exp"] = time.Now().Add(s.duration).Unix()
	outboundClaims["iat"] = time.Now().Unix()
	outboundClaims["jti"] = rand.Text()
	maps.Copy(outboundClaims, projected)

	// The projection had the last word on exp; make sure it still expires.
	if !expires(outboundClaims["exp"]) {
		signerLog.Error(ErrNonExpiringToken,
			"refusing to sign a projection whose exp never expires",
			"exp", outboundClaims["exp"], "issuer", s.issuer, "audience", s.audience)
		return "", ErrNonExpiringToken
	}

	var method jwt.SigningMethod

	// Check the public key type to decide the signing algorithm
	switch (*s.privateKey).Public().(type) {
	case *rsa.PublicKey:
		method = jwt.SigningMethodRS256
	case *ecdsa.PublicKey:
		method = jwt.SigningMethodES256
	default:
		return "", fmt.Errorf("unsupported signer type")
	}

	token := jwt.NewWithClaims(method, outboundClaims)
	token.Header["alg"] = method.Alg()
	token.Header["kid"] = s.kid
	token.Header["typ"] = "JWT"
	signed, err := token.SignedString(*s.privateKey)
	if err == nil && signerLog.V(2).Enabled() {
		// Diagnostic: dump the FULL claim set signed into EVERY JWT this signer
		// issues (FAT, session/access, mint_token). outboundClaims IS exactly
		// what is signed (aud/sub/iss + entitlements/roles/profile + exp/iat/jti)
		// — ground truth for verifying that resolved grants (e.g. a backend claim,
		// kdex-tech/host-manager#138) reach the token. It carries identity/profile
		// claims, so it is gated behind an explicitly-enabled logger:
		// --named-log-level=signer=2. V(3) additionally attaches the goroutine
		// stack so the mint's call path (FAT proxy, login, refresh, mint_token, …)
		// is visible.
		if signerLog.V(3).Enabled() {
			signerLog.V(3).Info("minted token", "claims", outboundClaims, "stack", string(debug.Stack()))
		} else {
			signerLog.V(2).Info("minted token", "claims", outboundClaims)
		}
	}
	return signed, err
}

// Sign is a convenience wrapper that runs Project then SignProjected.
// Direct callers that want to cache should call the two steps separately
// so the cache key reflects the deterministic projection rather than the
// raw inbound context (which routinely includes per-request headers like
// Traceparent that defeat the cache).
func (s *Signer) Sign(signingContext jwt.MapClaims) (string, error) {
	projected, err := s.Project(signingContext)
	if err != nil {
		return "", err
	}
	return s.SignProjected(projected)
}

// grantClaims are the grant claim families: what a host identity token
// never carries, as the host resolves them per request instead (#313).
var grantClaims = []string{"roles", "entitlements"}

// GrantClaims returns a copy of the grant claim families (roles,
// entitlements): the claims a host identity token never carries, the live
// resolve overlays and a failed one clears, and the OAuth scopes of the same
// names govern. One list, so a new family is added in one place.
func GrantClaims() []string {
	return slices.Clone(grantClaims)
}

// SignIdentity signs a token the host itself accepts (its own audience) or
// an id_token, with OAuth scope confinement and without the grant claims.
// It projects the context (which runs the ClaimMappings mapper and Compact),
// removes the scope-controlled claim families absent from grantedScopes,
// then the grant claims, then signs. Confinement runs AFTER the mapper, so a
// ClaimMappings rule that injects into a scope-controlled family cannot
// smuggle it into a token whose scope did not grant it, whatever source
// claim the rule reads (#140). A grant claim's size grows with the subject's
// grants, and a session cookie has a 4 KB ceiling, so the host resolves
// roles and entitlements live on every request instead. The signing context
// still holds them, so the mapper derives its other outputs as before. See
// kdex-tech/host-manager#313.
func (s *Signer) SignIdentity(signingContext jwt.MapClaims, grantedScopes []string) (string, error) {
	projected, err := s.Project(signingContext)
	if err != nil {
		return "", err
	}
	ConfineToScope(projected, grantedScopes)
	return s.signWithoutGrants(projected)
}

// SignIdentityUnscoped is SignIdentity for a mint that confines nothing by
// scope: the host-audience client_credentials token, whose scope only
// chooses the grants it acts with.
func (s *Signer) SignIdentityUnscoped(signingContext jwt.MapClaims) (string, error) {
	projected, err := s.Project(signingContext)
	if err != nil {
		return "", err
	}
	return s.signWithoutGrants(projected)
}

// signWithoutGrants drops the grant claims from a projection and signs it.
func (s *Signer) signWithoutGrants(projected jwt.MapClaims) (string, error) {
	for _, claim := range grantClaims {
		delete(projected, claim)
	}
	return s.SignProjected(projected)
}

// ConfineToScope deletes from claims the OAuth scope-controlled identity
// claim families not present in grantedScopes: email (emailClaims) and
// profile (profileClaims). It is the one family table: SignIdentity confines
// a token it signs with it, and the host confines a subject's backend Lookup
// claims by a host JWT's scope with it before merging them onto the request
// or a token exchange, so a backend cannot hand a token back the email or
// profile claims its client was not granted (#334 item 8). The grant
// families (roles, entitlements) are not its concern: SignIdentity signs
// none of them (signWithoutGrants), and the live resolve narrows them by
// scope per request (#313). The openid scope controls id_token issuance,
// not a claim here; any non-standard claim the mapper produced passes
// through untouched. Deleting an absent claim is a no-op.
func ConfineToScope(claims jwt.MapClaims, grantedScopes []string) {
	granted := func(scope string) bool { return slices.Contains(grantedScopes, scope) }
	if !granted("email") {
		// email_verified rides with email: it is meaningless (and a leak of
		// login-time IdP state) on a token whose email scope was not granted.
		for _, claim := range emailClaims {
			delete(claims, claim)
		}
	}
	if !granted("profile") {
		for _, claim := range profileClaims {
			delete(claims, claim)
		}
	}
}

// Duration returns the lifetime each signed token is valid for. Cache
// implementations should subtract a skew from this to ensure a cached
// token always has meaningful remaining life on hit.
func (s *Signer) Duration() time.Duration { return s.duration }

// expires reports whether exp is a value a verifier that requires `exp` will
// read as an expiry: a non-zero number. The signer's own default is an int64
// (time.Unix); a projected value may be any numeric type a mapper produces, or
// a json.Number from a JSON round-trip.
func expires(exp any) bool {
	switch v := exp.(type) {
	case int:
		return v != 0
	case int32:
		return v != 0
	case int64:
		return v != 0
	case float32:
		return v != 0 && !math.IsNaN(float64(v))
	case float64:
		return v != 0 && !math.IsNaN(v)
	case json.Number:
		f, err := v.Float64()
		return err == nil && f != 0 && !math.IsNaN(f)
	default:
		return false
	}
}
