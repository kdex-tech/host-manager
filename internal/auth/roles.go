package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/go-logr/logr"
	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal"
	"github.com/oasdiff/yaml"
	"golang.org/x/crypto/bcrypt"
	corev1 "k8s.io/api/core/v1"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// lookupLog is a dedicated logger for what the configured Lookup impls resolve
// for a subject (login identity + password-less backend claims). It sits after
// the lookup loops so it reflects ANY wired impl (http/ldap/secret). Enable with
// --named-log-level=lookup=2.
var lookupLog = logf.Log.WithName("lookup")

// ErrLookupUnavailable marks a Lookup failure as "this backend could not give
// us an answer" — a dial failure, a timeout, a 5xx, an undecodable response, a
// broken service account — as distinct from "this backend answered, and the
// credential is bad".
//
// The interface's (bool, claims, error) shape looks like it separates those
// already, but it does not: `ok=false` means only "this subject is not present
// in this lookup", and every implementation returns a wrong password as an
// `error`. Without this marker a credential backend outage is indistinguishable
// from a bad password, so the token endpoint answers 400 invalid_grant during
// an outage and clients discard working refresh tokens and force users to
// re-authenticate. See kdex-tech/host-manager#171.
var ErrLookupUnavailable = errors.New("lookup unavailable")

type Lookup interface {
	FindInternal(subject string, password string) (bool, jwt.MapClaims, error)
	// ResolveClaims returns a subject's backend claims
	// WITHOUT a credential check — a password-less lookup the token bridge uses
	// to re-resolve data-driven grants fresh at request time. Returns
	// (nil, nil) when this lookup supplies no such claims. See
	// kdex-tech/host-manager#138.
	ResolveClaims(subject string) (jwt.MapClaims, error)
	Type() string
}

type InternalIdentityProvider interface {
	FindInternal(subject string, password string) (jwt.MapClaims, error)
	// FindInternalRolesAndEntitlements resolves the roles of the
	// KDexRoleBindings matching bs, and their entitlements. When names is
	// non-nil the matcher records in it which bindings contributed and which
	// were skipped for bs.Kind; nil collects nothing. Callers go through
	// resolveBindings (Exchanger.ResolveInternalRolesAndEntitlements), which
	// writes the role-binding line.
	FindInternalRolesAndEntitlements(bs BindingSubject, names *BindingNames) ([]string, []string, error)
}

type scopeProvider struct {
	Client              client.Client
	Context             context.Context
	ControllerNamespace string
	FocalHost           string

	lookups         []Lookup
	roles           []RoleInfo
	rolesMap        map[string][]string
	exactBindings   map[string][]compiledBinding
	patternBindings []patternBinding
	bindingsDigest  string
	rolesDigest     string

	// claimLog, when set (tests), replaces lookupLog for the claim-collision
	// warning; now, when set (tests), replaces time.Now for its rate limit.
	// claimCollisions is that rate limit. Zero values are ready (#235).
	claimLog        logr.Logger
	now             func() time.Time
	claimCollisions claimCollisionLogs
}

// compiledBinding is one KDexRoleBinding as the matcher holds it. "Any kind"
// is narrowed == false, never an empty kinds slice: a binding listing only
// kinds this release does not know stays narrowed and so matches nothing,
// instead of collapsing into "any". Unknown entries are kept as written; no
// subject's kind can equal one, so they are dead without being dropped. See
// kdex-tech/host-manager#255.
//
// subject is the binding's subject as written and coverAll whether it matches
// every subject, both kept for MatchBindings (#303).
type compiledBinding struct {
	name     string
	subject  string
	roles    []string
	narrowed bool
	kinds    []kdexv1alpha1.SubjectKind
	coverAll bool
}

// admits reports whether the binding may bind a subject of kind, its subject
// having matched. An unknown kind (including "") is admitted only by a binding
// without subjectKinds, even one that lists that same unknown value.
func (cb *compiledBinding) admits(kind kdexv1alpha1.SubjectKind) bool {
	return !cb.narrowed || (kind.Known() && slices.Contains(cb.kinds, kind))
}

// patternBinding is a `*` or /regex/ binding: its subject is matched by re.
type patternBinding struct {
	re *regexp.Regexp
	compiledBinding
}

var _ InternalIdentityProvider = (*scopeProvider)(nil)

func NewRoleProvider(
	ctx context.Context,
	c client.Client,
	focalHost string,
	controllerNamespace string,
	lookups []Lookup,
) (*scopeProvider, error) {
	rc := &scopeProvider{
		Client:              c,
		Context:             ctx,
		ControllerNamespace: controllerNamespace,
		FocalHost:           focalHost,
		lookups:             lookups,
		exactBindings:       make(map[string][]compiledBinding),
	}

	roles, err := rc.collectRoles()
	if err != nil {
		return nil, err
	}

	rc.rolesMap = rc.buildMappingTable(roles)
	rc.roles = roleInfos(roles, rc.rolesMap)
	rc.rolesDigest = rolesDigest(rc.roles)

	bindings, err := rc.collectBindings()
	if err != nil {
		return nil, err
	}

	// KDexRoleBinding Subject Matching Syntax:
	// 1. Exact Match: Default behavior (e.g., "john.doe").
	// 2. Wildcard Match: "*" matches any subject.
	// 3. Regex Match: Subjects enclosed in slashes (e.g., "/^admin-.*$/") are
	//    treated as Go-style regular expressions.
	// Whatever the form, a binding with subjectKinds binds only subjects of
	// the listed kinds; without it, a subject of any kind (#255).
	rc.bindingsDigest = bindingsDigest(bindings.Items)
	for _, b := range bindings.Items {
		cb := compiledBinding{
			name:    b.Name,
			subject: b.Spec.Subject,
			roles:   b.Spec.Roles,
			// Absent is the only "any kind". An empty list is refused by the
			// CRD (MinItems=1), and read here as narrowed to nothing.
			narrowed: b.Spec.SubjectKinds != nil,
			kinds:    b.Spec.SubjectKinds,
		}
		sub := b.Spec.Subject
		if sub == "*" {
			// Wildcard match
			re := regexp.MustCompile(".*")
			cb.coverAll = true
			rc.patternBindings = append(rc.patternBindings, patternBinding{re: re, compiledBinding: cb})
		} else if strings.HasPrefix(sub, "/") && strings.HasSuffix(sub, "/") && len(sub) > 2 {
			// Regex match
			re, err := regexp.Compile(sub[1 : len(sub)-1])
			if err != nil {
				// Skip this binding but keep the others.
				bindingKeyLog.Error(err, "skipping a KDexRoleBinding whose subject regex does not compile",
					"binding", b.Name)
				continue
			}
			cb.coverAll = regexCoversAll(sub[1 : len(sub)-1])
			rc.patternBindings = append(rc.patternBindings, patternBinding{re: re, compiledBinding: cb})
		} else {
			// Exact match
			rc.exactBindings[sub] = append(rc.exactBindings[sub], cb)
		}
	}

	return rc, nil
}

func (rp *scopeProvider) FindInternal(subject string, password string) (jwt.MapClaims, error) {
	identity, _, err := rp.FindInternalWithSource(subject, password)
	return identity, err
}

// FindInternalWithSource is FindInternal that also reports WHICH lookup vouched
// for the credential: its Type() (LookupTypeSecret, "ldap", HTTP). The source is
// empty whenever err is non-nil. LoginLocal keys the break-glass exemption from
// enforcing login hooks on it. See kdex-tech/host-manager#226.
func (rp *scopeProvider) FindInternalWithSource(subject string, password string) (jwt.MapClaims, string, error) {
	var localIdentity jwt.MapClaims
	var source string
	for _, lookup := range rp.lookups {
		if ok, identity, err := lookup.FindInternal(subject, password); err != nil {
			// An unreachable backend is OUR failure, and the token endpoint
			// must answer 500 rather than telling the client its credential
			// is dead (#171). A rejection is returned unmarked: it is a fact
			// about the presented grant, and marking it would turn every
			// wrong password into a 500.
			if errors.Is(err, ErrLookupUnavailable) {
				return nil, "", fmt.Errorf("%w: credential lookup %q unavailable: %w", ErrServerError, lookup.Type(), err)
			}
			// Either way the chain STOPS here. A lookup that answered about
			// this subject is authoritative: one identity may not live in two
			// lookups, so falling through would let a subject present in two
			// backends authenticate against whichever one accepts the
			// password. An outage stops it too — we cannot know whether this
			// backend would have accepted the credential.
			return nil, "", err
		} else if ok {
			localIdentity = identity
			source = lookup.Type()
			break
		}
	}

	// Diagnostic: the claims the wired lookup resolved for this subject at login
	// (identity + backend claims), before roles are merged.
	// nil ⇒ no lookup matched. See kdex-tech/host-manager#138.
	lookupLog.V(2).Info("login lookup resolved", "subject", subject, "claims", localIdentity)

	if localIdentity == nil {
		return nil, "", fmt.Errorf("invalid credentials '%s'", subject)
	}

	subjectForRoles := subject
	if sub, ok := localIdentity["sub"].(string); ok && sub != "" {
		subjectForRoles = sub
	}

	// Local login has no Exchanger, so it resolves here, through the same
	// helper (and role-binding line) as every other site. A password login is
	// always a User (#255).
	roles, entitlements, err := resolveBindings(rp, BindingSubject{
		Key:  subjectForRoles,
		Kind: kdexv1alpha1.SubjectKindUser,
		Site: SiteLocalLogin,
	})
	if err != nil {
		// Unambiguously ours: the credential already passed, and this is our
		// own role/entitlement resolution failing. UNREACHABLE today —
		// FindInternalRolesAndEntitlements returns a nil error unconditionally
		// — so this marking is carried without a test on purpose: if that ever
		// starts returning an error, it must not be reported to the caller as
		// a bad credential. See kdex-tech/host-manager#171.
		return nil, "", fmt.Errorf("%w: failed to resolve scopes: %w", ErrServerError, err)
	}
	localIdentity["roles"] = roles
	localIdentity["entitlements"] = entitlements

	return localIdentity, source, nil
}

func (rp *scopeProvider) FindInternalRolesAndEntitlements(bs BindingSubject, names *BindingNames) ([]string, []string, error) {
	roles := rp.resolveRoles(bs, names)
	return roles, rp.collectEntitlements(roles), nil
}

// ResolveClaims resolves a subject's backend Lookup claims (e.g.
// a backend claim) fresh and password-lessly by asking each configured Lookup,
// merging their results (first writer wins per key). Fail-open: a lookup error
// contributes nothing (never MORE than the subject holds). Returns nil when no
// lookup supplies any claims. See kdex-tech/host-manager#138.
func (rp *scopeProvider) ResolveClaims(subject string) jwt.MapClaims {
	if subject == "" {
		return nil
	}
	var merged jwt.MapClaims
	var setBy map[string]int
	authority := rp.authorityLookup()
	for i, lookup := range rp.lookups {
		claims, err := lookup.ResolveClaims(subject)
		if err != nil || len(claims) == 0 {
			continue
		}
		merged, setBy = rp.mergeClaims(merged, setBy, i, authority, claims)
	}
	// Diagnostic: the merged backend claims the wired
	// lookup(s) resolved for this subject on the token-bridge path, before they
	// reach ClaimMappings. nil ⇒ no lookup supplied any. See #138.
	lookupLog.V(2).Info("subject claims resolved", "subject", subject, "claims", merged)
	return merged
}

// ResolveClaimsWithError is ResolveClaims but surfaces a Lookup-unavailable error
// instead of swallowing it, so an authorization path that must fail open on a
// backend outage can distinguish "no claims" from "could not ask". Any configured
// Lookup returning an error makes the merged result untrustworthy, so it fails the
// whole resolve rather than returning a partial set. #203.
func (rp *scopeProvider) ResolveClaimsWithError(subject string) (jwt.MapClaims, error) {
	if subject == "" {
		return nil, nil
	}
	var merged jwt.MapClaims
	var setBy map[string]int
	authority := rp.authorityLookup()
	for i, lookup := range rp.lookups {
		claims, err := lookup.ResolveClaims(subject)
		if err != nil {
			return nil, fmt.Errorf("resolve backend claims: %w", err)
		}
		if len(claims) == 0 {
			continue
		}
		merged, setBy = rp.mergeClaims(merged, setBy, i, authority, claims)
	}
	return merged, nil
}

// ProvisionedByClaim names the client that provisioned a subject: a client
// holding the provisioned-mint scope may mint API tokens for the subjects
// it names it in (#237). Only host-manager reads it, and only from the
// authority lookup (authorityLookup).
const ProvisionedByClaim = "provisioned_by"

// authorityClaims are the backend claims host-manager reads to authorize
// something. Each is honoured only from the authority lookup, never merged
// from another: there, a lookup that omits one is authoritative, and a
// later lookup (another tenant's, a stale mirror) that still answers it
// must not resurrect it (#235, #237).
var authorityClaims = []string{ProvisionedByClaim}

// authorityLookup is the index of the first http lookup in the chain, the
// one that vouches for a password by name order (#235), or -1 when none is
// wired.
func (rp *scopeProvider) authorityLookup() int {
	return slices.IndexFunc(rp.lookups, func(l Lookup) bool { return l.Type() == HTTP })
}

// mergeClaims adds the claims lookup i answered to merged, first writer
// wins per key (setBy records which lookup set each key). A later lookup
// answering a key already set with a different value is a collision: it is
// dropped and logged (logClaimCollision). An authorityClaims key is taken
// from lookup authority only. Both resolve loops share it.
func (rp *scopeProvider) mergeClaims(merged jwt.MapClaims, setBy map[string]int, i, authority int, claims jwt.MapClaims) (jwt.MapClaims, map[string]int) {
	if merged == nil {
		merged = jwt.MapClaims{}
		setBy = map[string]int{}
	}
	for k, v := range claims {
		if i != authority && slices.Contains(authorityClaims, k) {
			continue
		}
		if kept, exists := merged[k]; exists {
			if !reflect.DeepEqual(kept, v) {
				rp.logClaimCollision(k, setBy[k], i)
			}
			continue
		}
		merged[k] = v
		setBy[k] = i
	}
	return merged, setBy
}

// maxClaimCollisionLogs bounds the remembered (key, lookup pair) windows.
// Past it the memory starts over: at worst a collision logs again early.
const maxClaimCollisionLogs = 1_000

// maxClaimCollisionKeyBytes bounds the claim-name part of a collision's
// rate-limit id: the name is backend-chosen, and a very long one must not
// pin a large map key up to maxClaimCollisionLogs times. Two names sharing
// their first maxClaimCollisionKeyBytes bytes share a window.
const maxClaimCollisionKeyBytes = 256

// claimCollisionKeyPart is key cut to maxClaimCollisionKeyBytes bytes, for
// the rate-limit id only; the log line names the key in full.
func claimCollisionKeyPart(key string) string {
	if len(key) <= maxClaimCollisionKeyBytes {
		return key
	}
	return key[:maxClaimCollisionKeyBytes]
}

// claimCollisionLogs rate-limits the claim-collision warning per (key,
// lookup pair) to once per grantFailureTTL per replica, with the logWindow
// pattern. The zero value is ready to use.
type claimCollisionLogs struct {
	mu      sync.Mutex
	windows map[string]*logWindow
}

// allow reports whether the collision named by id may be logged now.
func (c *claimCollisionLogs) allow(id string, now time.Time) bool {
	c.mu.Lock()
	w, ok := c.windows[id]
	if !ok {
		if c.windows == nil || len(c.windows) >= maxClaimCollisionLogs {
			c.windows = map[string]*logWindow{}
		}
		w = &logWindow{}
		c.windows[id] = w
	}
	c.mu.Unlock()
	return w.allow(now)
}

// lookupIdentity names lookup i for a log line: its Name when it has one
// (an http lookup's Secret), else its Type, with its position in the chain.
func (rp *scopeProvider) lookupIdentity(i int) string {
	l := rp.lookups[i]
	if named, ok := l.(interface{ Name() string }); ok && named.Name() != "" {
		return fmt.Sprintf("%s[%d] %s", l.Type(), i, named.Name())
	}
	return fmt.Sprintf("%s[%d]", l.Type(), i)
}

// logClaimCollision warns at V(0) that lookup dropped answered key with a
// value other than the one lookup kept set: first wins, so the operator
// should know two backends disagree (#235). It names the key and both
// lookups, never a value or the subject, and is rate-limited per (key,
// lookup pair).
func (rp *scopeProvider) logClaimCollision(key string, kept, dropped int) {
	keptID, droppedID := rp.lookupIdentity(kept), rp.lookupIdentity(dropped)
	now := time.Now
	if rp.now != nil {
		now = rp.now
	}
	if !rp.claimCollisions.allow(claimCollisionKeyPart(key)+"\x00"+keptID+"\x00"+droppedID, now()) {
		return
	}
	log := lookupLog
	if rp.claimLog.GetSink() != nil {
		log = rp.claimLog
	}
	log.Info("two lookups answered one claim with different values; the first is kept",
		"key", key, "kept", keptID, "dropped", droppedID)
}

// RoleInfo is one of the host's KDexRoles: its rules as stored and exactly the
// entitlements the compiler emits for them -- the entitlements a bound
// subject's token carries. See kdex-tech/host-manager#231.
type RoleInfo struct {
	Name         string                    `json:"name"`
	Rules        []kdexv1alpha1.PolicyRule `json:"rules"`
	Entitlements []string                  `json:"entitlements"`
}

// RoleLister is the optional capability of an InternalIdentityProvider that can
// list the host's roles. Only the cluster-backed scopeProvider has it.
type RoleLister interface {
	Roles() []RoleInfo
}

var _ RoleLister = (*scopeProvider)(nil)

// Roles returns the host's KDexRoles, sorted by name, as compiled when this
// provider was built (each reconcile). The slice is shared: do not mutate it.
func (rp *scopeProvider) Roles() []RoleInfo {
	return rp.roles
}

func roleInfos(roles *kdexv1alpha1.KDexRoleList, table map[string][]string) []RoleInfo {
	infos := make([]RoleInfo, 0, len(roles.Items))
	for _, role := range roles.Items {
		rules := make([]kdexv1alpha1.PolicyRule, len(role.Spec.Rules))
		for i := range role.Spec.Rules {
			role.Spec.Rules[i].DeepCopyInto(&rules[i])
		}
		infos = append(infos, RoleInfo{
			Name:         role.Name,
			Rules:        rules,
			Entitlements: slices.Clone(table[role.Name]),
		})
	}
	slices.SortFunc(infos, func(a, b RoleInfo) int { return strings.Compare(a.Name, b.Name) })
	return infos
}

func (rp *scopeProvider) collectRoles() (*kdexv1alpha1.KDexRoleList, error) {
	var roles kdexv1alpha1.KDexRoleList
	if err := rp.Client.List(rp.Context, &roles, client.InNamespace(rp.ControllerNamespace), client.MatchingFields{
		internal.HOST_INDEX_KEY: rp.FocalHost,
	}); err != nil {
		return nil, err
	}
	return &roles, nil
}

func (rp *scopeProvider) collectEntitlements(roles []string) []string {
	scopes := make([]string, 0, len(roles))
	for _, role := range roles {
		scopes = append(scopes, rp.rolesMap[role]...)
	}
	return scopes
}

// roleLog reports KDexRole content the provider refuses to turn into grants.
var roleLog = logf.Log.WithName("role")

// malformedGrantPart reports why resource, resourceName and verb cannot form
// the grant "<resource>:<resourceName>:<verb>" by formatting, or "" when they
// can. A ':' in any part shifts the segments, so the grant would mean
// something other than what was written. A '{' or '}' in a resourceName
// looks like a requirement placeholder, but a grant is never bound, so it is
// only the literal text, which an unbinding checker (fnnodejsgen#4) matches
// against an unbound requirement for every instance. kdex-crds v0.14.257
// rejects all of these at apply time; this guards objects stored under an
// older CRD (#289).
//
// It deliberately refuses only these characters, a subset of what the
// entitlements canonical encoding escapes (controls, space, '%', non-ASCII).
// The identities host-manager checks grants against (pages:<basePath>:read
// and the like) are built raw, so a raw non-ASCII or spaced name matches
// today; refusing or encoding it would break that. A non-canonical spelling
// such as lower-case hex simply never matches: it fails closed.
func malformedGrantPart(resource, resourceName, verb string) string {
	switch {
	case strings.Contains(resource, ":"):
		return "resource contains ':'"
	case strings.Contains(verb, ":"):
		return "verb contains ':'"
	case strings.ContainsAny(resourceName, ":{}"):
		return "resourceName contains ':', '{' or '}'"
	}
	return ""
}

// ruleRefusals lists, once per rule, the parts of rule malformedGrantPart
// refuses, so a bad rule logs one line rather than one per combination.
func ruleRefusals(rule kdexv1alpha1.PolicyRule) []string {
	var out []string
	for _, r := range rule.Resources {
		if reason := malformedGrantPart(r, "", ""); reason != "" {
			out = append(out, reason+": "+r)
		}
	}
	for _, n := range rule.ResourceNames {
		if reason := malformedGrantPart("", n, ""); reason != "" {
			out = append(out, reason+": "+n)
		}
	}
	for _, v := range rule.Verbs {
		if reason := malformedGrantPart("", "", v); reason != "" {
			out = append(out, reason+": "+v)
		}
	}
	for _, sc := range rule.Scopes {
		if strings.Contains(sc, ":") {
			out = append(out, "opaque scope contains ':': "+sc)
		}
	}
	return out
}

func (rp *scopeProvider) buildMappingTable(roles *kdexv1alpha1.KDexRoleList) map[string][]string {
	table := make(map[string][]string, len(roles.Items))

	for _, role := range roles.Items {
		table[role.Name] = []string{}

		for _, rule := range role.Spec.Rules {
			if refused := ruleRefusals(rule); len(refused) > 0 {
				roleLog.Error(nil, "skipping KDexRole grants that would not mean what they say",
					"role", role.Name, "refused", refused)
			}

			if len(rule.Scopes) > 0 {
				// colon-less -> opaque. The CRD has rejected ':' in a scope
				// since v0.14.232; this guards an older stored object.
				for _, sc := range rule.Scopes {
					if !strings.Contains(sc, ":") {
						table[role.Name] = append(table[role.Name], sc)
					}
				}
				continue
			}

			resourceNames := rule.ResourceNames

			if len(resourceNames) == 0 {
				resourceNames = []string{""}
			}

			for _, resource := range rule.Resources {
				for _, resourceName := range resourceNames {
					for _, verb := range rule.Verbs {
						if malformedGrantPart(resource, resourceName, verb) != "" {
							continue // logged once for the rule, above
						}
						table[role.Name] = append(table[role.Name], fmt.Sprintf("%s:%s:%s", resource, resourceName, verb))
					}
				}
			}
		}
	}

	return table
}

func (rp *scopeProvider) collectBindings() (*kdexv1alpha1.KDexRoleBindingList, error) {
	var roleBindings kdexv1alpha1.KDexRoleBindingList
	if err := rp.Client.List(rp.Context, &roleBindings, client.InNamespace(rp.ControllerNamespace), client.MatchingFields{
		internal.HOST_INDEX_KEY: rp.FocalHost,
	}); err != nil {
		return nil, err
	}

	return &roleBindings, nil
}

// eachMatch is THE binding matcher: it calls fn, in compiled order (exact
// subjects, then `*` and /regex/ subjects), for every binding whose subject
// matches key, whether or not it admits kind. resolveRoles and MatchBindings
// are both built on it, so host-manager has exactly one implementation of
// KDexRoleBinding subject matching (#303).
//
// With skipUnadmitted a pattern binding that does not admit kind is passed
// over before its regex runs: a caller that would discard it anyway saves the
// match. Exact bindings cost nothing to report and are always passed to fn.
func (rp *scopeProvider) eachMatch(key string, kind kdexv1alpha1.SubjectKind, skipUnadmitted bool, fn func(cb *compiledBinding)) {
	// 1. Exact matches (O(1))
	exact := rp.exactBindings[key]
	for i := range exact {
		fn(&exact[i])
	}

	// 2. Regex/Wildcard matches (O(N)).
	for i := range rp.patternBindings {
		pb := &rp.patternBindings[i]
		if skipUnadmitted && !pb.admits(kind) {
			continue
		}
		if pb.re.MatchString(key) {
			fn(&pb.compiledBinding)
		}
	}
}

// resolveRoles returns the roles of every binding whose subject matches bs.Key
// and which admits bs.Kind. When names is non-nil it records each subject
// match as contributed or skipped for kind; nil allocates nothing for that.
func (rp *scopeProvider) resolveRoles(bs BindingSubject, names *BindingNames) []string {
	exact := rp.exactBindings[bs.Key]
	// Sized for the exact matches, the common case; a pattern match grows it.
	size := 0
	for i := range exact {
		size += len(exact[i].roles)
	}
	roles := make([]string, 0, size)

	// Without a names collector a binding that does not admit the kind
	// contributes nothing and records nothing, so its kind is checked first
	// and its regex never runs.
	rp.eachMatch(bs.Key, bs.Kind, names == nil, func(cb *compiledBinding) {
		if !cb.admits(bs.Kind) {
			if names != nil {
				names.SkippedForKind = append(names.SkippedForKind, cb.name)
			}
			return
		}
		roles = append(roles, cb.roles...)
		if names != nil {
			names.Contributed = append(names.Contributed, cb.name)
		}
	})

	return roles
}

// MatchedBinding is one KDexRoleBinding whose subject matched a subject, as
// GET /-/rolebindings reports it (#303).
type MatchedBinding struct {
	// Name is the KDexRoleBinding's name.
	Name string `json:"name"`
	// Subject is the binding's subject pattern as written: an exact subject,
	// `*`, or a /regex/.
	Subject string `json:"subject"`
	// Admitted reports whether the binding's subjectKinds admits the kind
	// asked about. Only an admitted binding grants its roles.
	Admitted bool `json:"admitted"`
	// CoverAll reports that the subject matches every subject that contains
	// no newline (subjects are identifiers): `*`, or a regex judged
	// conservatively to cover all (regexCoversAll).
	CoverAll bool `json:"coverAll"`
	// Roles are the binding's roles.
	Roles []string `json:"roles"`
}

// BindingMatcher is the optional capability of an InternalIdentityProvider
// that can report which KDexRoleBindings match a subject, with the matcher it
// enforces. Only the cluster-backed scopeProvider has it.
type BindingMatcher interface {
	MatchBindings(key string, kind kdexv1alpha1.SubjectKind) []MatchedBinding
	BindingsDigest() string
}

var _ BindingMatcher = (*scopeProvider)(nil)

// MatchBindings returns every binding whose subject matches key, sorted by
// name, each saying whether it admits kind. It runs the same matcher over the
// same compiled table as role resolution, so it reports exactly the rule
// host-manager enforces: the admitted bindings' roles are the roles key
// resolves to for kind. The roles are copies the caller may keep.
func (rp *scopeProvider) MatchBindings(key string, kind kdexv1alpha1.SubjectKind) []MatchedBinding {
	out := []MatchedBinding{}
	rp.eachMatch(key, kind, false, func(cb *compiledBinding) {
		out = append(out, MatchedBinding{
			Name:     cb.name,
			Subject:  cb.subject,
			Admitted: cb.admits(kind),
			CoverAll: cb.coverAll,
			Roles:    slices.Clone(cb.roles),
		})
	})
	slices.SortFunc(out, func(a, b MatchedBinding) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// BindingsDigest identifies the host's KDexRoleBindings as compiled: it moves
// whenever a binding's name, subject, subjectKinds or roles do, and only then.
func (rp *scopeProvider) BindingsDigest() string {
	return rp.bindingsDigest
}

// RolesDigest identifies the host's KDexRoles as compiled: it moves whenever
// a role is added, removed or renamed, or the grants a role compiles to
// change, and only then. The controller bumps the grant generation when it,
// or BindingsDigest, moves (#319).
func (rp *scopeProvider) RolesDigest() string {
	return rp.rolesDigest
}

// rolesDigest hashes each role's name and the grants it compiles to. infos
// are in name order (roleInfos), and each role's grants are hashed sorted,
// so neither the order the cache lists roles in nor rule order moves the
// digest: neither changes a grant. Fields are length-prefixed, as in
// bindingsDigest.
func rolesDigest(infos []RoleInfo) string {
	h := sha256.New()
	field := func(s string) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	for _, info := range infos {
		grants := slices.Clone(info.Entitlements)
		slices.Sort(grants)
		field(info.Name)
		field(strconv.Itoa(len(grants)))
		for _, g := range grants {
			field(g)
		}
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// bindingsDigest hashes the matching inputs of every binding, in name order,
// so the digest does not depend on the order the cache lists them in. Each
// field is length-prefixed, so no two tables hash the same input stream.
func bindingsDigest(items []kdexv1alpha1.KDexRoleBinding) string {
	sorted := make([]*kdexv1alpha1.KDexRoleBinding, len(items))
	for i := range items {
		sorted[i] = &items[i]
	}
	slices.SortFunc(sorted, func(a, b *kdexv1alpha1.KDexRoleBinding) int { return strings.Compare(a.Name, b.Name) })

	h := sha256.New()
	field := func(s string) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	list := func(ss []string) {
		field(strconv.Itoa(len(ss)))
		for _, s := range ss {
			field(s)
		}
	}
	for _, b := range sorted {
		field(b.Name)
		field(b.Spec.Subject)
		list(b.Spec.Roles)
		if b.Spec.SubjectKinds == nil {
			field("any")
		} else {
			kinds := make([]string, len(b.Spec.SubjectKinds))
			for i, k := range b.Spec.SubjectKinds {
				kinds[i] = string(k)
			}
			field("narrowed")
			list(kinds)
		}
	}
	return hex.EncodeToString(h.Sum(nil)[:16])
}

// regexCoversAll reports, conservatively, whether the binding regex expr
// matches every subject that contains no newline -- what coverAll promises,
// since subjects are identifiers. It is true only when expr, simplified and
// with its leading ^/\A and trailing $/\z anchors removed, is a single star
// of "any character": `.*`, `^.*$`, `(?s).*`. Anything else is false,
// including regexes that do match every string by another route (`a|.*`, or
// `x?`, which matches the empty string at every position): a false here only
// means the caller is not told the binding covers everyone.
//
// `.` without (?s) does not match a newline, so `^.*$` does not match a
// string containing one. It is still judged cover-all, and coverAll is
// documented as "every subject without a newline": a subject identifier (a
// sub, an email, a client id) cannot meaningfully contain a newline.
func regexCoversAll(expr string) bool {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return false
	}
	re = re.Simplify()
	subs := []*syntax.Regexp{re}
	if re.Op == syntax.OpConcat {
		subs = re.Sub
	}
	for len(subs) > 0 && (subs[0].Op == syntax.OpBeginText || subs[0].Op == syntax.OpBeginLine) {
		subs = subs[1:]
	}
	for len(subs) > 0 && (subs[len(subs)-1].Op == syntax.OpEndText || subs[len(subs)-1].Op == syntax.OpEndLine) {
		subs = subs[:len(subs)-1]
	}
	if len(subs) != 1 || subs[0].Op != syntax.OpStar {
		return false
	}
	switch subs[0].Sub[0].Op {
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return true
	}
	return false
}

type ldapLookup struct {
	activeDirectory   bool
	addr              string
	attributeMappings map[string]string
	attributeNames    []string
	baseDN            string
	bindUser          string // e.g., "cn=read-only-admin,dc=example,dc=com"
	bindPass          string
	userFilter        string // e.g., "(uid=%s)" or "(sAMAccountName=%s)"
}

var _ Lookup = (*ldapLookup)(nil)

func NewLDAPLookup(secret corev1.Secret) *ldapLookup {
	attributes := map[string]string{
		// default OpenLDAP attribute mappings
		"dn":             "sub",
		"uid":            "preferred_username",
		"cn":             "name",
		"givenName":      "given_name",
		"sn":             "surname",
		"mail":           "email",
		"email_verified": "email_verified",
		"memberOf":       "roles",
	}
	if string(secret.Data["active-directory"]) == TRUE {
		attributes = map[string]string{
			// default Active Directory attribute mappings
			"objectGUID":     "sub",
			"sAMAccountName": "preferred_username",
			"displayName":    "name",
			"givenName":      "given_name",
			"sn":             "surname",
			"mail":           "email",
			"emailVerified":  "email_verified",
			"memberOf":       "roles",
		}
	}
	if secret.Data["attributes"] != nil {
		for attr := range strings.SplitSeq(string(secret.Data["attributes"]), ",") {
			trimmed := strings.TrimSpace(attr)
			if _, ok := attributes[trimmed]; ok {
				continue
			}
			attributes[trimmed] = trimmed
		}
	}
	attributeNames := slices.Collect(maps.Keys(attributes))
	return &ldapLookup{
		addr:              string(secret.Data["addr"]),
		baseDN:            string(secret.Data["base-dn"]),
		bindUser:          string(secret.Data["bind-user"]),
		bindPass:          string(secret.Data["bind-pass"]),
		userFilter:        string(secret.Data["user-filter"]),
		attributeMappings: attributes,
		attributeNames:    attributeNames,
	}
}

func (ll *ldapLookup) FindInternal(subject string, password string) (bool, jwt.MapClaims, error) {
	// 1. Dial on every auth request (or use a pool)
	l, err := ldap.DialURL(ll.addr)
	if err != nil {
		// The server is unreachable: we learned nothing about the credential.
		// Unmarked, this reached the token endpoint as 400 invalid_grant and
		// told the client its credential was dead during OUR outage (#171).
		return false, nil, fmt.Errorf("%w: ldapLookup: connection error: %w", ErrLookupUnavailable, err)
	}
	defer func() {
		if err := l.Close(); err != nil {
			fmt.Printf("connection error: %v\n", err)
		}
	}()

	// 2. Bind with the pre-configured Service Account
	if err := l.Bind(ll.bindUser, ll.bindPass); err != nil {
		// OUR service account, not the caller's credential -- the caller's
		// password has not been evaluated at this point.
		return false, nil, fmt.Errorf("%w: ldapLookup: service bind failed: %w", ErrLookupUnavailable, err)
	}

	// 3. Search for the user
	searchReq := ldap.NewSearchRequest(
		ll.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf(ll.userFilter, ldap.EscapeFilter(subject)),
		ll.attributeNames,
		nil,
	)

	sr, err := l.Search(searchReq)
	if err != nil {
		// A SEARCH FAILURE is not "user not found". Collapsing the two (as
		// this did pre-#171) reported a broken service account, a severed
		// connection or a malformed filter as a nonexistent user — so the
		// chain fell through to the next lookup and the caller was ultimately
		// told its credential was invalid during an LDAP outage.
		return false, nil, fmt.Errorf("%w: ldapLookup: search for subject %q: %w", ErrLookupUnavailable, subject, err)
	}
	if len(sr.Entries) != 1 {
		// Genuinely not present here (or ambiguous): say nothing about the
		// credential and let the chain try the next lookup.
		return false, nil, nil
	}

	userEntry := sr.Entries[0]

	// 4. Verify user password
	if err := l.Bind(userEntry.DN, password); err != nil {
		return false, nil, fmt.Errorf("invalid password for subject '%s'", subject)
	}

	current := jwt.MapClaims{}
	for _, attr := range userEntry.Attributes {
		claimName, ok := ll.attributeMappings[attr.Name]
		if !ok {
			continue
		}

		// Special handling for Active Directory binary ID
		if ll.activeDirectory && attr.Name == "objectGUID" {
			raw := userEntry.GetRawAttributeValues("objectGUID")
			if len(raw) > 0 {
				guid, _ := FormatADGUID(raw[0])
				current[claimName] = guid
			}
			continue
		}

		if len(attr.Values) == 1 {
			// Most claims (email, name, sub) should be single strings
			current[claimName] = attr.Values[0]
		} else if len(attr.Values) > 1 {
			// Multi-value attributes (memberOf/roles) stay as slices
			current[claimName] = attr.Values
		}
	}

	return true, current, nil
}

func (ll *ldapLookup) Type() string {
	return "ldap"
}

// ResolveClaims: LDAP supplies no data-driven backend claims. See #138.
func (ll *ldapLookup) ResolveClaims(string) (jwt.MapClaims, error) {
	return nil, nil
}

type secretLookup struct {
	secrets kdexv1alpha1.Secrets
}

var _ Lookup = (*secretLookup)(nil)

// IsSubjectSecret reports whether s is a subject Secret: one the Secret
// lookup reads (NewSecretLookup).
func IsSubjectSecret(s corev1.Secret) bool {
	return s.Annotations["kdex.dev/secret-type"] == "subject"
}

func NewSecretLookup(secrets kdexv1alpha1.Secrets) *secretLookup {
	return &secretLookup{
		secrets: secrets.Filter(IsSubjectSecret),
	}
}

// looksLikeBcrypt returns true if the stored secret bytes are in bcrypt
// modular crypt format ($2a$, $2b$, $2x$, $2y$ followed by cost+salt+hash).
// When this is true, the secret MUST be verified through
// bcrypt.CompareHashAndPassword — accepting the hash itself as the
// password (the historical `string(passBytes) == password` shortcut) is
// a credential-bypass primitive for anyone who can read the Secret. See
// kdex-tech/host-manager#47.
func looksLikeBcrypt(b []byte) bool {
	if len(b) < 4 || b[0] != '$' || b[1] != '2' || b[3] != '$' {
		return false
	}
	switch b[2] {
	case 'a', 'b', 'x', 'y':
		return true
	}
	return false
}

func (sl *secretLookup) FindInternal(subject string, password string) (bool, jwt.MapClaims, error) {
	for _, secret := range sl.secrets {
		subBytes, hasSub := secret.Data["sub"]
		emailBytes, hasEmail := secret.Data["email"]
		if (hasSub && string(subBytes) == subject) || (hasEmail && string(emailBytes) == subject) {
			if passBytes, ok := secret.Data["password"]; ok {
				var matched bool
				if looksLikeBcrypt(passBytes) {
					// Bcrypt-stored: the only valid comparison is
					// CompareHashAndPassword. Never accept the hash
					// bytes themselves as the password (#47).
					matched = bcrypt.CompareHashAndPassword(passBytes, []byte(password)) == nil
				} else {
					// Legacy plaintext storage: timing-safe compare.
					matched = subtle.ConstantTimeCompare(passBytes, []byte(password)) == 1
				}
				if matched {
					current := map[string]any{}
					for k, bts := range secret.Data {
						if k == "password" {
							continue
						}
						var v any
						if err := yaml.Unmarshal(bts, &v); err != nil {
							current[k] = string(bts)
						} else {
							current[k] = v
						}
					}
					return true, current, nil
				}
			}
			return false, nil, fmt.Errorf("invalid password for subject/email '%s'", subject)
		}
	}

	return false, nil, nil
}
func (sl *secretLookup) Type() string {
	return LookupTypeSecret
}

// ResolveClaims: the Secret-backed subject store supplies no data-driven
// backend claims. See #138.
func (sl *secretLookup) ResolveClaims(string) (jwt.MapClaims, error) {
	return nil, nil
}

// FormatADGUID converts the raw binary objectGUID from AD into a standard UUID string.
// AD uses a little-endian format for the first three components.
func FormatADGUID(b []byte) (string, error) {
	if len(b) != 16 {
		return "", fmt.Errorf("invalid GUID length: %d", len(b))
	}

	// Byte flipping logic to match standard UUID string representation (RFC 4122)
	// AD GUID: [3 2 1 0] [5 4] [7 6] [8 9] [10 11 12 13 14 15]
	return fmt.Sprintf("%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		b[3], b[2], b[1], b[0],
		b[5], b[4],
		b[7], b[6],
		b[8], b[9],
		b[10], b[11], b[12], b[13], b[14], b[15]), nil
}
