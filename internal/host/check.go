package host

import (
	"encoding/json"
	"net/http"
	"strings"
	"unicode/utf8"

	entitlements "github.com/kdex-tech/entitlements/go"
	kdexhttp "github.com/kdex-tech/host-manager/internal/http"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// maxCheckRequestBytes caps /check request bodies. CheckRequest is a short
// slice of strings; 64 KiB is far more than needed and bounds the
// memory-exhaustion DoS surface.
const maxCheckRequestBytes = 64 << 10

// maxCheckStrings caps how many check strings one /check request evaluates,
// and maxCheckStringBytes caps the length of each one. A check string longer
// than maxCheckStringBytes, and every check after the maxCheckStrings-th, is
// not evaluated or parsed at all -- it never reaches the entitlements
// library -- and is listed in Unsupported, cut to its first
// maxCheckStringBytes bytes on a UTF-8 boundary. A check within the caps that
// is evaluated IS parsed, and the library's parse cache interns it: 3-part
// identities, contextual checks and opaque scopes alike. That cache is
// bounded at 10,000 entries of at most 512 bytes each (maxCheckStringBytes
// equals the library's intern-key limit), it never evicts, so a full cache
// only makes later misses parse uncached, and SetHost discards it with the
// checker. The caps bound the response too: at most maxCheckStrings evaluated
// entries plus an overflow, all echoed from a request body capped at
// maxCheckRequestBytes. JSON escaping can grow an echoed byte up to 6x (the
// encoder HTML-escapes <, > and & as \u003c etc.), so the response stays
// within roughly 6 x maxCheckRequestBytes plus per-entry framing.
const (
	maxCheckStrings     = 256
	maxCheckStringBytes = 512
)

type CheckRequest struct {
	Checks []string `json:"checks"`
}

type CheckResponse struct {
	Passed []string `json:"passed"`
	// Unsupported lists the check strings /-/check could not evaluate, so a
	// client can tell them apart from a deny. Omitted when empty.
	Unsupported []string `json:"unsupported,omitempty"`
}

func (hh *HostHandler) CheckHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}

	var req CheckRequest
	if err := kdexhttp.DecodeJSONBody(w, r, maxCheckRequestBytes, &req); err != nil {
		http.Error(w, "invalid request body", kdexhttp.DecodeErrorStatus(err))
		return
	}

	log := logf.FromContext(r.Context())

	// Hold hh.mu only to read the checker. SetHost replaces hh.authChecker
	// wholesale with a freshly built one and nothing mutates a checker after
	// construction (its parse cache is internally locked), so the local stays
	// valid after RUnlock -- and the response is never written under the lock.
	hh.mu.RLock()
	checker := hh.authChecker
	hh.mu.RUnlock()

	w.Header().Set("Content-Type", "application/json")

	if checker == nil {
		// If auth is disabled, return empty or all?
		// Usually if checker is nil, auth is disabled and everything passes.
		// However, KDex tech usually requires explicit grants.
		err := json.NewEncoder(w).Encode(CheckResponse{Passed: []string{}})
		if err != nil {
			log.Error(err, "failed to encode check response")
		}
		return
	}

	// /-/check is a batch entitlement-membership test: each check string passes
	// iff the caller holds a grant satisfying it, using ordinary entitlement
	// matching. The check string IS the thing tested -- there is no
	// per-resource branching and no lookup of a page's or function's declared
	// security. Consulting a resource's own requirements is the gate's job on
	// the real request; /-/check only answers "does the caller hold this
	// grant?" Three shapes are evaluated:
	//
	//   - <resource>:<resourceName>:<verb>. An empty requirement set reduces
	//     VerifyResourceParsedEntitlements to exactly that grant check for the
	//     given verb.
	//   - contextual, <ctxRes>:<ctxName>@<resource>:<resourceName>:<verb>
	//     (entitlements 0.7.0), when ValidateEntitlement accepts it.
	//   - an opaque scope: a 1-part string (no ':') ValidateRequirement
	//     accepts, such as vector_stores_delete (#331).
	//
	// The contextual and opaque shapes are verified alike, by
	// HoldsScopeParsed, as the requirement {bearer: [check]}: the verdict
	// the gate reaches at request time for a route declaring that
	// requirement. A caller holding no entitlements is judged against the
	// host's anonymous entitlements, as at the gate. So a flat grant
	// (tags:t:read, tags:*:read, tags::all) satisfies
	// vector_stores:vs@tags:t:read; a contextual grant never satisfies a flat
	// check; a grant scoped to another context name (another store) does not
	// satisfy; and an opaque scope passes only for a caller holding exactly
	// that string, never by a prefix, a wildcard, or verbs: [all] on a
	// resource.
	//
	// A wildcard spelled in the CHECK string itself -- an empty or "*"
	// resourceName (tags::read, tags:*:read) or context name
	// (vector_stores:*@tags:t:read) -- is matched strictly, on either shape:
	// the check asks "do I hold THIS authority?", so it passes only if some
	// held grant dominates it (entitlements.Dominates; wildcards count
	// held-side only), against a held set (HeldForDominance) resolved once
	// per request, on the first wildcard check. tags::read passes for
	// tags::read, tags:*:read or tags::all, not
	// for tags:one:read. A 3-part wildcard check ValidateEntitlement rejects
	// is unsupported.
	//
	// Anything else -- a 1-part string ValidateRequirement rejects (empty,
	// whitespace, a control character, invalid UTF-8), a 2-part short
	// <resource>:<verb> form, a 4+-part string ValidateEntitlement rejects (no
	// context, a {placeholder}, a non-canonically encoded name), a 3-part
	// string with an empty verb or whose verify errors -- is reported in
	// Unsupported, so it is distinguishable from a deny. So is a string over
	// maxCheckStringBytes or past the maxCheckStrings-th check, truncated and
	// never parsed.
	//
	// Every evaluated check that does not pass is in neither list.
	//
	// Known limits, each shared by every shape:
	//
	//   - Only the bearer scheme is evaluated. A function that declares a
	//     requirement only under oauth2 refuses a non-PAT caller (who has no
	//     oauth2 bucket) that /-/check reports as passed.
	//   - A function's own claimMappings are not applied, only the host's, so
	//     /-/check can under-report what that function's gate admits. They
	//     never make it over-report.
	//   - An unauthenticated caller can learn which checks the host's
	//     anonymous entitlements satisfy.
	parsedUserEntitlements := checker.GetParsedEntitlements(r.Context())
	noRequirements := checker.ParseRequirements(nil)
	var held []string
	heldResolved := false
	dominates := func(check string) bool {
		if !heldResolved {
			held = checker.HeldForDominance(r.Context())
			heldResolved = true
		}
		for _, h := range held {
			if entitlements.Dominates(h, check) {
				return true
			}
		}
		return false
	}
	passed := []string{}
	var unsupported []string
	// passIfHeld verifies check as the requirement {bearer: [check]} (see
	// above) and lists it in passed when the caller satisfies it.
	passIfHeld := func(check string) {
		if checker.HoldsScopeParsed(parsedUserEntitlements, check) {
			passed = append(passed, check)
		}
	}

	for i, check := range req.Checks {
		if i >= maxCheckStrings || len(check) > maxCheckStringBytes {
			// Over a cap: never parsed or evaluated (see maxCheckStrings).
			unsupported = append(unsupported, truncateCheck(check))
			continue
		}
		parts := strings.Split(check, ":")
		switch {
		case len(parts) == 3 && parts[2] == "":
			// An empty verb would silently default to read in the library;
			// the check did not ask about read, so it is not evaluated.
			unsupported = append(unsupported, check)
		case len(parts) == 3 && isWildcardName(parts[1]):
			if entitlements.ValidateEntitlement(check) != nil {
				unsupported = append(unsupported, check)
			} else if dominates(check) {
				passed = append(passed, check)
			}
		case len(parts) == 3:
			authorized, err := checker.VerifyResourceParsedEntitlements(
				parts[0], parts[1], parsedUserEntitlements, noRequirements, parts[2])
			if err != nil {
				unsupported = append(unsupported, check)
			} else if authorized {
				passed = append(passed, check)
			}
		case len(parts) >= 4 && entitlements.ValidateEntitlement(check) == nil:
			// ValidateEntitlement accepts a 4+-part string only in contextual
			// form; any other shape is too_many_segments. It, not
			// ValidateRequirement, screens this shape because
			// ValidateRequirement admits a {placeholder} name, and /-/check
			// has no binding to fill one.
			if !hasWildcardContextOrName(check) {
				passIfHeld(check)
			} else if dominates(check) {
				passed = append(passed, check)
			}
		case len(parts) == 1 && entitlements.ValidateRequirement(check) == nil:
			// An opaque scope. For a 1-part string the two validators accept
			// exactly the same strings (a {placeholder} needs a ':' to be
			// one); ValidateRequirement names what the check is, the string a
			// route's `security` declares, which the gate verifies.
			passIfHeld(check)
		default:
			unsupported = append(unsupported, check)
		}
	}

	err := json.NewEncoder(w).Encode(CheckResponse{Passed: passed, Unsupported: unsupported})
	if err != nil {
		log.Error(err, "failed to encode check response")
	}
}

// isWildcardName mirrors the entitlements library's rule: an empty or "*"
// resourceName or context name means "all".
func isWildcardName(name string) bool {
	return name == "" || name == "*"
}

// hasWildcardContextOrName reports whether a contextual check spells a
// wildcard resourceName or context name, by the binder's mirror of the
// library's parse (contextualParts, contextName). False when check is not
// contextual.
func hasWildcardContextOrName(check string) bool {
	parts, ok := contextualParts(check)
	if !ok {
		return false
	}
	if isWildcardName(parts[len(parts)-2]) {
		return true
	}
	for _, seg := range parts[1 : len(parts)-2] {
		if isWildcardName(contextName(seg)) {
			return true
		}
	}
	return false
}

// truncateCheck returns check cut to at most maxCheckStringBytes bytes, on a
// UTF-8 rune boundary so the echoed prefix stays well-formed. No marker is
// appended: a listed string of exactly the cap may be a truncated one.
func truncateCheck(check string) string {
	if len(check) <= maxCheckStringBytes {
		return check
	}
	n := maxCheckStringBytes
	for n > 0 && !utf8.RuneStart(check[n]) {
		n--
	}
	return check[:n]
}
