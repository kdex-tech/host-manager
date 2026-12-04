package host

import (
	"encoding/json"
	"net/http"
	"strings"

	entitlements "github.com/kdex-tech/entitlements/go"
	kdexhttp "github.com/kdex-tech/host-manager/internal/http"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// maxCheckRequestBytes caps /check request bodies. CheckRequest is a short
// slice of strings; 64 KiB is far more than needed and bounds the
// memory-exhaustion DoS surface.
const maxCheckRequestBytes = 64 << 10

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
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	log := logf.FromContext(r.Context())

	hh.mu.RLock()
	defer hh.mu.RUnlock()

	if hh.authChecker == nil {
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
	// grant?" Two shapes are evaluated:
	//
	//   - <resource>:<resourceName>:<verb>. An empty requirement set reduces
	//     VerifyResourceParsedEntitlements to exactly that grant check for the
	//     given verb.
	//   - contextual, <ctxRes>:<ctxName>@<resource>:<resourceName>:<verb>
	//     (entitlements 0.7.0), when ValidateEntitlement accepts it. It is
	//     evaluated by HoldsScope, which verifies it as a requirement exactly
	//     as the gate does at request time: a flat grant (tags:t:read,
	//     tags:*:read, tags::all) satisfies vector_stores:vs@tags:t:read; a
	//     contextual grant never satisfies a flat check; a grant scoped to
	//     another context name (another store) does not satisfy. A wildcard
	//     spelled in the CHECK string itself is matched leniently, as on the
	//     3-part path.
	//
	// Anything else -- opaque and short (1- or 2-part) strings, a 4+-part
	// string ValidateEntitlement rejects (no context, a {placeholder}, a
	// non-canonically encoded name), a 3-part string whose verify errors -- is
	// reported in Unsupported, so it is distinguishable from a deny.
	parsedUserEntitlements := hh.authChecker.GetParsedEntitlements(r.Context())
	noRequirements := hh.authChecker.ParseRequirements(nil)
	passed := []string{}
	var unsupported []string

	for _, check := range req.Checks {
		parts := strings.Split(check, ":")
		switch {
		case len(parts) == 3:
			authorized, err := hh.authChecker.VerifyResourceParsedEntitlements(
				parts[0], parts[1], parsedUserEntitlements, noRequirements, parts[2])
			if err != nil {
				unsupported = append(unsupported, check)
			} else if authorized {
				passed = append(passed, check)
			}
		case len(parts) >= 4 && entitlements.ValidateEntitlement(check) == nil:
			// ValidateEntitlement accepts a 4+-part string only in contextual
			// form; any other shape is too_many_segments.
			if hh.authChecker.HoldsScope(r.Context(), check) {
				passed = append(passed, check)
			}
		default:
			unsupported = append(unsupported, check)
		}
	}

	w.Header().Set("Content-Type", "application/json")
	err := json.NewEncoder(w).Encode(CheckResponse{Passed: passed, Unsupported: unsupported})
	if err != nil {
		log.Error(err, "failed to encode check response")
	}
}
