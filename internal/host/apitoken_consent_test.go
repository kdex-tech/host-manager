package host

import (
	"net/http"
	"testing"

	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// A PAT carries its subject's full roles and entitlements and unconfined
// backend email/profile claims, so a host JWT whose OAuth scope withholds
// any of those families cannot mint one: it would route around the consent
// the user gave its client (#334, quad S1).

// scopedUser is a user host JWT's auth context with scope and the
// self-service mint grant.
func scopedUser(scope string) map[string]any {
	return withGrant(map[string]any{"sub": "alice", auth.ClaimSubjectKind: "User", "scope": scope})
}

func TestMint_ScopedOAuthTokenCannotMintPastItsConsent(t *testing.T) {
	hh := provisioningHost(t, provisioningLookup{})

	for name, scope := range map[string]string{
		"lacking profile":      "openid roles entitlements email",
		"lacking entitlements": "openid roles email profile",
		"lacking roles":        "openid entitlements email profile",
		"lacking email":        "openid roles entitlements profile",
		"openid entitlements":  "openid entitlements",
	} {
		t.Run(name, func(t *testing.T) {
			rr := mintFor(t, hh, scopedUser(scope), "alice")
			assert.Equal(t, http.StatusForbidden, rr.Code, rr.Body.String())
			assert.Equal(t, "no-store", rr.Header().Get("Cache-Control"),
				"the refusal has the shape of the entitlement refusal")
			assert.Empty(t, rr.Header().Get("WWW-Authenticate"))
			assert.NotContains(t, rr.Body.String(), "token")
		})
	}
}

func TestMint_ConsentRuleLeavesOtherCallersAlone(t *testing.T) {
	hh := provisioningHost(t, sandbox(orchestrator))

	t.Run("a first-party session (all five default scopes)", func(t *testing.T) {
		rr := mintFor(t, hh, scopedUser("email entitlements openid profile roles"), "alice")
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	})

	t.Run("an OAuth token consented every family", func(t *testing.T) {
		rr := mintFor(t, hh, scopedUser("roles entitlements email profile"), "alice")
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	})

	t.Run("a client_credentials provisioned mint", func(t *testing.T) {
		rr := mintFor(t, hh, realClientCaller(t, hh), "sandbox-1")
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	})

	t.Run("a client_credentials token with a narrow scope", func(t *testing.T) {
		caller := clientCaller()
		caller["scope"] = "entitlements"
		rr := mintFor(t, hh, caller, "sandbox-1")
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	})

	t.Run("a PAT context (scp, no scope)", func(t *testing.T) {
		caller := withGrant(map[string]any{"sub": "alice", auth.ClaimSubjectKind: "User", "scp": "read"})
		rr := mintFor(t, hh, caller, "alice")
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	})
}

// A PAT is no identity at /-/apitokens/mint at all (the route does not opt
// in to WithAPITokenIdentity), so the consent rule never sees one: a PAT
// caller stays the anonymous 401 it was.
func TestMint_PATCallerStaysAnonymous(t *testing.T) {
	h := newVetoHost(t)
	rr := h.mintFor(h.pat(vetoUser, kdexv1alpha1.SubjectKindUser), vetoUser)
	assert.Equal(t, http.StatusUnauthorized, rr.Code, rr.Body.String())
}
