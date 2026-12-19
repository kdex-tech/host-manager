package host

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/auth"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
	"github.com/stretchr/testify/require"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// The directory's ONLY caller is a mail daemon holding a PASETO API key. It has
// no session and no interactive login by construction, so if a host-audience PAT
// cannot authenticate on these four routes, the entire feature is unreachable.
//
// Every other test in this package injects the AuthContext straight into the
// request context (see mailFixture.get), which proves the GATE is right but says
// nothing about whether a credential can reach it. That gap let 0.3.0 and 0.4.0
// ship with the routes registered on a bare mux.HandleFunc -- no
// AddAuthentication, no WithAPITokenIdentity -- so a valid key was left
// anonymous and all four answered 401 to everyone. The build was green and the
// gateway was released twice.
//
// These tests go through the real middleware with a real minted token, so the
// registration itself is under test, not just the gate.

// grantingIDP resolves one subject to a real entitlement, which is what a
// KDexRoleBinding does on a live gateway.
type grantingIDP struct {
	mailIDP
	roles []string
	ents  []string
}

func (g grantingIDP) FindInternalRolesAndEntitlements(auth.BindingSubject, *auth.BindingNames) ([]string, []string, error) {
	return g.roles, g.ents, nil
}

const patTestAudience = "mail-test" // the audience newMailFixture builds its Exchanger with

// patFixture is newMailFixture with the host audience configured and the routes
// re-registered under it. WithAPITokenIdentity refuses every PAT when
// Config.Audience is empty, so without this the test would "pass" the fix and
// the bug identically -- both 401.
func patFixture(t *testing.T, ents []string) *mailFixture {
	t.Helper()
	f := newMailFixture(t, grantingIDP{
		mailIDP: mailIDP{claims: map[string]jwt.MapClaims{"smtp": {}}},
		roles:   []string{"maild"},
		ents:    ents,
	})
	f.hh.authConfig.Audience = patTestAudience
	f.mux = http.NewServeMux()
	f.hh.mailDirectoryHandler(f.mux, map[string]ko.PathInfo{})
	return f
}

// mintKey returns a PAT for aud, as `knowdrive maild provision` obtains one from
// the gateway's /mint.
func mintKey(t *testing.T, f *mailFixture, aud, sub string) string {
	t.Helper()
	tok, err := f.tm.MintStatelessKey(aud, sub, kdexv1alpha1.SubjectKindUser, "maild", "", time.Hour)
	require.NoError(t, err)
	require.NotEmpty(t, tok)
	return tok
}

func patGet(t *testing.T, f *mailFixture, target, token string) int {
	t.Helper()
	req := httptest.NewRequest("GET", target, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rr := httptest.NewRecorder()
	f.mux.ServeHTTP(rr, req)
	return rr.Code
}

func TestAHostAudienceAPIKeyAuthenticatesOnTheDirectoryRoutes(t *testing.T) {
	f := patFixture(t, []string{"maildirectory:example.com:read"})
	tok := mintKey(t, f, patTestAudience, "smtp")

	code := patGet(t, f, mailDirectoryDomainPath+"?domain=example.com", tok)
	require.Equal(t, http.StatusOK, code,
		"a valid host-audience API key must authenticate on the directory; 401 means the route "+
			"never opted in to WithAPITokenIdentity and the feature is unreachable")
}

// The three read routes all share the registration, so all three are pinned:
// wrapping only the one a test happens to cover is how the other three regress.
func TestEveryDirectoryReadRouteAcceptsAnAPIKey(t *testing.T) {
	for _, tc := range []struct{ name, target string }{
		{"domain", mailDirectoryDomainPath + "?domain=example.com"},
		{"address", mailDirectoryAddressPath + "?addr=pierre@example.com"},
		{"account", mailDirectoryAccountPath + "?name=pierre@example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := patFixture(t, []string{"maildirectory:example.com:read"})
			tok := mintKey(t, f, patTestAudience, "smtp")
			code := patGet(t, f, tc.target, tok)
			require.NotEqual(t, http.StatusUnauthorized, code,
				"%s left a valid API key anonymous: the route is not wrapped", tc.target)
		})
	}
}

// The negative control. Without it, a route that accidentally stopped gating at
// all would pass the test above, and "200" would mean the opposite of secure.
func TestTheDirectoryStillRefusesACallerWithNoCredential(t *testing.T) {
	f := patFixture(t, []string{"maildirectory:example.com:read"})

	code := patGet(t, f, mailDirectoryDomainPath+"?domain=example.com", "")
	require.Equal(t, http.StatusUnauthorized, code,
		"an anonymous caller must still be refused; the opt-in authenticates keys, it does not open the route")
}

// The audience binding, which is the whole reason WithAPITokenIdentity exists as
// an opt-in rather than a blanket middleware: a PAT minted for some function
// resource must not become a host identity here (aa73843).
func TestADirectoryKeyMintedForAnotherAudienceIsRefused(t *testing.T) {
	f := patFixture(t, []string{"maildirectory:example.com:read"})
	tok := mintKey(t, f, "some-function-resource", "smtp")

	code := patGet(t, f, mailDirectoryDomainPath+"?domain=example.com", tok)
	require.Equal(t, http.StatusUnauthorized, code,
		"only the host audience may authenticate here; accepting another audience is a confused-deputy escalation")
}

// Authenticating the key must not widen it. The grant is per domain, so a key
// holding example.com must still be refused other.example -- proving the opt-in
// carries the subject's real entitlements rather than a blanket identity.
func TestAnAuthenticatedKeyIsStillGatedPerDomain(t *testing.T) {
	f := patFixture(t, []string{"maildirectory:example.com:read"})
	tok := mintKey(t, f, patTestAudience, "smtp")

	granted := patGet(t, f, mailDirectoryDomainPath+"?domain=example.com", tok)
	require.Equal(t, http.StatusOK, granted)

	// tagged.example, NOT other.example: it really is in the fixture's directory,
	// so a refusal here can only be the entitlement check. Probing a domain the
	// directory does not host would 404 whether the gate ran or not, and the
	// assertion would hold for the wrong reason -- it would survive a gate that
	// allows everything, which is precisely the mutant it exists to catch.
	ungranted := patGet(t, f, mailDirectoryDomainPath+"?domain=tagged.example", tok)
	require.NotEqual(t, http.StatusOK, ungranted,
		"a key granted one domain must not read another; the opt-in must carry the subject's own entitlements")
	require.NotEqual(t, http.StatusNotFound, ungranted,
		"a hosted-but-ungranted domain must be denied, not reported absent: 404 is final to an SMTP caller "+
			"and would permanently refuse mail for a domain this deployment actually serves")
}
