package host

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/dmapper"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// failingMembershipProvider is a stubInternalIdentityProvider whose
// membership resolve is down.
type failingMembershipProvider struct{ stubInternalIdentityProvider }

func (failingMembershipProvider) FindInternalRolesAndEntitlements(auth.BindingSubject, *auth.BindingNames) ([]string, []string, error) {
	return nil, nil, errors.New("membership store down")
}

const liveDocsGrant = "pages:docs:read"

// withheldRoutesFixture is a host whose host claimMappings derive grants
// from the caller's email or sub, and whose function's claimMappings derive
// one from the email: identity claims alone, no membership.
func withheldRoutesFixture(t *testing.T, idp auth.InternalIdentityProvider) *liveRoutesFixture {
	t.Helper()
	return newLiveRoutesFixtureWith(t, liveRoutesOptions{
		idp: idp,
		hostMappings: []dmapper.MappingRule{{
			SourceExpression: `(has(self.email) && self.email.endsWith("@corp.example")) || self.sub == "alice" ` +
				`? ["` + liveDocsGrant + `"] : []`,
			TargetPropPath: "entitlements",
		}},
		fnScopes: []string{},
		fnMappings: []dmapper.MappingRule{{
			SourceExpression: `has(self.email) && self.email.endsWith("@corp.example") ? ["` + liveVSGrant + `"] : []`,
			TargetPropPath:   "entitlements",
		}},
		jwtClaims: jwt.MapClaims{"email": "alice@corp.example", "email_verified": true},
		// The function's own grant is anonymous, so its gate admits a
		// caller with none and the test can read the FAT it mints.
		anonymous: []string{liveFnGrant},
	})
}

// TestLiveGrants_FailedResolveIsStrictlyAnonymous pins #313 R1: after a
// failed live resolve, no route adds a grant to the request, whatever the
// host's or the function's claimMappings derive from an identity claim: a
// host route (/-/check), a function route (its gate and the FAT the
// function receives), for a bearer JWT and a PAT.
func TestLiveGrants_FailedResolveIsStrictlyAnonymous(t *testing.T) {
	f := withheldRoutesFixture(t, failingMembershipProvider{})
	for name, credential := range map[string]string{"bearer jwt": f.jwt, "pat": f.pat} {
		t.Run(name, func(t *testing.T) {
			body, err := json.Marshal(CheckRequest{Checks: []string{liveDocsGrant, liveVSGrant}})
			require.NoError(t, err)
			w := f.serve(t, httptest.NewRequest(http.MethodPost, "/-/check", bytes.NewReader(body)), credential)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			var resp CheckResponse
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			assert.Empty(t, resp.Passed, "a host route grants nothing")

			*f.fat = ""
			w = f.serve(t, httptest.NewRequest(http.MethodPost, liveFnPath, nil), credential)
			require.Equal(t, http.StatusOK, w.Code, "the identity stands: %s", w.Body.String())
			require.NotEmpty(t, *f.fat, "the function is reached with a FAT")
			claims := liveClaims(t, *f.fat)
			assert.Empty(t, claims["entitlements"], "the FAT carries no rule-derived grant")
			assert.Empty(t, claims["roles"])
			assert.NotContains(t, claims, "kdx_grants_withheld", "the marker is never signed")
		})
	}
}

// TestLiveGrants_ResolvedIdentityRulesStillGrant is the control: with the
// resolve healthy, the same rules grant on the same routes.
func TestLiveGrants_ResolvedIdentityRulesStillGrant(t *testing.T) {
	f := withheldRoutesFixture(t, stubInternalIdentityProvider{ents: []string{liveFnGrant}})
	for name, credential := range map[string]string{"bearer jwt": f.jwt, "pat": f.pat} {
		t.Run(name, func(t *testing.T) {
			*f.fat = ""
			w := f.serve(t, httptest.NewRequest(http.MethodPost, liveFnPath, nil), credential)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.Contains(t, liveClaims(t, *f.fat)["entitlements"], liveDocsGrant)
		})
	}
}
