package auth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/dmapper"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"kdex.dev/crds/api/v1alpha1"
)

// identityGrantRule derives an entitlement from identity claims alone (an
// email domain, or the sub), as a host's claimMappings may.
var identityGrantRule = dmapper.MappingRule{
	SourceExpression: `(has(self.email) && self.email.endsWith("@corp.example")) || self.sub == "alice" ` +
		`? ["pages:docs:read"] : []`,
	TargetPropPath: "entitlements",
}

// TestWithheldGrants_NoMappingAddsAGrantAfterAFailedResolve pins #313 R1:
// after a failed live resolve the request is strictly anonymous. A
// claimMappings rule deriving an entitlement from an identity claim adds
// nothing, on a bearer JWT and a PAT alike.
func TestWithheldGrants_NoMappingAddsAGrantAfterAFailedResolve(t *testing.T) {
	f := newLiveGrantsFixture(t)
	mapper, err := dmapper.NewMapper([]dmapper.MappingRule{identityGrantRule})
	require.NoError(t, err)
	f.cfg.ClaimMapper = mapper
	f.ex.config.ClaimMapper = mapper
	f.p.err = errors.New("membership store down")

	creds := f.credentials(t, jwt.MapClaims{"email": "alice@corp.example", "email_verified": true})
	for _, name := range []string{"bearer jwt", "pat"} {
		t.Run(name, func(t *testing.T) {
			ac := f.serve(t, creds[name]())
			require.NotNil(t, ac)
			// The proxy enriches every context with the claimMappings
			// before its gate reads it.
			EnrichAuthContext(ac, mapper)
			ents, err := ac.GetEntitlements()
			require.NoError(t, err)
			assert.Empty(t, ents, "a failed resolve is anonymous; no rule may grant")
			roles, err := ac.GetRoles()
			require.NoError(t, err)
			assert.Empty(t, roles)
		})
	}
}

// TestWithheldGrants_ResolvedContextStillMaps is the control: with the
// resolve healthy, the same rule does grant, so the test above bites.
func TestWithheldGrants_ResolvedContextStillMaps(t *testing.T) {
	f := newLiveGrantsFixture(t)
	mapper, err := dmapper.NewMapper([]dmapper.MappingRule{identityGrantRule})
	require.NoError(t, err)
	f.cfg.ClaimMapper = mapper
	f.ex.config.ClaimMapper = mapper

	creds := f.credentials(t, jwt.MapClaims{"email": "alice@corp.example", "email_verified": true})
	for _, name := range []string{"bearer jwt", "pat"} {
		t.Run(name, func(t *testing.T) {
			ac := f.serve(t, creds[name]())
			require.NotNil(t, ac)
			EnrichAuthContext(ac, mapper)
			assert.Contains(t, ac["entitlements"], "pages:docs:read")
			assert.False(t, sign.GrantsWithheld(ac))
		})
	}
}

// TestWithheldGrants_TokenCannotSupplyOrClearTheMarker: the marker is the
// host's own. A token carrying it is not trusted for it, and a rule writing
// it is dropped.
func TestWithheldGrants_TokenCannotSupplyOrClearTheMarker(t *testing.T) {
	f := newLiveGrantsFixture(t)
	f.p.roles = []string{"member"}
	r := httptest.NewRequest(http.MethodGet, "/-/state", nil)
	r.Header.Set("Authorization", "Bearer "+f.hostJWT(t, jwt.MapClaims{sign.ClaimGrantsWithheld: true}))
	ac := f.serve(t, r)
	require.NotNil(t, ac)
	assert.False(t, sign.GrantsWithheld(ac), "a token never supplies the marker")
	assert.Contains(t, ac["roles"], "member")

	clearing, err := dmapper.NewMapper([]dmapper.MappingRule{
		{SourceExpression: `false`, TargetPropPath: sign.ClaimGrantsWithheld},
		identityGrantRule,
	})
	require.NoError(t, err)
	withheld := AuthContext{"sub": "alice", "entitlements": []string{}}
	clearGrants(withheld)
	EnrichAuthContext(withheld, clearing)
	assert.True(t, sign.GrantsWithheld(withheld), "a rule never clears the marker")
	assert.Empty(t, withheld["entitlements"])
}

// TestWithheldGrants_NilExchangerStripsFrozenGrants pins Q3 (SEC-3): with no
// exchanger the host cannot resolve grants, so a token's frozen grants are
// never honoured; a capability keeps its attenuated set.
func TestWithheldGrants_NilExchangerStripsFrozenGrants(t *testing.T) {
	cfg, _ := buildGrantTestConfig(t)
	serve := func(claims jwt.MapClaims) AuthContext {
		claims["iss"], claims["aud"] = cfg.Issuer, []string{cfg.Audience}
		tok, err := cfg.Signer.SignProjected(claims)
		require.NoError(t, err)
		var seen AuthContext
		h := cfg.WithAuthentication(nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			seen, _ = GetAuthContext(r.Context())
		}))
		r := httptest.NewRequest(http.MethodGet, "/-/state", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		h.ServeHTTP(httptest.NewRecorder(), r)
		require.NotNil(t, seen)
		return seen
	}

	ac := serve(jwt.MapClaims{
		"sub": "alice", ClaimSubjectKind: string(v1alpha1.SubjectKindUser), "scope": "openid roles entitlements",
		"roles": []string{"frozen"}, "entitlements": []string{"pages:frozen:read"},
	})
	roles, err := ac.GetRoles()
	require.NoError(t, err)
	ents, err := ac.GetEntitlements()
	require.NoError(t, err)
	assert.Empty(t, roles)
	assert.Empty(t, ents)
	assert.True(t, sign.GrantsWithheld(ac))

	capAC := serve(jwt.MapClaims{
		"sub": "alice", ClaimSubjectKind: string(v1alpha1.SubjectKindUser), CapUsesClaim: true, "jti": "cap-1",
		"entitlements": []string{"pages:docs:read"},
	})
	assert.Equal(t, []any{"pages:docs:read"}, capAC["entitlements"], "a capability keeps its attenuated set")
}

// TestWithheldGrants_ProjectDropsMappedGrants: a FAT projected from a
// withheld context carries no rule-derived grant (#313 R1).
func TestWithheldGrants_ProjectDropsMappedGrants(t *testing.T) {
	cfg, _ := buildGrantTestConfig(t)
	mapper, err := dmapper.NewMapper([]dmapper.MappingRule{identityGrantRule})
	require.NoError(t, err)
	signer, err := sign.NewSigner("https://fn.example", cfg.Signer.Duration(), "test-iss",
		&cfg.ActivePair.Private, "test-kid", mapper)
	require.NoError(t, err)

	ac := AuthContext{"sub": "alice", "email": "alice@corp.example"}
	projected, err := signer.Project(jwt.MapClaims(ac))
	require.NoError(t, err)
	require.Contains(t, projected["entitlements"], "pages:docs:read", "precondition: the rule grants")

	clearGrants(ac)
	projected, err = signer.Project(jwt.MapClaims(ac))
	require.NoError(t, err)
	assert.Empty(t, projected["entitlements"])
	assert.NotContains(t, projected, sign.ClaimGrantsWithheld, "the marker is never signed")
}
