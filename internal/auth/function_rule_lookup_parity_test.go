package auth

import (
	"context"
	"crypto/ecdsa"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/dmapper"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"kdex.dev/crds/api/v1alpha1"
)

// A function rule may read a subject's backend Lookup claims. The same User
// subject must then be granted or refused identically at the token-endpoint
// mint, for a PAT and for a JWT or cookie caller at the proxy (#334 item 8).

// parityFunctionGrant is the grant the function rule derives from the
// backend Lookup's department claim.
const parityFunctionGrant = "functions:/x"

// parityFunctionMapper is the function's claimMappings: it grants
// parityFunctionGrant to a subject whose backend Lookup says department
// "eng". The host has no rules of its own here.
func parityFunctionMapper(t *testing.T) *dmapper.Mapper {
	t.Helper()
	m, err := dmapper.NewMapper([]dmapper.MappingRule{{
		SourceExpression: `(has(self.entitlements) ? self.entitlements : []) + ` +
			`(has(self.department) && self.department == "eng" ? ["` + parityFunctionGrant + `"] : [])`,
		TargetPropPath: "entitlements",
	}})
	require.NoError(t, err)
	return m
}

// newParityExchanger is newKindsSiteExchanger with a provider whose Lookup
// answers department "eng" plus a claim no rule maps.
func newParityExchanger(t *testing.T) (*Config, *Exchanger, *lookupRecordingProvider, *ecdsa.PrivateKey) {
	t.Helper()
	p := &lookupRecordingProvider{onLookup: func(string) (jwt.MapClaims, error) {
		return jwt.MapClaims{"department": "eng", "cost_center": "cc-9"}, nil
	}}
	cfg, ex, _, cs := newKindsSiteExchanger(t, p)
	priv, ok := cs.(*ecdsa.PrivateKey)
	require.True(t, ok)
	return cfg, ex, p, priv
}

func contextEntitlements(t *testing.T, ac AuthContext) []string {
	t.Helper()
	ents, err := ac.GetEntitlements()
	require.NoError(t, err)
	return ents
}

// The mint and a PAT already grant on a function rule that reads a backend
// Lookup claim; a JWT caller whose scope allows entitlements is granted too.
func TestFunctionRuleSeesLookupClaims_MintPATAndJWTAgree(t *testing.T) {
	cfg, ex, p, _ := newParityExchanger(t)
	fnMapper := parityFunctionMapper(t)
	ctx := context.Background()

	t.Run("mint (token exchange)", func(t *testing.T) {
		fatSigner, err := sign.NewSigner("https://fn-a.example", time.Hour, "test-iss", &cfg.ActivePair.Private, "test-kid", nil)
		require.NoError(t, err)
		fat, err := fatSigner.Sign(jwt.MapClaims{"sub": "alice", ClaimSubjectKind: string(v1alpha1.SubjectKindUser)})
		require.NoError(t, err)
		target := grantTarget("https://fn-b.example", parityFunctionGrant, nil)
		target.ClaimMapper = fnMapper
		_, err = ex.ExchangeSubjectToken(fat, target)
		require.NoError(t, err, "the mint grants on the rule")
		p.lookups()
	})

	t.Run("PAT", func(t *testing.T) {
		ac, err := ex.PATAuthContext(ctx, &apitoken.TokenData{
			Subject: "alice", SubjectKind: v1alpha1.SubjectKindUser, IssuedAt: time.Now().Unix(),
		}, SiteHostPAT)
		require.NoError(t, err)
		EnrichAuthContext(ac, fnMapper)
		assert.Contains(t, contextEntitlements(t, ac), parityFunctionGrant, "a PAT caller is granted on the rule")
		p.lookups()
	})

	t.Run("JWT", func(t *testing.T) {
		ac := AuthContext{
			"sub": "bob", ClaimSubjectKind: string(v1alpha1.SubjectKindUser),
			"scope": "openid roles entitlements",
		}
		cfg.refreshSessionGrants(ctx, ac, ex)
		assert.Equal(t, []string{"bob"}, p.lookups(), "one Lookup for the resolve")
		EnrichAuthContext(ac, fnMapper)
		assert.Contains(t, contextEntitlements(t, ac), parityFunctionGrant,
			"a JWT caller is granted on the rule, as the mint and a PAT are")
	})
}

// A JWT whose scope withholds entitlements gets no backend claims, so no
// function rule derives a grant from one.
func TestFunctionRuleSeesLookupClaims_ScopeWithoutEntitlements(t *testing.T) {
	cfg, ex, _, _ := newParityExchanger(t)
	ac := AuthContext{
		"sub": "alice", ClaimSubjectKind: string(v1alpha1.SubjectKindUser),
		"scope": "openid roles",
	}
	cfg.refreshSessionGrants(context.Background(), ac, ex)
	assert.NotContains(t, ac, "department", "no backend claims without the entitlements scope")
	EnrichAuthContext(ac, parityFunctionMapper(t))
	ents, _ := ac.GetEntitlements()
	assert.NotContains(t, ents, parityFunctionGrant)
}

// A Client JWT is looked up nowhere (takesBackendLookup), so it gets no
// backend claims either.
func TestFunctionRuleSeesLookupClaims_ClientJWTTakesNoLookup(t *testing.T) {
	cfg, ex, p, _ := newParityExchanger(t)
	ac := AuthContext{
		"sub": kindsClientID, ClaimSubjectKind: string(v1alpha1.SubjectKindClient),
		"scope": "roles entitlements",
	}
	cfg.refreshSessionGrants(context.Background(), ac, ex)
	assert.Empty(t, p.lookups(), "a Client is not looked up")
	assert.NotContains(t, ac, "department")
	EnrichAuthContext(ac, parityFunctionMapper(t))
	assert.NotContains(t, contextEntitlements(t, ac), parityFunctionGrant)
}

// Through the real gate, a cookie request does one Lookup, its context
// carries the Lookup's claims for the function rules to read, and the FAT
// signed from it carries the rule's grant but no unmapped backend claim.
func TestFunctionRuleSeesLookupClaims_CookieRequestOneLookupAndFATAllowlist(t *testing.T) {
	cfg, ex, p, priv := newParityExchanger(t)
	tok, err := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"sub": "carol", "iss": cfg.Issuer, "aud": cfg.Audience,
		ClaimSubjectKind: string(v1alpha1.SubjectKindUser),
		"exp":            time.Now().Add(time.Hour).Unix(),
		"scope":          "openid roles entitlements",
	}).SignedString(priv)
	require.NoError(t, err)

	var seen AuthContext
	handler := cfg.WithAuthentication(ex)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = GetAuthContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	}))
	r := httptest.NewRequest("GET", "/fn", nil)
	r.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: tok})
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	require.Equal(t, http.StatusNoContent, w.Code)
	require.NotNil(t, seen)
	assert.Equal(t, []string{"carol"}, p.lookups(), "one Lookup per request")
	assert.Equal(t, "eng", seen["department"], "the context carries the Lookup's claims")

	fnMapper := parityFunctionMapper(t)
	EnrichAuthContext(seen, fnMapper)
	signer, err := sign.NewSigner("https://fn-x.example", time.Minute, cfg.Issuer, &cfg.ActivePair.Private, "test-kid", fnMapper)
	require.NoError(t, err)
	fat, err := signer.Project(jwt.MapClaims(seen))
	require.NoError(t, err)
	assert.Contains(t, fat["entitlements"], parityFunctionGrant, "the FAT carries the rule's grant")
	assert.NotContains(t, fat, "department", "the FAT carries no unmapped backend claim")
	assert.NotContains(t, fat, "cost_center", "the FAT carries no unmapped backend claim")
	assert.Empty(t, p.lookups(), "no second Lookup")
}
