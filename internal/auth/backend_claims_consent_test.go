package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"kdex.dev/crds/api/v1alpha1"
)

// A backend Lookup may answer claims in the OAuth scope-controlled identity
// families (email, profile) as well as data claims a function rule reads.
// A host JWT's consented scope confines the former the way signing does
// (sign.SignIdentity), so a token the user authorised without `email` or
// `profile` never gets them back from the backend, on the proxy path or
// through a token exchange; the data claims still merge (#334 item 8).

// newConsentExchanger is newParityExchanger with a Lookup that also answers
// scope-controlled identity claims. It answers the same map every time, as
// a cached answer is, so a caller that mutated it would show in a later
// Lookup's answer.
func newConsentExchanger(t *testing.T) (*Config, *Exchanger) {
	t.Helper()
	answer := jwt.MapClaims{
		"department":     "eng",
		"email":          "someone@example.com",
		"email_verified": true,
		"name":           "Some One",
		"given_name":     "Some",
	}
	p := &lookupRecordingProvider{onLookup: func(string) (jwt.MapClaims, error) {
		return answer, nil
	}}
	cfg, ex, _, _ := newKindsSiteExchanger(t, p)
	return cfg, ex
}

// consentIdentityClaims are the backend answer's scope-controlled claims.
var consentIdentityClaims = []string{"email", "email_verified", "name", "given_name"}

func TestBackendClaimsHonourConsentedScope_ProxyJWT(t *testing.T) {
	cfg, ex := newConsentExchanger(t)
	fnMapper := parityFunctionMapper(t)

	fatFor := func(t *testing.T, ac AuthContext) jwt.MapClaims {
		t.Helper()
		signer, err := sign.NewSigner("https://fn-x.example", time.Minute, cfg.Issuer, &cfg.ActivePair.Private, "test-kid", fnMapper)
		require.NoError(t, err)
		fat, err := signer.Project(jwt.MapClaims(ac))
		require.NoError(t, err)
		return fat
	}

	t.Run("scope without email or profile", func(t *testing.T) {
		ac := AuthContext{
			"sub": "dave", ClaimSubjectKind: string(v1alpha1.SubjectKindUser),
			"scope": "openid entitlements",
		}
		cfg.refreshSessionGrants(context.Background(), ac, ex)
		assert.Equal(t, "eng", ac["department"], "a data claim still merges")
		for _, claim := range consentIdentityClaims {
			assert.NotContains(t, ac, claim, "the backend does not route around consent")
		}
		EnrichAuthContext(ac, fnMapper)
		fat := fatFor(t, ac)
		assert.Contains(t, fat["entitlements"], parityFunctionGrant, "the rule still grants on the data claim")
		for _, claim := range consentIdentityClaims {
			assert.NotContains(t, fat, claim, "the FAT carries no unconsented identity claim")
		}
	})

	t.Run("scope with email and profile", func(t *testing.T) {
		ac := AuthContext{
			"sub": "erin", ClaimSubjectKind: string(v1alpha1.SubjectKindUser),
			"scope": "openid entitlements email profile",
		}
		cfg.refreshSessionGrants(context.Background(), ac, ex)
		assert.Equal(t, "eng", ac["department"])
		for _, claim := range consentIdentityClaims {
			assert.Contains(t, ac, claim, "a consented family merges")
		}
		EnrichAuthContext(ac, fnMapper)
		fat := fatFor(t, ac)
		for _, claim := range consentIdentityClaims {
			assert.Contains(t, fat, claim, "the FAT allowlist carries a consented identity claim")
		}
	})

	t.Run("scope with email only", func(t *testing.T) {
		ac := AuthContext{
			"sub": "fay", ClaimSubjectKind: string(v1alpha1.SubjectKindUser),
			"scope": "openid entitlements email",
		}
		cfg.refreshSessionGrants(context.Background(), ac, ex)
		assert.Equal(t, "someone@example.com", ac["email"])
		assert.Equal(t, true, ac["email_verified"])
		assert.NotContains(t, ac, "name")
		assert.NotContains(t, ac, "given_name")
	})
}

// A token exchange from a FAT whose scope withholds email/profile mints a
// token without them, so a hop through another function does not route
// around consent either.
func TestBackendClaimsHonourConsentedScope_TokenExchange(t *testing.T) {
	cfg, ex := newConsentExchanger(t)
	fnMapper := parityFunctionMapper(t)

	exchange := func(t *testing.T, sub, scope string) jwt.MapClaims {
		t.Helper()
		fatSigner, err := sign.NewSigner("https://fn-a.example", time.Hour, "test-iss", &cfg.ActivePair.Private, "test-kid", nil)
		require.NoError(t, err)
		fat, err := fatSigner.Sign(jwt.MapClaims{
			"sub": sub, ClaimSubjectKind: string(v1alpha1.SubjectKindUser), "scope": scope,
		})
		require.NoError(t, err)
		target := grantTarget("https://fn-b.example", parityFunctionGrant, nil)
		target.ClaimMapper = fnMapper
		ts, err := ex.ExchangeSubjectToken(fat, target)
		require.NoError(t, err, "the rule grants on the data claim")
		return unverifiedClaims(t, ts.AccessToken)
	}

	t.Run("scope without email or profile", func(t *testing.T) {
		claims := exchange(t, "gus", "openid entitlements")
		for _, claim := range consentIdentityClaims {
			assert.NotContains(t, claims, claim, "the exchanged token carries no unconsented identity claim")
		}
	})

	t.Run("scope with email and profile", func(t *testing.T) {
		claims := exchange(t, "hal", "openid entitlements email profile")
		for _, claim := range consentIdentityClaims {
			assert.Contains(t, claims, claim)
		}
	})
}

// A PAT is the user's own credential: its static scp is no OAuth consent,
// so it gets the backend's identity claims as before, even right after a
// JWT for the same subject had them confined (the confinement must not
// reach the resolve's cached backend map).
func TestBackendClaimsHonourConsentedScope_PATUnconfined(t *testing.T) {
	cfg, ex := newConsentExchanger(t)
	jwtAC := AuthContext{
		"sub": "ivy", ClaimSubjectKind: string(v1alpha1.SubjectKindUser),
		"scope": "openid entitlements",
	}
	cfg.refreshSessionGrants(context.Background(), jwtAC, ex)
	require.NotContains(t, jwtAC, "email")
	ac, err := ex.PATAuthContext(context.Background(), &apitoken.TokenData{
		Subject: "ivy", SubjectKind: v1alpha1.SubjectKindUser, Scope: "read", IssuedAt: time.Now().Unix(),
	}, SiteHostPAT)
	require.NoError(t, err)
	for _, claim := range consentIdentityClaims {
		assert.Contains(t, ac, claim)
	}
}

// consentedBackendClaims is the one consent rule both merge sites use: a
// token with a `scope` confines a copy of the backend claims, one without
// takes them as they are, and the shared map is never mutated.
func TestConsentedBackendClaims_OneRule(t *testing.T) {
	backend := jwt.MapClaims{"department": "eng", "email": "a@b.c", "name": "A"}

	scoped := consentedBackendClaims(backend, AuthContext{ClaimScope: "openid entitlements"})
	assert.Equal(t, jwt.MapClaims{"department": "eng"}, scoped)
	assert.Len(t, backend, 3, "the cached backend map is not mutated")

	assert.Equal(t, backend, consentedBackendClaims(backend, AuthContext{ClaimScp: "read"}),
		"a PAT (scp, no scope) takes them unconfined")
	assert.Equal(t, backend, consentedBackendClaims(backend, AuthContext{ClaimScope: "email profile"}))
	assert.Nil(t, consentedBackendClaims(nil, AuthContext{ClaimScope: "openid"}))
}

// Exchange leaves a scope-less subject_token's backend claims unconfined on
// one invariant: a user FAT without `scope` can only come from a PAT. A
// scope-less user host JWT acts with no grants and is marked attenuated at
// the gate, so the FAT minted for it carries the marker and no scope, and
// token exchange refuses it before any backend claim is merged (quad N1).
func TestBackendClaimsConsent_ScopelessUserJWTNeverReachesTheExchangeMerge(t *testing.T) {
	f := newLiveGrantsFixture(t)
	f.p.roles, f.p.grants = []string{"member"}, []string{"vector_stores:joined:read"}
	token, err := f.cfg.Signer.Sign(jwt.MapClaims{"sub": "alice", ClaimSubjectKind: string(v1alpha1.SubjectKindUser)})
	require.NoError(t, err)
	r := httptest.NewRequest(http.MethodGet, "/-/state", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	ac := f.serve(t, r)
	require.NotNil(t, ac)
	assert.True(t, ac.IsAttenuated(), "a scope-less user host JWT is attenuated")
	assert.Empty(t, ac["entitlements"], "and acts with no grants")

	fat, err := f.cfg.Signer.Project(jwt.MapClaims(ac))
	require.NoError(t, err)
	assert.Equal(t, true, fat[ClaimAttenuated], "the FAT minted for it carries the marker")
	assert.NotContains(t, fat, ClaimScope)

	o := newTestOAuth2(t)
	cs := *o.testKey(t)
	ts, err := o.AuthExchanger.ExchangeSubjectToken(
		signRawFAT(t, cs, jwt.MapClaims{ClaimSubjectKind: string(v1alpha1.SubjectKindUser), ClaimAttenuated: true}),
		permitAll("https://fn-b.ns.svc.cluster.local"))
	require.Error(t, err, "token exchange refuses it")
	assert.Empty(t, ts.AccessToken)
}
