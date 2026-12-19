/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package auth

import (
	"context"
	"crypto"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"kdex.dev/crds/api/v1alpha1"
)

// signRawFAT signs claims as a FAT for function A with the host key, verbatim:
// no projection, so a test controls every claim the FAT carries.
func signRawFAT(t *testing.T, cs crypto.Signer, extra jwt.MapClaims) string {
	t.Helper()
	claims := jwt.MapClaims{
		"sub": "alice",
		"iss": texIssuer,
		"aud": []string{"https://fn-a.ns.svc.cluster.local"},
		"exp": time.Now().Add(time.Minute).Unix(),
		"iat": time.Now().Unix(),
	}
	for k, v := range extra {
		claims[k] = v
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["kid"] = texKeyID
	signed, err := tok.SignedString(cs)
	require.NoError(t, err)
	return signed
}

// A FAT the proxy marked attenuated (minted for a capability, a
// scope-narrowed token or a resource-bound API token) is not exchangeable:
// the exchanged token would carry the subject's full grants. It is refused
// as a capability is, with the same answer at the token endpoint. #332.
func TestExchangeSubjectToken_RefusesAnAttenuatedFAT(t *testing.T) {
	o := newTestOAuth2(t)
	cs := *o.testKey(t)

	attenuated := signRawFAT(t, cs, jwt.MapClaims{ClaimAttenuated: true})
	ts, err := o.AuthExchanger.ExchangeSubjectToken(attenuated, permitAll("https://fn-b.ns.svc.cluster.local"))
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrServerError)
	assert.NotErrorIs(t, err, ErrTargetNotPermitted)
	assert.Empty(t, ts.AccessToken)

	post := func(fat string) (int, string) {
		rec := postToken(t, o, url.Values{
			"grant_type":    {GRANT_TYPE_TOKEN_EXCHANGE},
			"subject_token": {fat},
			"resource":      {"/v1/internal"},
		})
		return rec.Code, rec.Body.String()
	}
	attCode, attBody := post(attenuated)
	capCode, capBody := post(signRawFAT(t, cs, jwt.MapClaims{CapUsesClaim: true}))
	assert.Equal(t, http.StatusBadRequest, attCode)
	assert.Equal(t, capCode, attCode)
	assert.Equal(t, capBody, attBody, "refused exactly as a capability is")

	fullCode, fullBody := post(signRawFAT(t, cs, nil))
	assert.Equal(t, http.StatusOK, fullCode, fullBody)
}

// The gate marks a host JWT whose scope withholds a grant family: the host
// acts for it with fewer grants than its subject holds, so a FAT minted for
// it must not be exchanged up to the full set. A full-scope token and an API
// token (whose static scope narrows nothing) are not marked, and no token
// can mark itself or clear the mark. #332.
func TestGate_MarksScopeNarrowedCredentials(t *testing.T) {
	f := newLiveGrantsFixture(t)
	f.p.roles, f.p.grants = []string{"member"}, []string{"vector_stores:joined:read"}

	bearer := func(token string) AuthContext {
		r := httptest.NewRequest(http.MethodGet, "/-/state", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		return f.serve(t, r)
	}

	for scope, want := range map[string]bool{
		"openid roles":              true,
		"openid entitlements":       true,
		"openid":                    true,
		"openid roles entitlements": false,
	} {
		ac := bearer(f.hostJWT(t, jwt.MapClaims{"scope": scope}))
		require.NotNil(t, ac, scope)
		assert.Equal(t, want, ac.IsAttenuated(), "scope %q", scope)
	}

	t.Run("a token cannot mark itself attenuated, or claim it is not", func(t *testing.T) {
		ac := bearer(f.hostJWT(t, jwt.MapClaims{ClaimAttenuated: true}))
		require.NotNil(t, ac)
		assert.False(t, ac.IsAttenuated(), "the gate decides, not the token")
		ac = bearer(f.hostJWT(t, jwt.MapClaims{"scope": "openid", ClaimAttenuated: false}))
		require.NotNil(t, ac)
		assert.True(t, ac.IsAttenuated())
	})

	for name, scope := range map[string]string{"plain API token": "", "scoped API token": "read"} {
		t.Run(name, func(t *testing.T) {
			pat, err := f.tm.MintStatelessKey(f.cfg.Audience, "alice", v1alpha1.SubjectKindUser, "laptop-"+scope, scope, time.Hour)
			require.NoError(t, err)
			ac := bearer(pat)
			require.NotNil(t, ac)
			assert.False(t, ac.IsAttenuated(), "an API token always acts with both families")
		})
	}
}

// A capability context is attenuated by its own marker.
func TestAuthContext_CapabilityIsAttenuated(t *testing.T) {
	assert.True(t, AuthContext{"sub": "alice", CapUsesClaim: true}.IsAttenuated())
	assert.False(t, AuthContext{"sub": "alice"}.IsAttenuated())
}

// No backend Lookup sets or clears the marker: it is a reservedMintClaim.
func TestMergeBackendClaims_SkipsTheAttenuationMarker(t *testing.T) {
	_, reserved := reservedMintClaims[ClaimAttenuated]
	assert.True(t, reserved)
	sc := jwt.MapClaims{"sub": "alice"}
	mergeBackendClaims(sc, jwt.MapClaims{ClaimAttenuated: true})
	assert.NotContains(t, sc, ClaimAttenuated)
}

// PATAuthContext never marks: an API token's scope narrows nothing. A
// resource-bound API token is marked where it is accepted, by the proxy
// bridge (internal/host), the one place that admits a non-host audience.
func TestPATAuthContext_DoesNotMarkAHostAPIToken(t *testing.T) {
	f := newLiveGrantsFixture(t)
	ac, err := f.ex.PATAuthContext(context.Background(), &apitoken.TokenData{
		Subject: "alice", Audience: f.cfg.Audience, Scope: "read", SubjectKind: v1alpha1.SubjectKindUser,
	}, SiteHostPAT)
	require.NoError(t, err)
	assert.False(t, ac.IsAttenuated())
}
