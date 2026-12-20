/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package host

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/dmapper"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// The functions and clients of the mint-view fixture: a function whose own
// claimMappings grant alice its function grant, and a function whose grant
// a host rule derives from a backend Lookup claim, which one client's
// Lookup answers and another's does not.
const (
	mintViewMappedBasePath = "/v1/mapped"
	mintViewLookupBasePath = "/v1/lookup"
	mintViewLookupClient   = "lookup-client"
	mintViewPlainClient    = "plain-client"
	mintViewLookupGroup    = "lookup-readers"
)

// lookupIdentityProvider is texStubIdentityProvider plus a backend Lookup
// that puts mintViewLookupClient in mintViewLookupGroup.
type lookupIdentityProvider struct{ texStubIdentityProvider }

func (lookupIdentityProvider) ResolveClaims(subject string) jwt.MapClaims {
	if subject == mintViewLookupClient {
		return jwt.MapClaims{"groups": []any{mintViewLookupGroup}}
	}
	return nil
}

// mappedFunction is a Ready function with its own claimMappings.
func mappedFunction(name, basePath string, rules []dmapper.MappingRule) kdexv1alpha1.KDexFunction {
	fn := readyFunction(name, basePath, "https://"+name+".ns.svc.cluster.local")
	fn.Spec.ClaimMappings = rules
	return fn
}

func newMintViewMux(t *testing.T) (http.Handler, func(sub string) string) {
	t.Helper()
	client := func(id string) auth.AuthClient {
		return auth.AuthClient{
			ClientID:          id,
			ClientSecret:      texE2EClientSecret,
			AllowedGrantTypes: []string{auth.GRANT_TYPE_CLIENT_CREDENTIALS},
			AllowedResources:  []string{mintViewLookupBasePath},
		}
	}
	mux, _, _, fatSigner, _ := newTokenExchangeE2EMuxWith(t, texE2EOptions{
		functions: []kdexv1alpha1.KDexFunction{
			mappedFunction("fn-mapped", mintViewMappedBasePath, []dmapper.MappingRule{{
				SourceExpression: `self.sub == "` + texE2ESubject + `" ? ["functions:` + mintViewMappedBasePath + `:read"] : []`,
				TargetPropPath:   "entitlements",
			}}),
			mappedFunction("fn-lookup", mintViewLookupBasePath, nil),
		},
		clients: map[string]auth.AuthClient{
			mintViewLookupClient: client(mintViewLookupClient),
			mintViewPlainClient:  client(mintViewPlainClient),
		},
		hostMappings: []dmapper.MappingRule{{
			SourceExpression: `has(self.groups) && "` + mintViewLookupGroup + `" in self.groups ? ["functions:` + mintViewLookupBasePath + `:read"] : []`,
			TargetPropPath:   "entitlements",
		}},
		idp: lookupIdentityProvider{},
	})
	fat := func(sub string) string {
		t.Helper()
		token, err := fatSigner.Sign(jwt.MapClaims{"sub": sub})
		require.NoError(t, err)
		return token
	}
	return mux, fat
}

func postExchange(t *testing.T, mux http.Handler, subjectToken, resource string) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{
		"grant_type":    {auth.GRANT_TYPE_TOKEN_EXCHANGE},
		"subject_token": {subjectToken},
		"resource":      {resource},
	}
	req := httptest.NewRequest(http.MethodPost, "/-/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

func unverifiedClaims(t *testing.T, body []byte) jwt.MapClaims {
	t.Helper()
	var resp auth.TokenResponse
	require.NoError(t, json.Unmarshal(body, &resp))
	claims := jwt.MapClaims{}
	_, _, err := jwt.NewParser().ParseUnverified(resp.AccessToken, claims)
	require.NoError(t, err)
	return claims
}

// A function grant that only the function's own claimMappings derive passes
// at mint, as it passes at the proxy, which gates on the host plus the
// function's rules. The token carries it, as the proxy's FAT for that
// function does. A subject the rule does not grant is still refused, as an
// unknown target. #332 quad G3.
func TestTokenExchange_AGrantFromAFunctionMappingPassesAsAtTheProxy(t *testing.T) {
	mux, fat := newMintViewMux(t)

	rec := postExchange(t, mux, fat(texE2ESubject), mintViewMappedBasePath)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, unverifiedClaims(t, rec.Body.Bytes())["entitlements"], "functions:"+mintViewMappedBasePath+":read")

	unknown := postExchange(t, mux, fat("bob"), "/v1/nope")
	refused := postExchange(t, mux, fat("bob"), mintViewMappedBasePath)
	assert.Equal(t, http.StatusBadRequest, refused.Code)
	assert.Equal(t, unknown.Code, refused.Code)
	assert.Equal(t, unknown.Body.String(), refused.Body.String())
}

// A client_credentials grant a host rule derives from the client's backend
// Lookup claims passes at mint, as the proxy's live resolve, which merges
// those claims, admits the client. A client whose Lookup does not answer
// them is refused with the allowlist's answer. #332 quad G3.
func TestClientCredentials_AGrantFromLookupClaimsPassesAsAtTheProxy(t *testing.T) {
	mux, _ := newMintViewMux(t)

	rec := postClientCredentials(t, mux, mintViewLookupClient, mintViewLookupBasePath)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Contains(t, unverifiedClaims(t, rec.Body.Bytes())["entitlements"], "functions:"+mintViewLookupBasePath+":read")

	unknown := postClientCredentials(t, mux, mintViewPlainClient, "/v1/nope")
	refused := postClientCredentials(t, mux, mintViewPlainClient, mintViewLookupBasePath)
	assert.Equal(t, http.StatusBadRequest, refused.Code)
	assert.Equal(t, unknown.Code, refused.Code)
	assert.Equal(t, unknown.Body.String(), refused.Body.String())
}
