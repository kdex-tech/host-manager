/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package host

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// permitAllTarget is a target whose grant every token passes: for tests
// about something other than the target grant.
func permitAllTarget(aud string) auth.ExchangeTarget {
	return auth.ExchangeTarget{Audience: aud, Permits: func([]string) (bool, error) { return true, nil }}
}

// functionGrantPermits judges a token's entitlements as the proxy gate
// judges a caller's for the function: the function-level grant
// functions:<basePath>, wildcards and anonymous entitlements included. #332.
func TestFunctionGrantPermits_IsTheGatesFunctionGrant(t *testing.T) {
	checker := auth.NewAuthorizationChecker(nil, logr.Discard())
	permits := functionGrantPermits(checker, "/v1/internal")
	require.NotNil(t, permits)

	for _, tc := range []struct {
		name string
		ents []string
		want bool
	}{
		{"exact grant", []string{"functions:/v1/internal:read"}, true},
		{"wildcard name", []string{"functions:*:read"}, true},
		{"all verbs", []string{"functions:/v1/internal:all"}, true},
		{"another function's grant", []string{"functions:/v1/other:read"}, false},
		{"no grants, no anonymous grants", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := permits(tc.ents)
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}

	t.Run("a caller holding nothing gets the anonymous entitlements, as at the gate", func(t *testing.T) {
		anon := functionGrantPermits(auth.NewAuthorizationChecker([]string{"functions:/v1/internal:read"}, logr.Discard()), "/v1/internal")
		got, err := anon(nil)
		require.NoError(t, err)
		assert.True(t, got)
	})

	t.Run("no checker, no predicate: every mint is refused", func(t *testing.T) {
		assert.Nil(t, functionGrantPermits(nil, "/v1/internal"))
	})
}

// Through the real /-/token wiring: an exchange to a function whose grant
// the subject lacks is answered exactly as an unknown resource. #332.
func TestTokenExchange_EndToEnd_LackingTheFunctionGrantIsAnUnknownTarget(t *testing.T) {
	mux, functionA, _, fatSigner, _ := newTokenExchangeE2EMux(t)
	fat, err := fatSigner.Sign(jwt.MapClaims{"sub": texE2ESubject})
	require.NoError(t, err)

	post := func(resource string) (int, string) {
		form := url.Values{
			"grant_type":    {auth.GRANT_TYPE_TOKEN_EXCHANGE},
			"subject_token": {fat},
			"resource":      {resource},
		}
		req := httptest.NewRequest(http.MethodPost, "/-/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	// alice holds functions:/v1/internal:read only, not function A's grant.
	lackingCode, lackingBody := post(functionA.Spec.API.BasePath)
	unknownCode, unknownBody := post("/v1/nope")
	assert.Equal(t, http.StatusBadRequest, lackingCode, lackingBody)
	assert.Equal(t, unknownCode, lackingCode)
	assert.Equal(t, unknownBody, lackingBody)
}

// A spec.Internal function is not routed by the host, and is not a token
// target either: an exchange for it is answered as an unknown resource,
// though the subject holds its grant. #332.
func TestTokenExchange_EndToEnd_InternalFunctionIsNoTarget(t *testing.T) {
	mux, _, _, fatSigner, _ := newTokenExchangeE2EMux(t)
	fat, err := fatSigner.Sign(jwt.MapClaims{"sub": texE2ESubject})
	require.NoError(t, err)

	post := func(resource string) (int, string) {
		form := url.Values{
			"grant_type":    {auth.GRANT_TYPE_TOKEN_EXCHANGE},
			"subject_token": {fat},
			"resource":      {resource},
		}
		req := httptest.NewRequest(http.MethodPost, "/-/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec.Code, rec.Body.String()
	}

	unknownCode, unknownBody := post("/v1/nope")
	for _, resource := range []string{texE2EInternalBasePath, texE2EIssuer + texE2EInternalBasePath} {
		code, body := post(resource)
		assert.Equal(t, unknownCode, code, resource)
		assert.Equal(t, unknownBody, body, resource)
	}
}
