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
	"time"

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

// checkerNow wraps checker as the per-mint checker source functionGrantPermits
// reads.
func checkerNow(checker functionAccessChecker) func() functionAccessChecker {
	return func() functionAccessChecker { return checker }
}

// functionGrantPermits judges a token's entitlements as the proxy gate
// judges a caller's for the function: the function-level grant
// functions:<basePath>, wildcards and anonymous entitlements included. #332.
func TestFunctionGrantPermits_IsTheGatesFunctionGrant(t *testing.T) {
	checker := auth.NewAuthorizationChecker(nil, logr.Discard())
	permits := functionGrantPermits(checkerNow(checker), "/v1/internal")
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
		anon := functionGrantPermits(checkerNow(auth.NewAuthorizationChecker([]string{"functions:/v1/internal:read"}, logr.Discard())), "/v1/internal")
		got, err := anon(nil)
		require.NoError(t, err)
		assert.True(t, got)
	})

	t.Run("no checker at the time of the mint: refused", func(t *testing.T) {
		got, err := functionGrantPermits(checkerNow(nil), "/v1/internal")([]string{"functions:/v1/internal:read"})
		require.NoError(t, err)
		assert.False(t, got)
	})

	t.Run("the checker is read per mint, not when the target is built", func(t *testing.T) {
		var current functionAccessChecker
		permits := functionGrantPermits(func() functionAccessChecker { return current }, "/v1/internal")
		got, _ := permits(nil)
		assert.False(t, got, "no checker yet")
		current = auth.NewAuthorizationChecker([]string{"functions:/v1/internal:read"}, logr.Discard())
		got, err := permits(nil)
		require.NoError(t, err)
		assert.True(t, got, "the checker installed since judges")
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
// exchange target either: an exchange for it is answered as an unknown
// resource, though the subject holds its grant. It stays a
// client_credentials target (TestClientCredentials_EndToEnd_*). #332.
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

// postClientCredentials POSTs a client_credentials grant for resource
// through the real /-/token mux.
func postClientCredentials(t *testing.T, mux http.Handler, clientID, resource string) *httptest.ResponseRecorder {
	t.Helper()
	form := url.Values{
		"grant_type":    {auth.GRANT_TYPE_CLIENT_CREDENTIALS},
		"client_id":     {clientID},
		"client_secret": {texE2EClientSecret},
		"resource":      {resource},
	}
	req := httptest.NewRequest(http.MethodPost, "/-/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// A spec.Internal function stays a client_credentials target: the client's
// AllowedResources already bounds what it may name, and internal functions
// are what direct service-to-service callers reach (eum -> blobsqlite's
// /db/v1). The client holds the function's grant (F1), and the token lives
// no longer than a proxy FAT (F4). #332.
func TestClientCredentials_EndToEnd_InternalFunctionStaysATarget(t *testing.T) {
	mux, _, _, _, verifyKey := newTokenExchangeE2EMux(t)

	rec := postClientCredentials(t, mux, texE2EAllowedClient, texE2EInternalBasePath)
	require.Equal(t, http.StatusOK, rec.Code, "body=%s", rec.Body.String())

	var resp auth.TokenResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Positive(t, resp.ExpiresIn)
	assert.LessOrEqual(t, resp.ExpiresIn, 300)

	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(resp.AccessToken, claims, func(*jwt.Token) (any, error) {
		return verifyKey.Public(), nil
	})
	require.NoError(t, err)
	assert.Equal(t, []any{"https://fn-hidden.ns.svc.cluster.local"}, claims["aud"])
	assert.Equal(t, texE2EAllowedClient, claims["sub"])
	exp, err := claims.GetExpirationTime()
	require.NoError(t, err)
	iat, err := claims.GetIssuedAt()
	require.NoError(t, err)
	assert.LessOrEqual(t, exp.Sub(iat.Time), 300*time.Second)
}

// A client whose AllowedResources does not list the internal function is
// refused, though it holds the function's grant: the allowlist's own
// answer, the same as for a resource the host does not know. #332.
func TestClientCredentials_EndToEnd_InternalFunctionNotAllowedIsRefused(t *testing.T) {
	mux, _, _, _, _ := newTokenExchangeE2EMux(t)

	unknown := postClientCredentials(t, mux, texE2EStrangerClient, "/v1/nope")
	refused := postClientCredentials(t, mux, texE2EStrangerClient, texE2EInternalBasePath)
	assert.Equal(t, http.StatusBadRequest, refused.Code)
	assert.Contains(t, refused.Body.String(), `"invalid_target"`)
	assert.Equal(t, unknown.Code, refused.Code)
	assert.Equal(t, unknown.Body.String(), refused.Body.String())
}
