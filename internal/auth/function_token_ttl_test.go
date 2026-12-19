/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package auth

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// lifetimeOf is a token's exp - iat.
func lifetimeOf(t *testing.T, claims jwt.MapClaims) time.Duration {
	t.Helper()
	exp, err := claims.GetExpirationTime()
	require.NoError(t, err)
	iat, err := claims.GetIssuedAt()
	require.NoError(t, err)
	require.NotNil(t, exp)
	require.NotNil(t, iat)
	return exp.Sub(iat.Time)
}

// A function-audience token lives no longer than the proxy's FAT, whatever
// the host's TokenTTL, and the token endpoint reports that lifetime. #332.
func TestTokenHandler_FunctionAudienceTokensLiveAsLongAsAFAT(t *testing.T) {
	t.Run("token exchange", func(t *testing.T) {
		o := newTestOAuth2(t) // TokenTTL: 1h
		fat := mintTestFAT(t, o, "alice", "https://fn-a.ns.svc.cluster.local")
		rec := postToken(t, o, url.Values{
			"grant_type":    {GRANT_TYPE_TOKEN_EXCHANGE},
			"subject_token": {fat},
			"resource":      {"/v1/internal"},
		})
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var resp TokenResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.LessOrEqual(t, lifetimeOf(t, parseClaims(t, resp.AccessToken, o.testKey(t))), 300*time.Second)
		assert.LessOrEqual(t, resp.ExpiresIn, 300)
		assert.Positive(t, resp.ExpiresIn)
	})

	t.Run("client_credentials with a resource", func(t *testing.T) {
		o := newClientCredentialsResourceOAuth2(t) // TokenTTL: 1h
		rec := postToken(t, o, url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {ccrClientID},
			"client_secret": {ccrClientSecret},
			"resource":      {"/db/v1"},
		})
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var resp TokenResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.LessOrEqual(t, lifetimeOf(t, parseClaims(t, resp.AccessToken, o.testKey(t))), 300*time.Second)
		assert.LessOrEqual(t, resp.ExpiresIn, 300)
		assert.Positive(t, resp.ExpiresIn)
	})

	t.Run("client_credentials for the host keeps TokenTTL", func(t *testing.T) {
		o := newClientCredentialsResourceOAuth2(t)
		rec := postToken(t, o, url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {ccrClientID},
			"client_secret": {ccrClientSecret},
		})
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var resp TokenResponse
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		assert.Equal(t, int(time.Hour.Seconds()), resp.ExpiresIn)
	})
}

// A host TokenTTL shorter than a FAT's lifetime caps function-audience
// tokens too.
func TestExchangeSubjectToken_AShorterTokenTTLStillApplies(t *testing.T) {
	cs := newGrantTestKey(t)
	e := newTokenExchangeExchanger(t, cs, "kid-1", "https://host.example")
	e.config.TokenTTL = 2 * time.Minute
	ts, err := e.ExchangeSubjectToken(mintFATFor(t, cs, "alice", nil), permitAll("https://fn-b.ns.svc.cluster.local"))
	require.NoError(t, err)
	assert.Equal(t, 2*time.Minute, lifetimeOf(t, parseClaims(t, ts.AccessToken, cs)))
}
