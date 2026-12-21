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
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/dmapper"
	"github.com/kdex-tech/host-manager/internal/keys"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An exchanged token carries its subject_token's scope and scp unchanged, so
// a target that gates on scope strings sees the narrowing the caller's
// credential had. Neither is widened: absent stays absent, and neither a
// backend Lookup nor the target's claimMappings can set one. #334.

// scopeLookupProvider resolves "alice" as tokenExchangeStubIdentityProvider
// does, and its backend Lookup answers scope and scp claims of its own.
type scopeLookupProvider struct {
	tokenExchangeStubIdentityProvider
}

func (scopeLookupProvider) ResolveClaims(sub string) jwt.MapClaims {
	if sub != "alice" {
		return nil
	}
	return jwt.MapClaims{"scope": "openid admin:all", "scp": []string{"admin:all"}}
}

func newScopeLookupExchanger(t *testing.T, cs *crypto.Signer) *Exchanger {
	t.Helper()
	cfg := Config{
		Issuer:     "https://host.example",
		Audience:   "https://host.example",
		ActivePair: &keys.KeyPair{ActiveKey: true, KeyId: "kid-1", Private: *cs},
		TokenTTL:   time.Hour,
	}
	ex, err := NewExchanger(context.Background(), cfg, nil, scopeLookupProvider{tokenExchangeStubIdentityProvider{
		subject:      "alice",
		roles:        []string{"internal-reader"},
		entitlements: []string{"functions:/v1/internal:read"},
	}}, nil)
	require.NoError(t, err)
	return ex
}

// scopedFAT is a proxy-shaped FAT for alice, addressed to function A,
// carrying extra (scope, scp) as its own claims.
func scopedFAT(t *testing.T, cs *crypto.Signer, extra jwt.MapClaims) string {
	t.Helper()
	fatSigner, err := sign.NewSigner("https://fn-a.ns.svc.cluster.local", time.Hour, "https://host.example", cs, "kid-1", nil)
	require.NoError(t, err)
	claims := jwt.MapClaims{"sub": "alice"}
	for k, v := range extra {
		claims[k] = v
	}
	fat, err := fatSigner.Sign(claims)
	require.NoError(t, err)
	return fat
}

func TestExchangeSubjectToken_CarriesTheSourceScopeAndScp(t *testing.T) {
	cs := newGrantTestKey(t)
	e := newTokenExchangeExchanger(t, cs, "kid-1", "https://host.example")
	target := permitAll("https://fn-b.ns.svc.cluster.local")

	t.Run("scope and a list scp", func(t *testing.T) {
		fat := scopedFAT(t, cs, jwt.MapClaims{"scope": "openid roles entitlements mcp:read", "scp": []string{"mcp:read", "mcp:list"}})
		ts, err := e.ExchangeSubjectToken(fat, target)
		require.NoError(t, err)
		claims := parseClaims(t, ts.AccessToken, cs)
		assert.Equal(t, "openid roles entitlements mcp:read", claims["scope"])
		assert.Equal(t, []any{"mcp:read", "mcp:list"}, claims["scp"])
	})

	t.Run("a string scp", func(t *testing.T) {
		ts, err := e.ExchangeSubjectToken(scopedFAT(t, cs, jwt.MapClaims{"scp": "s"}), target)
		require.NoError(t, err)
		claims := parseClaims(t, ts.AccessToken, cs)
		assert.Equal(t, "s", claims["scp"])
		assert.NotContains(t, claims, "scope", "absent stays absent")
	})

	t.Run("a source with neither", func(t *testing.T) {
		ts, err := e.ExchangeSubjectToken(scopedFAT(t, cs, nil), target)
		require.NoError(t, err)
		claims := parseClaims(t, ts.AccessToken, cs)
		assert.NotContains(t, claims, "scope")
		assert.NotContains(t, claims, "scp")
	})
}

// A backend Lookup's scope or scp never reaches the exchanged token: it
// neither fills an absent one nor replaces the source's.
func TestExchangeSubjectToken_ALookupCannotSetScopeOrScp(t *testing.T) {
	cs := newGrantTestKey(t)
	e := newScopeLookupExchanger(t, cs)
	target := permitAll("https://fn-b.ns.svc.cluster.local")

	t.Run("a source with neither", func(t *testing.T) {
		ts, err := e.ExchangeSubjectToken(scopedFAT(t, cs, nil), target)
		require.NoError(t, err)
		claims := parseClaims(t, ts.AccessToken, cs)
		assert.NotContains(t, claims, "scope")
		assert.NotContains(t, claims, "scp")
	})

	t.Run("a source with both", func(t *testing.T) {
		fat := scopedFAT(t, cs, jwt.MapClaims{"scope": "openid mcp:read", "scp": "mcp:read"})
		ts, err := e.ExchangeSubjectToken(fat, target)
		require.NoError(t, err)
		claims := parseClaims(t, ts.AccessToken, cs)
		assert.Equal(t, "openid mcp:read", claims["scope"])
		assert.Equal(t, "mcp:read", claims["scp"])
	})
}

// The target function's claimMappings cannot widen the carried scope either:
// scope and scp are reserved targets, dropped from every rule's result.
func TestExchangeSubjectToken_TargetRulesCannotWidenScope(t *testing.T) {
	cs := newGrantTestKey(t)
	e := newTokenExchangeExchanger(t, cs, "kid-1", "https://host.example")
	mapper, err := dmapper.NewMapper([]dmapper.MappingRule{
		{SourceExpression: `"openid admin:all"`, TargetPropPath: "scope"},
		{SourceExpression: `"admin:all"`, TargetPropPath: "scp"},
	})
	require.NoError(t, err)
	target := permitAll("https://fn-b.ns.svc.cluster.local")
	target.ClaimMapper = mapper

	ts, err := e.ExchangeSubjectToken(scopedFAT(t, cs, jwt.MapClaims{"scope": "openid mcp:read", "scp": "mcp:read"}), target)
	require.NoError(t, err)
	claims := parseClaims(t, ts.AccessToken, cs)
	assert.Equal(t, "openid mcp:read", claims["scope"])
	assert.Equal(t, "mcp:read", claims["scp"])
}
