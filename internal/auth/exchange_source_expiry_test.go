/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package auth

import (
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An exchanged token never outlives its subject_token, so a chain of
// exchanges, each fed the last one's output, cannot carry a credential past
// the original FAT's exp. Each hop's expires_in is its signed exp - iat. #332.
func TestExchangeSubjectToken_ChainedExchangesNeverOutliveTheOriginalFAT(t *testing.T) {
	cs := newGrantTestKey(t)
	e := newTokenExchangeExchanger(t, cs, "kid-1", "https://host.example") // TokenTTL 1h: the cap is 5m
	fatSigner, err := sign.NewSigner("https://fn-a.ns.svc.cluster.local", 90*time.Second, "https://host.example", cs, "kid-1", nil)
	require.NoError(t, err)
	fat, err := fatSigner.Sign(jwt.MapClaims{"sub": "alice"})
	require.NoError(t, err)
	originalExp, err := parseClaims(t, fat, cs).GetExpirationTime()
	require.NoError(t, err)

	hop := fat
	for i, aud := range []string{
		"https://fn-b.ns.svc.cluster.local",
		"https://fn-c.ns.svc.cluster.local",
		"https://fn-b.ns.svc.cluster.local",
	} {
		ts, err := e.ExchangeSubjectToken(hop, permitAll(aud))
		require.NoError(t, err, "hop %d", i)
		claims := parseClaims(t, ts.AccessToken, cs)
		exp, err := claims.GetExpirationTime()
		require.NoError(t, err)
		assert.False(t, exp.After(originalExp.Time), "hop %d: exp %v is past the original FAT's %v", i, exp, originalExp)
		assert.Equal(t, lifetimeOf(t, claims), ts.ExpiresIn, "hop %d: expires_in is the signed exp - iat", i)
		hop = ts.AccessToken
	}
}

// A source token with more than FunctionTokenTTL left still gets only
// FunctionTokenTTL: the cap is the smaller of the two.
func TestExchangeSubjectToken_ALongLivedSourceStillGetsTheFunctionTokenTTL(t *testing.T) {
	cs := newGrantTestKey(t)
	e := newTokenExchangeExchanger(t, cs, "kid-1", "https://host.example")
	ts, err := e.ExchangeSubjectToken(mintFATFor(t, cs, "alice", nil), permitAll("https://fn-b.ns.svc.cluster.local"))
	require.NoError(t, err)
	claims := parseClaims(t, ts.AccessToken, cs)
	assert.Equal(t, FunctionAccessTokenTTL, lifetimeOf(t, claims))
	assert.Equal(t, FunctionAccessTokenTTL, ts.ExpiresIn)
}

// A mint whose cap is already at or before now is refused as an expired
// subject_token is: a client fault, never a server fault and never a
// target refusal.
func TestSignForTarget_RefusesACapAtOrBeforeNow(t *testing.T) {
	cs := newGrantTestKey(t)
	e := newTokenExchangeExchanger(t, cs, "kid-1", "https://host.example")
	_, _, err := e.signForTarget(jwt.MapClaims{"sub": "alice"}, permitAll("https://fn-b.ns.svc.cluster.local"), time.Now().Add(-time.Second))
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrServerError), "an expired source is the caller's fault: %v", err)
	assert.False(t, errors.Is(err, ErrTargetNotPermitted), "an expired source is no target refusal: %v", err)
	assert.Contains(t, err.Error(), "invalid subject_token")
}
