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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// permitAll is a target whose grant every token passes: for tests about
// something other than the target grant.
func permitAll(aud string) ExchangeTarget {
	return ExchangeTarget{Audience: aud, Permits: func([]string) (bool, error) { return true, nil }}
}

// grantTarget is a target whose grant a token passes when it holds grant
// verbatim: the host's predicate (functionGrantPermits) is the gate's
// matching, tested in the host package; here only the exchanger's use of
// the predicate is under test.
func grantTarget(aud, grant string, seen *[]string) ExchangeTarget {
	return ExchangeTarget{Audience: aud, Permits: func(ents []string) (bool, error) {
		if seen != nil {
			*seen = slices.Clone(ents)
		}
		return slices.Contains(ents, grant), nil
	}}
}

// mintFATFor signs a FAT for subject, addressed to function A, carrying ents,
// with cs as the host key.
func mintFATFor(t *testing.T, cs *crypto.Signer, subject string, ents []string) string {
	t.Helper()
	fatSigner, err := sign.NewSigner("https://fn-a.ns.svc.cluster.local", time.Hour, "https://host.example", cs, "kid-1", nil)
	require.NoError(t, err)
	claims := jwt.MapClaims{"sub": subject}
	if ents != nil {
		claims["entitlements"] = ents
	}
	fat, err := fatSigner.Sign(claims)
	require.NoError(t, err)
	return fat
}

func newGrantTestKey(t *testing.T) *crypto.Signer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cs := crypto.Signer(priv)
	return &cs
}

// An exchange to a function whose grant the subject's re-resolved
// entitlements lack is refused, as the proxy would refuse the subject on
// that function. The grant is judged on the re-resolved entitlements, never
// on the subject_token's: a FAT claiming the grant does not pass. #332.
func TestExchangeSubjectToken_RefusesTargetWhoseGrantTheSubjectLacks(t *testing.T) {
	cs := newGrantTestKey(t)
	e := newTokenExchangeExchanger(t, cs, "kid-1", "https://host.example") // alice: functions:/v1/internal:read
	fat := mintFATFor(t, cs, "alice", []string{"functions:/v1/other:read"})

	var seen []string
	ts, err := e.ExchangeSubjectToken(fat, grantTarget("https://fn-other.ns.svc.cluster.local", "functions:/v1/other:read", &seen))
	require.ErrorIs(t, err, ErrTargetNotPermitted)
	assert.Empty(t, ts.AccessToken)
	assert.Equal(t, []string{"functions:/v1/internal:read"}, seen,
		"the grant is judged on the re-resolved entitlements, not the subject_token's")
}

// An exchange to a function whose grant the subject holds is minted.
func TestExchangeSubjectToken_AllowsTargetWhoseGrantTheSubjectHolds(t *testing.T) {
	cs := newGrantTestKey(t)
	e := newTokenExchangeExchanger(t, cs, "kid-1", "https://host.example")
	fat := mintFATFor(t, cs, "alice", nil)

	ts, err := e.ExchangeSubjectToken(fat, grantTarget("https://fn-b.ns.svc.cluster.local", "functions:/v1/internal:read", nil))
	require.NoError(t, err)
	claims := parseClaims(t, ts.AccessToken, cs)
	assert.Equal(t, []any{"https://fn-b.ns.svc.cluster.local"}, claims["aud"])
}

// A target the host gave no grant check for is no target: fail closed.
func TestExchangeSubjectToken_RefusesTargetWithoutAGrantCheck(t *testing.T) {
	cs := newGrantTestKey(t)
	e := newTokenExchangeExchanger(t, cs, "kid-1", "https://host.example")
	fat := mintFATFor(t, cs, "alice", nil)

	ts, err := e.ExchangeSubjectToken(fat, ExchangeTarget{Audience: "https://fn-b.ns.svc.cluster.local"})
	require.ErrorIs(t, err, ErrTargetNotPermitted)
	assert.Empty(t, ts.AccessToken)
}

// At the token endpoint, the refusal is byte-for-byte the answer to a
// resource the host does not know, so it reveals neither the function nor
// the missing grant. #332.
func TestTokenHandler_TokenExchange_LackingTheGrantIsAnsweredAsUnknownTarget(t *testing.T) {
	o := newTestOAuth2(t)
	o.ExchangeTargets = map[string]ExchangeTarget{
		"/v1/internal": grantTarget("https://fn-b.ns.svc.cluster.local", "functions:/v1/internal:read", nil),
		"/v1/other":    grantTarget("https://fn-other.ns.svc.cluster.local", "functions:/v1/other:read", nil),
	}
	fat := mintTestFAT(t, o, "alice", "https://fn-a.ns.svc.cluster.local")
	post := func(resource string) (int, string) {
		rec := postToken(t, o, url.Values{
			"grant_type":    {GRANT_TYPE_TOKEN_EXCHANGE},
			"subject_token": {fat},
			"resource":      {resource},
		})
		return rec.Code, rec.Body.String()
	}

	lackingCode, lackingBody := post("/v1/other")
	unknownCode, unknownBody := post("/v1/does-not-exist")
	assert.Equal(t, http.StatusBadRequest, lackingCode)
	assert.Equal(t, unknownCode, lackingCode)
	assert.Equal(t, unknownBody, lackingBody, "lacking the grant must read exactly as an unknown target")

	heldCode, heldBody := post("/v1/internal")
	assert.Equal(t, http.StatusOK, heldCode, heldBody)
}

// client_credentials with a resource: the client's resolved grants must pass
// the target's grant, beyond its AllowedResources allowlist. The refusal is
// the allowlist's own answer. #332.
func TestTokenHandler_ClientCredentialsResource_LackingTheGrantIsRefused(t *testing.T) {
	o := newClientCredentialsResourceOAuth2(t)
	// clientCredsStubIdentityProvider{} resolves no grants for the client.
	o.ClientCredentialsTargets = map[string]ExchangeTarget{
		"/db/v1":    grantTarget("aud-db", "functions:/db/v1:read", nil),
		"/other/v1": permitAll("aud-other"),
	}
	post := func(resource string) (int, string) {
		rec := postToken(t, o, url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {ccrClientID},
			"client_secret": {ccrClientSecret},
			"resource":      {resource},
		})
		return rec.Code, rec.Body.String()
	}

	lackingCode, lackingBody := post("/db/v1")
	notAllowedCode, notAllowedBody := post("/other/v1")
	assert.Equal(t, http.StatusBadRequest, lackingCode)
	assert.Equal(t, notAllowedCode, lackingCode)
	assert.Equal(t, notAllowedBody, lackingBody, "lacking the grant must read exactly as a resource the client may not name")
}

// Each grant reads its own target map: exchange reads ExchangeTargets (no
// internal functions), client_credentials reads ClientCredentialsTargets
// (internal included). A resource in only the other map is no target. #332.
func TestTokenHandler_EachGrantReadsItsOwnTargets(t *testing.T) {
	o := newClientCredentialsResourceOAuth2(t)
	// "/db/v1" is a client_credentials target only; "/unregistered/v1",
	// which the client may name, is an exchange target only.
	o.ExchangeTargets = map[string]ExchangeTarget{"/unregistered/v1": permitAll("aud-unregistered")}

	t.Run("exchange ignores ClientCredentialsTargets", func(t *testing.T) {
		fat := mintTestFAT(t, o, "alice", "https://fn-a.ns.svc.cluster.local")
		rec := postToken(t, o, url.Values{
			"grant_type":    {GRANT_TYPE_TOKEN_EXCHANGE},
			"subject_token": {fat},
			"resource":      {"/db/v1"},
		})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.JSONEq(t, `{"error":"invalid_target","error_description":"unknown resource"}`, rec.Body.String())
	})

	t.Run("client_credentials ignores ExchangeTargets", func(t *testing.T) {
		rec := postToken(t, o, url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {ccrClientID},
			"client_secret": {ccrClientSecret},
			"resource":      {"/unregistered/v1"},
		})
		assert.Equal(t, http.StatusBadRequest, rec.Code)
		assert.Equal(t, "invalid_target", decodeOAuthError(t, rec)["error"])
	})
}

// LoginClientResource mints for a client holding the target's grant, and
// refuses one lacking it.
func TestLoginClientResource_AppliesTheTargetGrant(t *testing.T) {
	e := newClientCredsExchanger(t, nil, clientCredsStubIdentityProvider{
		roles: []string{"db-caller"},
		ents:  []string{"functions:/db/v1:read"},
	})
	const aud = "https://host.example/db/v1"

	ts, err := e.LoginClientResource(context.Background(), "eum-blobsqlite", "s3cret", "", grantTarget(aud, "functions:/db/v1:read", nil))
	require.NoError(t, err)
	assert.Equal(t, []string{aud}, audOf(t, ts.AccessToken))

	ts, err = e.LoginClientResource(context.Background(), "eum-blobsqlite", "s3cret", "", grantTarget(aud, "functions:/other/v1:read", nil))
	require.ErrorIs(t, err, ErrTargetNotPermitted)
	assert.Empty(t, ts.AccessToken)
	assert.Equal(t, "eum-blobsqlite", ts.Subject, "the client authenticated, so the refusal names it (#158)")
}
