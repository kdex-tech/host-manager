/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package auth

import (
	"crypto"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An exchanged token's act claim is the whole delegation chain (RFC 8693
// §4.1): the calling function, with the subject_token's own act nested
// beneath it. The chain is read only from the signature-verified
// subject_token, and one deeper than maxActorChainDepth is refused as an
// invalid subject_token. #334.

// actorChain is an act claim nesting depth actors, the outermost first:
// actor-<depth> acting for actor-<depth-1> ... for actor-1.
func actorChain(depth int) map[string]any {
	var chain map[string]any
	for i := 1; i <= depth; i++ {
		link := map[string]any{"sub": fmt.Sprintf("https://actor-%d.ns.svc.cluster.local", i)}
		if chain != nil {
			link["act"] = chain
		}
		chain = link
	}
	return chain
}

// actorChainDepth counts the act objects nested in claims.
func actorChainDepth(claims map[string]any) int {
	depth := 0
	for {
		act, ok := claims["act"].(map[string]any)
		if !ok {
			return depth
		}
		depth++
		claims = act
	}
}

// fatWithAct is a host-signed FAT for alice, addressed to function A,
// carrying act as its own act claim.
func fatWithAct(t *testing.T, cs *crypto.Signer, act any) string {
	t.Helper()
	return rawJWT(t, cs, "kid-1", jwt.MapClaims{
		"sub": "alice",
		"aud": []string{"https://fn-a.ns.svc.cluster.local"},
		"iss": "https://host.example",
		"exp": time.Now().Add(time.Hour).Unix(),
		"iat": time.Now().Unix(),
		"act": act,
	})
}

func TestExchangeSubjectToken_NestsTheActorChain(t *testing.T) {
	cs := newGrantTestKey(t)
	e := newTokenExchangeExchanger(t, cs, "kid-1", "https://host.example")

	// A's FAT -> a token for B (act: A) -> a token for C (act: B for A).
	toB, err := e.ExchangeSubjectToken(mintFATFor(t, cs, "alice", nil), permitAll("https://fn-b.ns.svc.cluster.local"))
	require.NoError(t, err)
	toC, err := e.ExchangeSubjectToken(toB.AccessToken, permitAll("https://fn-c.ns.svc.cluster.local"))
	require.NoError(t, err)

	act, _ := parseClaims(t, toC.AccessToken, cs)["act"].(map[string]any)
	require.NotNil(t, act, "the token for C names its actor")
	assert.Equal(t, "https://fn-b.ns.svc.cluster.local", act["sub"], "B is the current actor")
	prior, _ := act["act"].(map[string]any)
	require.NotNil(t, prior, "A is kept, nested beneath B")
	assert.Equal(t, "https://fn-a.ns.svc.cluster.local", prior["sub"])
	assert.NotContains(t, prior, "act", "A acted for nobody")
}

func TestExchangeSubjectToken_BoundsTheActorChainDepth(t *testing.T) {
	cs := newGrantTestKey(t)
	e := newTokenExchangeExchanger(t, cs, "kid-1", "https://host.example")
	target := permitAll("https://fn-b.ns.svc.cluster.local")

	t.Run("a chain of the cap is accepted", func(t *testing.T) {
		ts, err := e.ExchangeSubjectToken(fatWithAct(t, cs, actorChain(maxActorChainDepth-1)), target)
		require.NoError(t, err)
		claims := parseClaims(t, ts.AccessToken, cs)
		assert.Equal(t, maxActorChainDepth, actorChainDepth(claims))
		act, _ := claims["act"].(map[string]any)
		assert.Equal(t, "https://fn-a.ns.svc.cluster.local", act["sub"])
		assert.Equal(t, actorChain(maxActorChainDepth-1), act["act"], "the prior chain is kept as it was")
	})

	t.Run("a chain one past the cap is refused as an invalid subject_token", func(t *testing.T) {
		fat := fatWithAct(t, cs, actorChain(maxActorChainDepth))
		_, err := e.VerifySubjectToken(t.Context(), fat)
		require.Error(t, err, "refused before any target is looked up")
		assert.ErrorContains(t, err, "invalid subject_token")
		assert.NotErrorIs(t, err, ErrServerError)

		ts, err := e.ExchangeSubjectToken(fat, target)
		require.Error(t, err)
		assert.Empty(t, ts.AccessToken)
	})

	t.Run("a far deeper chain is refused too", func(t *testing.T) {
		_, err := e.ExchangeSubjectToken(fatWithAct(t, cs, actorChain(50)), target)
		assert.ErrorContains(t, err, "invalid subject_token")
	})
}

// The depth cap is 4 nested act levels; the tests above are written against
// the constant, so pin its value.
func TestMaxActorChainDepthIsFour(t *testing.T) {
	assert.Equal(t, 4, maxActorChainDepth)
}

// A subject_token whose act is not a chain of actor objects did not come
// from this host's mint (only the mint sets act, and no rule or Lookup can):
// it is refused as an invalid subject_token rather than dropped or repaired.
func TestExchangeSubjectToken_RefusesAMalformedActorChain(t *testing.T) {
	cs := newGrantTestKey(t)
	e := newTokenExchangeExchanger(t, cs, "kid-1", "https://host.example")
	target := permitAll("https://fn-b.ns.svc.cluster.local")

	for name, act := range map[string]any{
		"a string":                     "https://fn-x.ns.svc.cluster.local",
		"a list":                       []any{map[string]any{"sub": "https://fn-x.ns.svc.cluster.local"}},
		"null":                         nil,
		"an object with no sub":        map[string]any{"client_id": "x"},
		"an object with an empty sub":  map[string]any{"sub": ""},
		"an object with a numeric sub": map[string]any{"sub": 7},
		"a nested act that is a string": map[string]any{
			"sub": "https://fn-x.ns.svc.cluster.local", "act": "https://fn-y.ns.svc.cluster.local",
		},
		"a nested act with no sub": map[string]any{
			"sub": "https://fn-x.ns.svc.cluster.local", "act": map[string]any{},
		},
	} {
		t.Run(name, func(t *testing.T) {
			ts, err := e.ExchangeSubjectToken(fatWithAct(t, cs, act), target)
			require.Error(t, err)
			assert.ErrorContains(t, err, "invalid subject_token")
			assert.NotErrorIs(t, err, ErrServerError)
			assert.Empty(t, ts.AccessToken)
		})
	}
}

// The token endpoint answers a too-deep chain as it answers any invalid
// subject_token: 400 invalid_request, whatever resource is named.
func TestTokenHandler_TokenExchange_TooDeepActorChainIsInvalidSubjectToken(t *testing.T) {
	o := newTestOAuth2(t)
	form := url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"subject_token":      {fatWithAct(t, o.testKey(t), actorChain(maxActorChainDepth))},
		"subject_token_type": {"urn:ietf:params:oauth:token-type:access_token"},
		"resource":           {"/v1/internal"},
	}
	rec := postToken(t, o, form)
	require.Equal(t, http.StatusBadRequest, rec.Code, "body: %s", rec.Body.String())
	var body map[string]string
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	assert.Equal(t, errCodeInvalidRequest, body["error"])
	assert.Equal(t, "invalid subject_token", body["error_description"])
}
