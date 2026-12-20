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
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mintTestFATIssuedAt signs a FAT for subject, addressed to actorAud, issued
// at iat, with o's fixture key and issuer. sign.Signer stamps iat itself, so
// the claims are signed directly.
func mintTestFATIssuedAt(t *testing.T, o *OAuth2, subject, actorAud string, iat time.Time) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"sub": subject,
		"aud": actorAud,
		"iss": texIssuer,
		"iat": iat.Unix(),
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	tok.Header["kid"] = texKeyID
	fat, err := tok.SignedString(o.AuthExchanger.config.ActivePair.Private)
	require.NoError(t, err)
	return fat
}

// A FAT issued before its subject was revoked on the host (/-/apitokens/revoke
// with all) cannot be exchanged: the exchange would mint a fresh credential
// past the cutoff, as an authorization code or an API key from that session
// would (#257). It is refused as an invalid subject_token. A FAT issued after
// the revocation (a re-signup) still exchanges. #332.
func TestTokenExchange_AFATFromBeforeTheSubjectWasRevokedIsRefused(t *testing.T) {
	o := newTestOAuth2(t)
	tm := revocationTokenManager(t, texIssuer)
	o.AuthExchanger.config.TokenManager = tm
	stale := mintTestFATIssuedAt(t, o, "alice", "https://fn-a.ns.svc.cluster.local", time.Now().Add(-time.Minute))
	require.NoError(t, tm.RevokeSubject(context.Background(), "alice", 0))
	fresh := mintTestFATIssuedAt(t, o, "alice", "https://fn-a.ns.svc.cluster.local", time.Now().Add(2*time.Second))

	exchange := func(fat string) (int, map[string]any) {
		rec := postToken(t, o, url.Values{
			"grant_type":    {GRANT_TYPE_TOKEN_EXCHANGE},
			"subject_token": {fat},
			"resource":      {"/v1/internal"},
		})
		var body map[string]any
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body), rec.Body.String())
		return rec.Code, body
	}

	code, body := exchange(stale)
	assert.Equal(t, http.StatusBadRequest, code)
	assert.Equal(t, errCodeInvalidRequest, body["error"])
	assert.Equal(t, "invalid subject_token", body["error_description"])
	assert.Empty(t, body["access_token"])

	code, body = exchange(fresh)
	assert.Equal(t, http.StatusOK, code, body)
	assert.NotEmpty(t, body["access_token"])
}
