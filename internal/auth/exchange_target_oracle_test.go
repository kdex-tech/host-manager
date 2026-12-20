/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package auth

import (
	"bytes"
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// postTokenContext is postToken with ctx as the request's context.
func postTokenContext(t *testing.T, ctx context.Context, o *OAuth2, form url.Values) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/-/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	o.OAuth2TokenHandler(rec, req)
	return rec
}

// mintTestFATWith is mintTestFAT carrying extra claims, signed directly so a
// host marker the signer's projection would drop rides along.
func mintTestFATWith(t *testing.T, o *OAuth2, subject, actorAud string, extra map[string]any) string {
	t.Helper()
	claims := jwt.MapClaims{
		"sub": subject,
		"aud": actorAud,
		"iss": texIssuer,
		"iat": time.Now().Unix(),
		"exp": time.Now().Add(time.Hour).Unix(),
	}
	maps.Copy(claims, extra)
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	tok.Header["kid"] = texKeyID
	fat, err := tok.SignedString(o.AuthExchanger.config.ActivePair.Private)
	require.NoError(t, err)
	return fat
}

// An anonymous caller with a junk subject_token learns nothing about which
// functions exist: the subject_token is checked before the resource is
// looked up, so a known and an unknown resource get the same status and
// body. #332 quad G4.
func TestTokenExchange_AJunkTokenGetsTheSameAnswerForAKnownAndAnUnknownResource(t *testing.T) {
	o := newTestOAuth2(t)
	for _, junk := range []string{"junk", mintTestFAT(t, newTestOAuth2(t), "alice", "https://fn-a.ns.svc.cluster.local")} {
		post := func(resource string) (int, string) {
			rec := postToken(t, o, url.Values{
				"grant_type":    {GRANT_TYPE_TOKEN_EXCHANGE},
				"subject_token": {junk},
				"resource":      {resource},
			})
			return rec.Code, rec.Body.String()
		}
		knownCode, knownBody := post("/v1/internal")
		unknownCode, unknownBody := post("/v1/nope")
		assert.Equal(t, http.StatusBadRequest, knownCode, knownBody)
		assert.Equal(t, knownCode, unknownCode)
		assert.Equal(t, knownBody, unknownBody)
	}
}

// A valid subject_token naming a resource this host does not know keeps its
// answer: invalid_target.
func TestTokenExchange_AValidTokenNamingAnUnknownResourceIsAnInvalidTarget(t *testing.T) {
	o := newTestOAuth2(t)
	rec := postToken(t, o, url.Values{
		"grant_type":    {GRANT_TYPE_TOKEN_EXCHANGE},
		"subject_token": {mintTestFAT(t, o, "alice", "https://fn-a.ns.svc.cluster.local")},
		"resource":      {"/v1/nope"},
	})
	assert.Equal(t, http.StatusBadRequest, rec.Code)
	assert.Contains(t, rec.Body.String(), `"invalid_target"`)
	assert.Contains(t, rec.Body.String(), unknownResourceDescription)
}

// A refused exchange is logged at V(1) with its subject and resource, as a
// client_credentials refusal is, so an operator can see who was refused
// what; the caller's answer does not say. #332 quad G4.
func TestTokenExchange_RefusalsAreLoggedWithTheSubjectAndResource(t *testing.T) {
	o := newTestOAuth2(t)
	o.ExchangeTargets["/v1/denied"] = ExchangeTarget{
		Audience: "https://fn-denied.ns.svc.cluster.local",
		Permits:  func([]string) (bool, error) { return false, nil },
	}
	internal := permitAll("https://fn-hidden.ns.svc.cluster.local")
	internal.Internal = true
	o.ExchangeTargets["/v1/hidden"] = internal
	var logs bytes.Buffer
	ctx := logf.IntoContext(t.Context(), funcr.New(func(prefix, args string) {
		logs.WriteString(args + "\n")
	}, funcr.Options{Verbosity: 1}))

	attenuated := mintTestFATWith(t, o, "alice", "https://fn-a.ns.svc.cluster.local", map[string]any{ClaimAttenuated: true})
	for _, tc := range []struct {
		name, token, resource string
	}{
		{"grant refusal", mintTestFAT(t, o, "alice", "https://fn-a.ns.svc.cluster.local"), "/v1/denied"},
		{"attenuated subject_token", attenuated, "/v1/internal"},
		{"unknown target", mintTestFAT(t, o, "alice", "https://fn-a.ns.svc.cluster.local"), "/v1/nope"},
		{"internal target", mintTestFAT(t, o, "alice", "https://fn-a.ns.svc.cluster.local"), "/v1/hidden"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs.Reset()
			rec := postTokenContext(t, ctx, o, url.Values{
				"grant_type":    {GRANT_TYPE_TOKEN_EXCHANGE},
				"subject_token": {tc.token},
				"resource":      {tc.resource},
			})
			require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())
			assert.Contains(t, logs.String(), `"subject"="alice"`)
			assert.Contains(t, logs.String(), `"resource"="`+tc.resource+`"`)
			assert.Contains(t, logs.String(), `"grant_type"="`+GRANT_TYPE_TOKEN_EXCHANGE+`"`)
		})
	}
}
