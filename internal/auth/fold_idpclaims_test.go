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
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/dmapper"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// replayIDPClaims copies a snapshot into the signing context minus the
// mint's own claims, and touches nothing else; a nil snapshot is a no-op.
func TestReplayIDPClaims(t *testing.T) {
	ctx := jwt.MapClaims{"sub": "alice", ClaimSubjectKind: "User"}
	replayIDPClaims(ctx, jwt.MapClaims{
		"sub": "mallory", "idp": "local", "scope": "admin", ClaimSubjectKind: "Client",
		"email": rbcEmail, "roles": []any{"idp-role"},
	})
	assert.Equal(t, jwt.MapClaims{
		"sub": "alice", ClaimSubjectKind: "User", "email": rbcEmail, "roles": []any{"idp-role"},
	}, ctx)

	before := jwt.MapClaims{"sub": "alice"}
	replayIDPClaims(before, nil)
	assert.Equal(t, jwt.MapClaims{"sub": "alice"}, before)
}

// mergeGrants unions whatever roles/entitlements the context already holds
// (the IdP's, in either decoded shape) with the host-resolved ones, and
// touches no other claim.
func TestMergeGrants(t *testing.T) {
	ctx := jwt.MapClaims{"sub": "alice", "email": rbcEmail, "roles": []any{"idp-role"}}
	mergeGrants(ctx, []string{"host-role"}, []string{"pages:read"})
	assert.Equal(t, jwt.MapClaims{
		"sub": "alice", "email": rbcEmail,
		"roles":        []string{"idp-role", "host-role"},
		"entitlements": []string{"pages:read"},
	}, ctx)

	ctx = jwt.MapClaims{"entitlements": []string{"idp:ent"}}
	mergeGrants(ctx, nil, []string{"host:ent"})
	assert.Equal(t, []string{"idp:ent", "host:ent"}, ctx["entitlements"])
	assert.Nil(t, ctx["roles"])
}

// The /-/authorize handler narrows the session snapshot at ISSUE time with
// the same rule redemption applies (authCodeIdentityClaims), so the code
// never stores the session's roles, entitlements or mapper output. Redemption
// still narrows, for codes issued before this. See kdex-tech/host-manager#311.
func TestAuthorize_NarrowsIDPClaimsAtIssue(t *testing.T) {
	f := newOIDCRBCFixture(t, "rbc-authorize-narrow-test", []dmapper.MappingRule{{
		SourceExpression: `"mapped"`,
		TargetPropPath:   "nickname",
	}})
	login := f.login(t)
	// The session as /-/authorize sees it: the token's claims plus the grants
	// the host resolves live (#313).
	session := liveGrants(t, f.ex, login.AccessToken)
	require.Contains(t, session, "roles", "precondition: the session carries host grants")
	require.Contains(t, session, "nickname", "precondition: the session token carries mapper output")

	code := f.authorize(t, login.AccessToken, "openid roles email profile")
	raw, err := f.ex.open(sealPurposeAuthCode, code)
	require.NoError(t, err)
	var claims AuthorizationCodeClaims
	require.NoError(t, json.Unmarshal(raw, &claims))

	allowed := append(sign.IdentityClaims(), f.cfg.OIDC.RoleBindingClaim)
	require.NotEmpty(t, claims.IDPClaims)
	for claim := range claims.IDPClaims {
		assert.Contains(t, allowed, claim, "the code stores only identity claims and the binding claim")
	}
	assert.NotContains(t, claims.IDPClaims, "nickname", "a ClaimMappings target is not stored")
	assert.Equal(t, f.ex.authCodeIdentityClaims(jwt.MapClaims(session)), claims.IDPClaims,
		"issue and redemption narrow by the same rule")
}

// A ClaimMappings rule that reads `email` sees it on an auth-code mint even
// when the client was not granted the email scope: scope confinement governs
// the standard claim families a token CARRIES, not the mapper's inputs or a
// custom output. That is the OIDC login's behaviour too (same rule, same
// host-admin trust), so both emit the rule's output while only the scoped
// token carries `email` itself. Pinned so a change is deliberate. See
// kdex-tech/host-manager#311 (SEC-1).
func TestAuthCode_ClaimMappingReadsEmailWithoutEmailScope(t *testing.T) {
	f := newOIDCRBCFixture(t, "rbc-mapper-email-scope-test", []dmapper.MappingRule{{
		SourceExpression: `has(self.email) ? self.email : "absent"`,
		TargetPropPath:   "contact",
	}})
	login := f.login(t)
	code := f.authorize(t, login.AccessToken, "openid roles")
	redeemed, err := f.ex.RedeemAuthorizationCode(context.Background(), code, rbcClientID, rbcRedirectURI, "")
	require.NoError(t, err)

	loginClaims := unverifiedClaims(t, login.AccessToken)
	codeClaims := unverifiedClaims(t, redeemed.AccessToken)
	assert.Equal(t, rbcEmail, loginClaims["contact"], "the OIDC login's rule reads email")
	assert.Equal(t, loginClaims["contact"], codeClaims["contact"],
		"the auth-code mint's rule reads email the same way, without the email scope")
	assert.NotContains(t, codeClaims, "email", "scope confinement still strips the email claim itself")
}
