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
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/dmapper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mappingWrites is a Config opt adding a host ClaimMappings rule that writes
// target.
func mappingWrites(target string) func(*Config) {
	return func(cfg *Config) {
		cfg.ClaimMappings = append(cfg.ClaimMappings, dmapper.MappingRule{
			SourceExpression: `"mapped"`,
			TargetPropPath:   target,
		})
	}
}

func bindOn(claim string) func(*Config) {
	return func(cfg *Config) { cfg.OIDC.RoleBindingClaim = claim }
}

// An authorization code's IDPClaims is a snapshot of the SESSION token, which
// the host's ClaimMappings already shaped. A rule that writes the binding
// claim (or, when binding on email, email or email_verified) would let the
// auth-code lineage bind roles on a host-derived value, while the OIDC login
// binds on the raw id_token. So such a claim is never carried: the auth-code
// session falls back to `sub` (an under-grant), and the role-binding logger
// says why at V(1), once per redemption. See kdex-tech/host-manager#311.
func TestAuthCode_MappedBindingClaim_FallsBackToSub(t *testing.T) {
	for _, tc := range []struct {
		name   string
		opts   []func(*Config)
		claims jwt.MapClaims
		named  string
	}{
		{"mapper writes email", []func(*Config){mappingWrites("email")},
			jwt.MapClaims{"email": rbcEmail, "email_verified": true}, "email"},
		{"mapper writes email_verified", []func(*Config){mappingWrites("email_verified")},
			jwt.MapClaims{"email": rbcEmail, "email_verified": true}, "email_verified"},
		{"mapper writes beneath email", []func(*Config){mappingWrites("email.alias")},
			jwt.MapClaims{"email": rbcEmail, "email_verified": true}, "email"},
		{"mapper writes a custom binding claim", []func(*Config){bindOn("upn"), mappingWrites("upn")},
			jwt.MapClaims{"upn": rbcEmail}, "upn"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureRoleBindingLog(t, 1)
			ex := newAuthCodeRBCExchanger(t, "auth-code-mapped-binding-test", time.Hour, tc.opts...)

			ts, err := ex.RedeemAuthorizationCode(context.Background(), rbcAuthCode(t, ex, tc.claims),
				rbcClientID, rbcRedirectURI, "")
			require.NoError(t, err)
			rotateAndAssert(t, ex, ts, []string{"redemption", "refresh"}, func(t *testing.T, step string, ts TokenSet) {
				assert.NotContains(t, accessTokenRoles(t, ts.AccessToken), "acme-admin",
					"a binding claim a ClaimMappings rule writes must not bind roles on the auth-code %s", step)
				assert.Equal(t, rbcOpaqueSub, accessTokenSubject(t, ts.AccessToken), step)
			})

			assert.Contains(t, logs.String(), "the role-binding claim is a claimMappings target")
			assert.Contains(t, logs.String(), `"`+tc.named+`"`, "the log line names the claim")
		})
	}
}

// A ClaimMappings rule that writes some other claim leaves the binding
// alone, and says nothing.
func TestAuthCode_UnrelatedMapping_KeepsBinding(t *testing.T) {
	logs := captureRoleBindingLog(t, 1)
	ex := newAuthCodeRBCExchanger(t, "auth-code-unrelated-mapping-test", 0, mappingWrites("nickname"))

	ts, err := ex.RedeemAuthorizationCode(context.Background(), rbcAuthCode(t, ex, jwt.MapClaims{
		"email": rbcEmail, "email_verified": true,
	}), rbcClientID, rbcRedirectURI, "")
	require.NoError(t, err)
	assert.Contains(t, accessTokenRoles(t, ts.AccessToken), "acme-admin")
	assert.NotContains(t, logs.String(), "claimMappings target")
}

// The real path: an OIDC login on a host whose ClaimMappings rewrites
// `email` binds on the raw id_token and gets the role; the authorization-code
// session issued from that login does not, because its binding claim would be
// the mapper's.
func TestAuthorizeAndRedeem_MappedEmail_DoesNotBind(t *testing.T) {
	f := newOIDCRBCFixture(t, "rbc-mapped-email-test", []dmapper.MappingRule{{
		SourceExpression: `has(self.email) ? self.email : ""`,
		TargetPropPath:   "email",
	}})

	login := f.login(t)
	assert.Contains(t, accessTokenRoles(t, login.AccessToken), "acme-admin",
		"the OIDC login binds on the IdP's own email")

	code := f.authorize(t, login.AccessToken, "openid roles email")
	ts, err := f.ex.RedeemAuthorizationCode(context.Background(), code, rbcClientID, rbcRedirectURI, "")
	require.NoError(t, err)
	assert.NotContains(t, accessTokenRoles(t, ts.AccessToken), "acme-admin",
		"the auth-code session must not bind on a mapper-written email")
	assert.Equal(t, rbcOpaqueSub, accessTokenSubject(t, ts.AccessToken))
}
