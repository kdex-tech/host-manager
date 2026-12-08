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
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"kdex.dev/crds/api/v1alpha1"
)

// RoleBindingClaim may not name a grant or a mint-owned claim: binding on
// `roles` would replay the session's resolved roles into every token of an
// auth-code refresh lineage, and a reserved claim is the mint's, not the
// IdP's. "sub" is the default and stays valid. See kdex-tech/host-manager#311.
func TestApplyOIDC_RejectsGrantOrReservedRoleBindingClaim(t *testing.T) {
	build := func(claim string) error {
		cb := newTestConfigBuilder(t).WithOIDCClientConfigLoader(func() (*OIDCClientConfig, error) {
			return &OIDCClientConfig{ClientID: "bar", ClientSecret: "foo"}, nil
		})
		_, err := cb.Build(&v1alpha1.Auth{OIDCProvider: &v1alpha1.OIDCProvider{
			OIDCProviderURL:  "https://accounts.google.com",
			RoleBindingClaim: claim,
		}})
		return err
	}

	rejected := append([]string{"roles", "entitlements"}, sign.ReservedClaims()...)
	for _, claim := range rejected {
		if claim == "sub" {
			continue
		}
		err := build(claim)
		if assert.Error(t, err, "roleBindingClaim %q must be refused", claim) {
			assert.Contains(t, err.Error(), claim)
		}
	}
	for _, claim := range []string{"", "sub", "email", "upn", "preferred_username"} {
		assert.NoError(t, build(claim), "roleBindingClaim %q is valid", claim)
	}
}

// Belt and braces for a Config not built through applyOIDC: the auth-code
// mint never carries a grant claim forward, even when RoleBindingClaim names
// it, so the session's login-time roles/entitlements are not replayed.
func TestAuthCode_GrantBindingClaim_NotCarried(t *testing.T) {
	for _, claim := range []string{"roles", "entitlements"} {
		t.Run(claim, func(t *testing.T) {
			ex := newAuthCodeRBCExchanger(t, "auth-code-grant-binding-test", time.Hour, bindOn(claim))
			assert.Nil(t, ex.authCodeIdentityClaims(jwt.MapClaims{claim: []any{"stale"}}))

			ts, err := ex.RedeemAuthorizationCode(context.Background(), rbcAuthCode(t, ex, jwt.MapClaims{
				"roles":        []any{"stale-role"},
				"entitlements": []any{"pages:stale:read"},
			}), rbcClientID, rbcRedirectURI, "")
			require.NoError(t, err)
			rotateAndAssert(t, ex, ts, []string{"redemption", "refresh"}, func(t *testing.T, step string, ts TokenSet) {
				assert.NotContains(t, liveRoles(t, ex, ts.AccessToken), "stale-role", step)
				assert.NotContains(t, liveEntitlements(t, ex, ts.AccessToken), "pages:stale:read", step)
			})
		})
	}
}
