package auth

import (
	"context"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// slimGrantProvider grants every subject one role and one entitlement, so a
// token that carries grants is told apart from one that carries none.
type slimGrantProvider struct{}

func (slimGrantProvider) FindInternal(subject, _ string) (jwt.MapClaims, error) {
	return jwt.MapClaims{"sub": subject, "email": subject + "@acme.io",
		"roles": []string{"slim-role"}, "entitlements": []string{"pages:slim:read"}}, nil
}

func (slimGrantProvider) FindInternalRolesAndEntitlements(BindingSubject, *BindingNames) ([]string, []string, error) {
	return []string{"slim-role"}, []string{"pages:slim:read"}, nil
}

// assertNoGrants asserts a minted token carries no roles and no
// entitlements, and still carries its identity.
func assertNoGrants(t *testing.T, token string) jwt.MapClaims {
	t.Helper()
	require.NotEmpty(t, token)
	claims := claimsOf(t, token)
	assert.NotContains(t, claims, "roles", "a host token carries no roles (#313)")
	assert.NotContains(t, claims, "entitlements", "a host token carries no entitlements (#313)")
	assert.NotEmpty(t, claims["sub"])
	assert.NotEmpty(t, claims[ClaimSubjectKind])
	return claims
}

// assertGrants asserts a minted token carries the provider's grants.
func assertGrants(t *testing.T, token string) {
	t.Helper()
	claims := claimsOf(t, token)
	assert.Contains(t, claims["roles"], "slim-role")
	assert.Contains(t, claims["entitlements"], "pages:slim:read")
}

// TestHostAudienceTokens_CarryNoGrants pins #313: every access token whose
// audience is the host, and every id_token, carries identity but neither
// roles nor entitlements, whatever scope was granted. The host resolves the
// grants per request instead.
func TestHostAudienceTokens_CarryNoGrants(t *testing.T) {
	ctx := context.Background()
	_, ex, _, _ := newKindsSiteExchanger(t, slimGrantProvider{})

	t.Run("local login", func(t *testing.T) {
		ts, err := ex.LoginLocal(ctx, "alice", "pw", "openid email roles entitlements", "", AuthMethodLocal)
		require.NoError(t, err)
		claims := assertNoGrants(t, ts.AccessToken)
		assert.Equal(t, "alice@acme.io", claims["email"], "identity claims stay")
		assert.Contains(t, claims["scope"], "entitlements", "the scope stays")
		assertNoGrants(t, ts.IDToken)
	})

	t.Run("oidc login", func(t *testing.T) {
		oex := newKindsOIDCExchanger(t, slimGrantProvider{}, "")
		oidcTokens, err := oex.ExchangeCode(ctx, "alice")
		require.NoError(t, err)
		ts, err := oex.ExchangeToken(ctx, oidcTokens)
		require.NoError(t, err)
		assertNoGrants(t, ts.AccessToken)
	})

	t.Run("auth-code redeem", func(t *testing.T) {
		code, err := ex.CreateAuthorizationCode(ctx, AuthorizationCodeClaims{
			AuthMethod: AuthMethodOAuth2, ClientID: kindsAppClientID, RedirectURI: kindsRedirectURI,
			Subject: "alice", Exp: time.Now().Add(time.Minute).Unix(), Scope: "openid roles entitlements",
		})
		require.NoError(t, err)
		ts, err := ex.RedeemAuthorizationCode(ctx, code, kindsAppClientID, kindsRedirectURI, "")
		require.NoError(t, err)
		assertNoGrants(t, ts.AccessToken)
		assertNoGrants(t, ts.IDToken)
	})

	t.Run("refresh", func(t *testing.T) {
		seedRefreshToken(t, ex, "slim-refresh", RefreshTokenClaims{
			ClientID: kindsAppClientID, Subject: "alice", AuthMethod: AuthMethodLocal,
			Scope:     "openid roles entitlements",
			ExpiresAt: time.Now().Add(time.Hour).Unix(), OriginalIssuedAt: time.Now().Unix(),
		})
		ts, err := ex.RedeemRefreshToken(ctx, "slim-refresh", kindsAppClientID)
		require.NoError(t, err)
		assertNoGrants(t, ts.AccessToken)
		assertNoGrants(t, ts.IDToken)
	})

	for _, scope := range []string{"", "roles entitlements"} {
		t.Run("client_credentials scope="+scope, func(t *testing.T) {
			ts, err := ex.LoginClient(ctx, kindsClientID, "s3cret", scope)
			require.NoError(t, err)
			claims := assertNoGrants(t, ts.AccessToken)
			assert.Equal(t, kindsClientID, claims[ClaimClientID])
		})
	}
}

// TestResourceAudienceTokens_KeepGrants is the other half of #313: a token
// addressed to a resource is verified by that resource, not by the host
// gate, so it keeps the grants it was minted with.
func TestResourceAudienceTokens_KeepGrants(t *testing.T) {
	_, ex, _, cs := newKindsSiteExchanger(t, slimGrantProvider{})

	t.Run("client_credentials with a resource", func(t *testing.T) {
		ts, err := ex.LoginClientResource(context.Background(), kindsClientID, "s3cret", "", permitAll("https://fn-b.example"))
		require.NoError(t, err)
		assertGrants(t, ts.AccessToken)
	})

	t.Run("token exchange", func(t *testing.T) {
		fatSigner, err := sign.NewSigner("https://fn-a.example", time.Hour, "test-iss", &cs, "test-kid", nil)
		require.NoError(t, err)
		fat, err := fatSigner.Sign(jwt.MapClaims{"sub": "alice", ClaimSubjectKind: "User"})
		require.NoError(t, err)
		ts, err := ex.ExchangeSubjectToken(fat, permitAll("https://fn-b.example"))
		require.NoError(t, err)
		assertGrants(t, ts.AccessToken)
	})
}
