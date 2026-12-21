package auth

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A PAT carries everything its subject holds, so only a credential whose
// consent covers every family a PAT carries may mint one (#334, quad S1).
// These pin which real tokens that is.
func TestPATMintWithheldScope_RealTokens(t *testing.T) {
	ctx := context.Background()
	_, ex, _, _ := newKindsSiteExchanger(t, slimGrantProvider{})

	t.Run("a first-party local session gets every family", func(t *testing.T) {
		ts, err := ex.LoginLocal(ctx, "alice", "pw", "", "", AuthMethodLocal)
		require.NoError(t, err)
		withheld, refused := PATMintWithheldScope(AuthContext(claimsOf(t, ts.AccessToken)))
		assert.False(t, refused, "withheld %q", withheld)
	})

	t.Run("a first-party OIDC session gets every family", func(t *testing.T) {
		oex := newKindsOIDCExchanger(t, slimGrantProvider{}, "")
		oidcTokens, err := oex.ExchangeCode(ctx, "alice")
		require.NoError(t, err)
		ts, err := oex.ExchangeToken(ctx, oidcTokens)
		require.NoError(t, err)
		withheld, refused := PATMintWithheldScope(AuthContext(claimsOf(t, ts.AccessToken)))
		assert.False(t, refused, "withheld %q", withheld)
	})

	t.Run("an OAuth client consented openid entitlements", func(t *testing.T) {
		ts, err := ex.LoginLocal(ctx, "alice", "pw", "openid entitlements", kindsAppClientID, AuthMethodOAuth2)
		require.NoError(t, err)
		withheld, refused := PATMintWithheldScope(AuthContext(claimsOf(t, ts.AccessToken)))
		assert.True(t, refused)
		assert.NotEmpty(t, withheld)
	})

	t.Run("a client_credentials token with a narrow scope", func(t *testing.T) {
		ts, err := ex.LoginClient(ctx, kindsClientID, "s3cret", "entitlements")
		require.NoError(t, err)
		_, refused := PATMintWithheldScope(AuthContext(claimsOf(t, ts.AccessToken)))
		assert.False(t, refused, "a client_credentials caller is governed by its own grants")
	})
}

func TestPATMintWithheldScope_Contexts(t *testing.T) {
	for name, tc := range map[string]struct {
		ac       AuthContext
		withheld string
		refused  bool
	}{
		"scope lacking profile":      {AuthContext{"sub": "a", "scope": "roles entitlements email"}, "profile", true},
		"scope lacking entitlements": {AuthContext{"sub": "a", "scope": "roles email profile"}, "entitlements", true},
		"scope with every family":    {AuthContext{"sub": "a", "scope": "roles entitlements email profile"}, "", false},
		"scope as a list":            {AuthContext{"sub": "a", "scope": []any{"roles", "entitlements", "email"}}, "profile", true},
		"a PAT context (scp only)":   {AuthContext{"sub": "a", "scp": "read"}, "", false},
		// A scope-less user host JWT acts with no grants at all
		// (jwtGrantScope), so the mint's own entitlement check refuses it.
		"a scope-less user JWT": {AuthContext{"sub": "a"}, "", false},
		"client_credentials with a scope": {AuthContext{
			"sub": "c", "grant_type": GRANT_TYPE_CLIENT_CREDENTIALS, "scope": "entitlements",
		}, "", false},
	} {
		t.Run(name, func(t *testing.T) {
			withheld, refused := PATMintWithheldScope(tc.ac)
			assert.Equal(t, tc.refused, refused)
			assert.Equal(t, tc.withheld, withheld)
		})
	}
}
