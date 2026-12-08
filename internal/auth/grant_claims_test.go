package auth

import (
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Q11 (DRY-5): the live overlay, clearGrants and the signer's identity mint
// agree on the grant claim families, which sign.GrantClaims lists once.
func TestGrantClaims_OneListEverywhere(t *testing.T) {
	families := sign.GrantClaims()
	require.ElementsMatch(t, []string{"roles", "entitlements"}, families)

	cleared := AuthContext{"sub": "alice"}
	clearGrants(cleared)
	overlaid := AuthContext{"sub": "alice"}
	projected := jwt.MapClaims{}
	for _, claim := range families {
		overlaid[claim] = []string{"frozen"}
		projected[claim] = []string{"live"}
	}
	overlayScopedClaims(overlaid, projected, allGrants)

	cfg, _ := buildGrantTestConfig(t)
	signing := jwt.MapClaims{"sub": "alice"}
	for _, claim := range families {
		signing[claim] = []string{"granted"}
	}
	tok, err := cfg.Signer.SignIdentity(signing, families)
	require.NoError(t, err)
	signed := claimsOf(t, tok)

	for _, claim := range families {
		assert.Equal(t, []string{}, cleared[claim], "clearGrants empties %s", claim)
		assert.Equal(t, []string{"live"}, overlaid[claim], "the overlay replaces %s", claim)
		assert.NotContains(t, signed, claim, "an identity token never carries %s", claim)
	}
}
