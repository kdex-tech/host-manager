package sign_test

import (
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// IdentityClaims is the set the authorization-code mint carries forward from
// a session token (kdex-tech/host-manager#311), so it must be exactly the
// non-reserved claims Project copies from a signing context under the
// identity scopes, and none of the mint's own: a reserved claim, roles or
// entitlements there would be replayed into every token of a refresh lineage.
func TestIdentityClaims_AreTheProjectedIdentityClaims(t *testing.T) {
	s := testSigner(t)
	for _, claim := range sign.IdentityClaims() {
		assert.NotContains(t, sign.ReservedClaims(), claim, "an identity claim is never reserved")
		assert.NotContains(t, []string{"roles", "entitlements"}, claim, "grants are the host's, not identity")

		projected, err := s.Project(jwt.MapClaims{"sub": "alice", claim: "v"})
		require.NoError(t, err)
		assert.Equal(t, "v", projected[claim], "Project carries the identity claim %q", claim)
	}
	assert.Subset(t, sign.IdentityClaims(), []string{"email", "email_verified", "name", "preferred_username"})
}
