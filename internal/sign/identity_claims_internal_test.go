package sign

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
)

// Every claim Project copies from the signing context that is neither the
// mint's nor a grant is an identity claim, so the authorization-code mint
// (which carries IdentityClaims forward) cannot silently miss one added to
// the projection later. See kdex-tech/host-manager#311.
func TestProjectedIdentityClaimsAreIdentityClaims(t *testing.T) {
	for _, claim := range projectedClaims {
		if slices.Contains(reservedClaims, claim) || slices.Contains(hostMarkerClaims, claim) || claim == "roles" || claim == "entitlements" {
			continue
		}
		assert.Contains(t, IdentityClaims(), claim, "%q is projected but not an identity claim", claim)
	}
}
