package sign

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
)

// droppedClaims lists each claim once, though kdex-crds' ReservedClaimTargets
// now holds the host's markers too (v0.14.268), and still holds every
// reserved claim and every marker. The list is logged with each reserved
// target warning, so a duplicate shows there.
func TestDroppedClaims_EachOnce(t *testing.T) {
	seen := map[string]int{}
	for _, c := range droppedClaims {
		seen[c]++
	}
	for c, n := range seen {
		assert.Equal(t, 1, n, "%q is listed %d times", c, n)
	}
	for _, c := range slices.Concat(reservedClaims, hostMarkerClaims) {
		assert.Contains(t, droppedClaims, c)
	}
}
