package host

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
)

// kdex-tech/host-manager#261, the T2c ruling: only self-service revocations
// count toward a subject's cap, on the mint and on the self-service revoke.
// A revoke-any is still recorded in the victim's set, but an admin's
// revocations can never push the victim to 429.

// An admin revokes 300 of alice's keys through the handler: alice can still
// mint, and her own self-service revoke still succeeds.
func TestApitokenRevoke_RevokeAnyDoesNotPushTheVictimToTheCap(t *testing.T) {
	hh, _ := audActHost(t)
	for i := range 300 {
		expectStatus(t, revokeAs(t, hh, "root", revokeAnyGrant,
			RevokeRequest{Audience: audActAudA, Sub: "alice", Action: fmt.Sprintf("key-%d", i)}), http.StatusOK)
	}

	expectStatus(t, mintReqAs(t, hh, "alice", selfServiceGrant,
		MintRequest{Audience: audActAudA, Sub: "alice", Action: "fresh"}), http.StatusOK)
	expectStatus(t, revokeAs(t, hh, "alice", selfServiceGrant,
		RevokeRequest{Audience: audActAudA, Sub: "alice", Action: "fresh"}), http.StatusOK)
}

// alice's own 256 self-service revokes do reach the cap: the mint and the
// 257th self-service revoke get 429.
func TestApitokenRevoke_SelfServiceRevocationsReachTheCap(t *testing.T) {
	hh, _ := audActHost(t)
	for i := range apitoken.RevocationCap {
		expectStatus(t, revokeAs(t, hh, "alice", selfServiceGrant,
			RevokeRequest{Audience: audActAudA, Sub: "alice", Action: fmt.Sprintf("key-%d", i)}), http.StatusOK)
	}

	expectRevocationLimit(t, mintReqAs(t, hh, "alice", selfServiceGrant,
		MintRequest{Audience: audActAudA, Sub: "alice", Action: "next"}))
	expectRevocationLimit(t, revokeAs(t, hh, "alice", selfServiceGrant,
		RevokeRequest{Audience: audActAudA, Sub: "alice", Action: "over"}))
}

// 200 revoke-any plus 56 self-service revocations: alice can mint.
func TestApitokenMint_MixedRevocationsCountOnlySelf(t *testing.T) {
	hh, _ := audActHost(t)
	for i := range 200 {
		expectStatus(t, revokeAs(t, hh, "root", revokeAnyGrant,
			RevokeRequest{Audience: audActAudA, Sub: "alice", Action: fmt.Sprintf("key-%d", i)}), http.StatusOK)
	}
	for i := 200; i < 256; i++ {
		expectStatus(t, revokeAs(t, hh, "alice", selfServiceGrant,
			RevokeRequest{Audience: audActAudA, Sub: "alice", Action: fmt.Sprintf("key-%d", i)}), http.StatusOK)
	}

	expectStatus(t, mintReqAs(t, hh, "alice", selfServiceGrant,
		MintRequest{Audience: audActAudA, Sub: "alice", Action: "next"}), http.StatusOK)
}
