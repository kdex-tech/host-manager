package host

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// kdex-tech/host-manager#261 (c): a self-service revoke over the subject's
// revocation cap is refused with 429 revocation_limit, in the JSON shape of
// the metadata refusals, and with no Retry-After: the cap frees up only when
// entries expire or a revoke-all compacts them, not on a retry.

// fillSubjectRevocations revokes n distinct keys of sub on tm directly.
func fillSubjectRevocations(t *testing.T, tm *apitoken.TokenManager, sub string, n int) {
	t.Helper()
	for i := range n {
		if err := tm.RevokeByMetadata(t.Context(), audActAudA, sub, fmt.Sprintf("key-%d", i), 0); err != nil {
			t.Fatalf("revocation %d: %v", i+1, err)
		}
	}
}

func expectRevocationLimit(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	expectStatus(t, rr, http.StatusTooManyRequests)
	if got := refusalReason(t, rr); got != "revocation_limit" {
		t.Fatalf("reason = %q, want revocation_limit", got)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	if ra := rr.Header().Get("Retry-After"); ra != "" {
		t.Fatalf("Retry-After = %q, want none: a retry does not free the cap", ra)
	}
}

func TestApitokenRevoke_SelfServiceMetadataOverTheCapIs429(t *testing.T) {
	hh, tm := audActHost(t)
	fillSubjectRevocations(t, tm, "alice", apitoken.RevocationCap)

	expectRevocationLimit(t, revokeAs(t, hh, "alice", selfServiceGrant,
		RevokeRequest{Audience: audActAudA, Sub: "alice", Action: "over"}))
	expectStatus(t, revokeAs(t, hh, "alice", selfServiceGrant,
		RevokeRequest{Audience: audActAudA, Sub: "alice", Action: "key-0"}), http.StatusOK)
}

func TestApitokenRevoke_SelfServiceTokenOverTheCapIs429(t *testing.T) {
	hh, tm := audActHost(t)
	over, err := tm.MintStatelessKey(audActAudA, "alice", kdexv1alpha1.SubjectKindUser, "over", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	fillSubjectRevocations(t, tm, "alice", apitoken.RevocationCap)

	expectRevocationLimit(t, revokeAs(t, hh, "alice", selfServiceGrant, RevokeRequest{Token: over}))
}

func TestApitokenRevoke_RevokeAnyIsNotCapped(t *testing.T) {
	hh, tm := audActHost(t)
	token, err := tm.MintStatelessKey(audActAudA, "alice", kdexv1alpha1.SubjectKindUser, "by-token", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	fillSubjectRevocations(t, tm, "alice", apitoken.RevocationCap)

	expectStatus(t, revokeAs(t, hh, "root", revokeAnyGrant,
		RevokeRequest{Audience: audActAudA, Sub: "alice", Action: "by-metadata"}), http.StatusOK)
	expectStatus(t, revokeAs(t, hh, "root", revokeAnyGrant, RevokeRequest{Token: token}), http.StatusOK)
	if _, err := tm.ValidateToken(t.Context(), token, audActAudA); err == nil {
		t.Fatal("the revoke-any token revoke did not take effect")
	}
}

// all writes the one subject-wide key, which the cap does not count.
func TestApitokenRevoke_AllIsNotCapped(t *testing.T) {
	hh, tm := audActHost(t)
	fillSubjectRevocations(t, tm, "alice", apitoken.RevocationCap)

	expectStatus(t, revokeAs(t, hh, "alice", selfServiceGrant, RevokeRequest{All: true, Sub: "alice"}), http.StatusOK)
}

// A revoke-all compacts the per-key revocations it supersedes, so the
// subject's cap is free again.
func TestApitokenRevoke_AllFreesTheCap(t *testing.T) {
	hh, tm := audActHost(t)
	fillSubjectRevocations(t, tm, "alice", apitoken.RevocationCap)
	over := RevokeRequest{Audience: audActAudA, Sub: "alice", Action: "over"}
	expectRevocationLimit(t, revokeAs(t, hh, "alice", selfServiceGrant, over))

	expectStatus(t, revokeAs(t, hh, "alice", selfServiceGrant, RevokeRequest{All: true, Sub: "alice"}), http.StatusOK)
	expectStatus(t, revokeAs(t, hh, "alice", selfServiceGrant, over), http.StatusOK)
}

// Mint refuses a subject AT the cap, self-service and impersonated alike.
func TestApitokenMint_SubjectAtTheRevocationCapIs429(t *testing.T) {
	for name, caller := range map[string]struct {
		sub          string
		entitlements []any
	}{
		"self-service": {"alice", selfServiceGrant},
		"impersonate":  {"ops", []any{"apitokens::impersonate"}},
	} {
		t.Run(name, func(t *testing.T) {
			hh, tm := audActHost(t)
			fillSubjectRevocations(t, tm, "alice", apitoken.RevocationCap-1)
			expectStatus(t, mintReqAs(t, hh, caller.sub, caller.entitlements,
				MintRequest{Audience: audActAudA, Sub: "alice", Action: "below"}), http.StatusOK)

			fillSubjectRevocations(t, tm, "alice", apitoken.RevocationCap)
			expectRevocationLimit(t, mintReqAs(t, hh, caller.sub, caller.entitlements,
				MintRequest{Audience: audActAudA, Sub: "alice", Action: "at"}))
		})
	}
}
