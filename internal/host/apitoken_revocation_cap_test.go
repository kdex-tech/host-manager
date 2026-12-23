package host

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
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

	// Past the per-key entries' skew margin (#250), so the revoke-all
	// supersedes them all.
	time.Sleep(2*time.Second + 50*time.Millisecond)
	expectStatus(t, revokeAs(t, hh, "alice", selfServiceGrant, RevokeRequest{All: true, Sub: "alice"}), http.StatusOK)
	tm.WaitForCompactions() // the revoke-all answers before it compacts (#261)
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

// The OpenAPI document of mint and revoke names the 429 and its reason, and
// all says it compacts.
func TestApitokenOpenAPI_DocumentsTheRevocationCap(t *testing.T) {
	hh, _ := audActHost(t)
	paths := map[string]ko.PathInfo{}
	hh.apitokensHandler(http.NewServeMux(), paths)

	for _, path := range []string{"/-/apitokens/mint", "/-/apitokens/revoke"} {
		t.Run(path, func(t *testing.T) {
			op := paths[path].API.Paths[path].Post
			if op == nil {
				t.Fatalf("%s is not registered", path)
			}
			resp := op.Responses.Status(http.StatusTooManyRequests)
			if resp == nil || resp.Value == nil {
				t.Fatal("no 429 documented")
			}
			if d := *resp.Value.Description; !strings.Contains(d, fmt.Sprint(apitoken.RevocationCap)) || !strings.Contains(d, "Retry-After") {
				t.Fatalf("429 description = %q, want the cap and the absent Retry-After", d)
			}
			reason := resp.Value.Content.Get("application/json").Schema.Value.Properties["reason"].Value
			if len(reason.Enum) != 1 || reason.Enum[0] != "revocation_limit" {
				t.Fatalf("429 reason enum = %v, want [revocation_limit]", reason.Enum)
			}
		})
	}

	all := paths["/-/apitokens/revoke"].API.Paths["/-/apitokens/revoke"].Post.RequestBody.Value.
		Content.Get("application/json").Schema.Value.Properties[revokeAllField].Value.Description
	if !strings.Contains(all, "compacts") {
		t.Fatalf("all's description = %q, want it to say it compacts the per-key revocations", all)
	}
}
