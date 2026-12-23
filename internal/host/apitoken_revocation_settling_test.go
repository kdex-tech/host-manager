package host

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// kdex-tech/host-manager#250: a per-key revocation holds for a 2 s skew
// margin past its time, so a re-mint of the same key inside it is answered
// 503 with a Retry-After and the JSON reason revocation_settling; a retry
// after it succeeds.

// expectRevocationSettling checks the 503 refusal and returns its
// Retry-After, in seconds.
func expectRevocationSettling(t *testing.T, rr *httptest.ResponseRecorder) int {
	t.Helper()
	expectStatus(t, rr, http.StatusServiceUnavailable)
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	if got := refusalReason(t, rr); got != "revocation_settling" {
		t.Fatalf("reason = %q, want revocation_settling", got)
	}
	ra, err := strconv.Atoi(rr.Header().Get("Retry-After"))
	if err != nil || ra < 1 || ra > 2 {
		t.Fatalf("Retry-After = %q, want whole seconds in [1, 2]", rr.Header().Get("Retry-After"))
	}
	return ra
}

func TestApitokenMint_ReMintInsideTheRevocationMarginIs503(t *testing.T) {
	hh, tm := audActHost(t)
	mint := MintRequest{Audience: audActAudA, Sub: "alice", Action: "laptop"}
	expectStatus(t, mintReqAs(t, hh, "alice", selfServiceGrant, mint), http.StatusOK)
	expectStatus(t, revokeAs(t, hh, "alice", selfServiceGrant,
		RevokeRequest{Audience: audActAudA, Sub: "alice", Action: "laptop"}), http.StatusOK)

	retryAfter := expectRevocationSettling(t, mintReqAs(t, hh, "alice", selfServiceGrant, mint))
	expectStatus(t, mintReqAs(t, hh, "alice", selfServiceGrant,
		MintRequest{Audience: audActAudA, Sub: "alice", Action: "phone"}), http.StatusOK)

	// A retry after Retry-After succeeds, and the new token validates.
	time.Sleep(time.Duration(retryAfter)*time.Second + 50*time.Millisecond)
	rr := mintReqAs(t, hh, "alice", selfServiceGrant, mint)
	expectStatus(t, rr, http.StatusOK)
	var resp MintResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if _, err := tm.ValidateToken(t.Context(), resp.Token, audActAudA); err != nil {
		t.Fatalf("the re-minted token does not validate: %v", err)
	}
}

// The impersonated mint takes the same refusal.
func TestApitokenMint_ImpersonatedReMintInsideTheRevocationMarginIs503(t *testing.T) {
	hh, _ := audActHost(t)
	expectStatus(t, revokeAs(t, hh, "root", revokeAnyGrant,
		RevokeRequest{Audience: audActAudA, Sub: "alice", Action: "laptop"}), http.StatusOK)

	expectRevocationSettling(t, mintReqAs(t, hh, "ops", []any{"apitokens::impersonate"},
		MintRequest{Audience: audActAudA, Sub: "alice", Action: "laptop"}))
}
