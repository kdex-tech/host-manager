package host

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// kdex-tech/host-manager#261 (a)/(b), #260. Mint and the metadata revoke
// accept only an aud the host issues tokens for -- scheme://domain for every
// routing domain, and every oauth2 resource audience -- and a bounded act
// whose charset excludes ':', so "aud:sub:act" (GenerateJTI) names one key.

const (
	audActDomainA  = "a.example"
	audActDomainB  = "b.example"
	audActBasePath = "/api/v1/files"
	audActUUID     = "3f1c2b9e-8d4a-4c6b-9e2f-1a2b3c4d5e6f"
)

var (
	audActAudA        = "https://" + audActDomainA
	audActAudB        = "https://" + audActDomainB
	audActResource    = audActAudA + audActBasePath
	audActForeignAud  = "https://evil.example"
	audActAct128      = strings.Repeat("a", 128)
	audActAct129      = strings.Repeat("a", 129)
	audActSubAtCap    = strings.Repeat("s", 1024)
	audActSubAboveCap = strings.Repeat("s", 1025)
)

// audActHost is crossSubjectHost with two routing domains and one
// oauth2-protected function, so the host issues tokens for audActAudA,
// audActAudB, audActResource and audActBasePath.
func audActHost(t *testing.T, domains ...string) (*HostHandler, *apitoken.TokenManager) {
	t.Helper()
	if len(domains) == 0 {
		domains = []string{audActDomainA, audActDomainB}
	}
	hh, tm := crossSubjectHost(t)
	hh.scheme = schemeHTTPS
	hh.host = &kdexv1alpha1.KDexHostSpec{Routing: kdexv1alpha1.Routing{Domains: domains}}
	hh.functions = []kdexv1alpha1.KDexFunction{
		newReadyFunctionWithOAuth2(t, audActBasePath, []string{"functions:" + audActBasePath + ":read"}),
	}
	return hh, tm
}

func mintReqAs(t *testing.T, hh *HostHandler, caller string, entitlements []any, mr MintRequest) *httptest.ResponseRecorder {
	t.Helper()
	if mr.TTL == "" {
		mr.TTL = "1h"
	}
	body, err := json.Marshal(mr)
	if err != nil {
		t.Fatal(err)
	}
	req := callerCtx(httptest.NewRequest(http.MethodPost, "/-/apitokens/mint", bytes.NewBuffer(body)), caller, entitlements)
	rr := httptest.NewRecorder()
	hh.apitokenMintHandler(rr, req)
	return rr
}

// refusalReason returns the machine-readable reason of a 400 body.
func refusalReason(t *testing.T, rr *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Reason string `json:"reason"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("400 body is not JSON with a reason: %q (%v)", rr.Body.String(), err)
	}
	return body.Reason
}

func expectStatus(t *testing.T, rr *httptest.ResponseRecorder, want int) {
	t.Helper()
	if rr.Code != want {
		t.Fatalf("status = %d, want %d (body %q)", rr.Code, want, rr.Body.String())
	}
}

func expectRefused(t *testing.T, rr *httptest.ResponseRecorder, reason string) {
	t.Helper()
	expectStatus(t, rr, http.StatusBadRequest)
	if got := refusalReason(t, rr); got != reason {
		t.Fatalf("reason = %q, want %q", got, reason)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
}

// mintAcceptedRows is the matrix every mint accepts. The revoke tests drive the
// same rows, so a revoke is never refused for an aud or act mint accepted.
var mintAcceptedRows = map[string]MintRequest{
	"first routing domain":         {Audience: audActAudA, Action: "key-1"},
	"second routing domain":        {Audience: audActAudB, Action: "key-1"},
	"resource audience":            {Audience: audActResource, Action: "key-1"},
	"resource audience (basePath)": {Audience: audActBasePath, Action: "key-1"},
	"act of 128 bytes":             {Audience: audActAudA, Action: audActAct128},
	"UUID act":                     {Audience: audActAudA, Action: audActUUID},
	"resource-PAT act":             {Audience: audActResource, Action: auth.ResourcePATAction},
	"act with dot and underscore":  {Audience: audActAudA, Action: "ci_key.v2"},
}

// mintRefusedRows is the matrix every mint refuses, with its reason.
var mintRefusedRows = map[string]struct {
	req    MintRequest
	reason string
}{
	"foreign aud":                  {MintRequest{Audience: audActForeignAud, Action: "key-1"}, "invalid_aud"},
	"bare aud":                     {MintRequest{Audience: "aud", Action: "key-1"}, "invalid_aud"},
	"routing domain, wrong scheme": {MintRequest{Audience: "http://" + audActDomainA, Action: "key-1"}, "invalid_aud"},
	"aud with a path on a domain":  {MintRequest{Audience: audActAudA + "/x", Action: "key-1"}, "invalid_aud"},
	"act with ':'":                 {MintRequest{Audience: audActAudA, Action: "y:ACT"}, "invalid_act"},
	"act of 129 bytes":             {MintRequest{Audience: audActAudA, Action: audActAct129}, "invalid_act"},
	"empty act":                    {MintRequest{Audience: audActAudA, Action: ""}, "invalid_act"},
	"act with a space":             {MintRequest{Audience: audActAudA, Action: "a b"}, "invalid_act"},
	"act with a slash":             {MintRequest{Audience: audActAudA, Action: "a/b"}, "invalid_act"},
	"act with non-ASCII":           {MintRequest{Audience: audActAudA, Action: "clé"}, "invalid_act"},
}

func TestApitokenMint_AcceptsAnAudienceTheHostIssuesAndABoundedAct(t *testing.T) {
	for name, mr := range mintAcceptedRows {
		t.Run(name, func(t *testing.T) {
			hh, tm := audActHost(t)
			mr.Sub = "alice"
			rr := mintReqAs(t, hh, "alice", selfServiceGrant, mr)
			expectStatus(t, rr, http.StatusOK)
			var resp MintResponse
			if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			if _, err := tm.ValidateToken(t.Context(), resp.Token, mr.Audience); err != nil {
				t.Fatalf("minted token does not validate for %q: %v", mr.Audience, err)
			}
		})
	}
}

func TestApitokenMint_RefusesAnAudienceOrActOutsideTheRule(t *testing.T) {
	for name, tc := range mintRefusedRows {
		t.Run(name, func(t *testing.T) {
			hh, _ := audActHost(t)
			tc.req.Sub = "alice"
			expectRefused(t, mintReqAs(t, hh, "alice", selfServiceGrant, tc.req), tc.reason)
		})
	}
}

// Minting for another subject (impersonate) takes the same check.
func TestApitokenMint_ImpersonationTakesTheSameCheck(t *testing.T) {
	hh, _ := audActHost(t)
	expectRefused(t, mintReqAs(t, hh, "root", []any{"apitokens::all"},
		MintRequest{Audience: audActForeignAud, Sub: "bob", Action: "key-1"}), "invalid_aud")
	expectRefused(t, mintReqAs(t, hh, "root", []any{"apitokens::all"},
		MintRequest{Audience: audActAudB, Sub: "bob", Action: "y:ACT"}), "invalid_act")
	expectStatus(t, mintReqAs(t, hh, "root", []any{"apitokens::all"},
		MintRequest{Audience: audActAudB, Sub: "bob", Action: "key-1"}), http.StatusOK)
}

func TestApitokenMint_SubLengthCap(t *testing.T) {
	hh, _ := audActHost(t)
	expectStatus(t, mintReqAs(t, hh, audActSubAtCap, selfServiceGrant,
		MintRequest{Audience: audActAudA, Sub: audActSubAtCap, Action: "key-1"}), http.StatusOK)
	expectRefused(t, mintReqAs(t, hh, audActSubAboveCap, selfServiceGrant,
		MintRequest{Audience: audActAudA, Sub: audActSubAboveCap, Action: "key-1"}), "invalid_sub")
}

// The allowlist follows the host: a domain or function the host no longer
// serves is no longer an audience it mints for.
func TestApitokenMint_AudienceSetFollowsTheHost(t *testing.T) {
	hh, _ := audActHost(t, audActDomainA)
	expectRefused(t, mintReqAs(t, hh, "alice", selfServiceGrant,
		MintRequest{Audience: audActAudB, Sub: "alice", Action: "key-1"}), "invalid_aud")

	hh.functions = nil
	expectRefused(t, mintReqAs(t, hh, "alice", selfServiceGrant,
		MintRequest{Audience: audActResource, Sub: "alice", Action: "key-1"}), "invalid_aud")
}

// The internal resource-PAT mint (MintResourcePAT) does not go through the
// HTTP check, so its fixed act is proved against the rule here: a resource
// PAT stays revocable by metadata.
func TestResourcePATActionPassesTheActRule(t *testing.T) {
	if !validAPITokenAction(auth.ResourcePATAction) {
		t.Fatalf("act %q of a resource PAT fails the act rule", auth.ResourcePATAction)
	}
}
