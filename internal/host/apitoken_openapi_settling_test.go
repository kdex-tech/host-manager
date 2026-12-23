package host

import (
	"net/http"
	"strings"
	"testing"

	ko "github.com/kdex-tech/host-manager/internal/openapi"
)

// The OpenAPI document of mint names the 503 of a re-mint inside a
// revocation's skew margin (#250): a JSON body with the reason
// revocation_settling and a Retry-After. And the 429 of mint and revoke says
// only self-service revocations count toward the cap (#261).
func TestApitokenOpenAPI_DocumentsTheRevocationSettling503(t *testing.T) {
	hh, _ := audActHost(t)
	paths := map[string]ko.PathInfo{}
	hh.apitokensHandler(http.NewServeMux(), paths)
	path := "/-/apitokens/mint"

	resp := paths[path].API.Paths[path].Post.Responses.Status(http.StatusServiceUnavailable)
	if resp == nil || resp.Value == nil {
		t.Fatal("no 503 documented")
	}
	if d := *resp.Value.Description; !strings.Contains(d, "Retry-After") || !strings.Contains(d, "revocation_settling") {
		t.Fatalf("503 description = %q, want Retry-After and revocation_settling", d)
	}
	content := resp.Value.Content.Get("application/json")
	if content == nil {
		t.Fatal("503 documents no JSON body")
	}
	reason := content.Schema.Value.Properties["reason"].Value
	if len(reason.Enum) != 2 || reason.Enum[0] != "revocation_settling" || reason.Enum[1] != "revocation_store_timeout" {
		t.Fatalf("503 reason enum = %v, want [revocation_settling revocation_store_timeout]", reason.Enum)
	}
	if d := *resp.Value.Description; !strings.Contains(d, "revocation_store_timeout") {
		t.Fatalf("503 description = %q, want revocation_store_timeout", d)
	}
}

func TestApitokenOpenAPI_TheCapCountsOnlySelfService(t *testing.T) {
	hh, _ := audActHost(t)
	paths := map[string]ko.PathInfo{}
	hh.apitokensHandler(http.NewServeMux(), paths)

	for _, path := range []string{"/-/apitokens/mint", "/-/apitokens/revoke"} {
		t.Run(path, func(t *testing.T) {
			d := *paths[path].API.Paths[path].Post.Responses.Status(http.StatusTooManyRequests).Value.Description
			if !strings.Contains(d, "self-service") || !strings.Contains(d, "revoke-any") {
				t.Fatalf("429 description = %q, want it to say only self-service revocations count, not revoke-any", d)
			}
		})
	}
}
