package host

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	"github.com/kdex-tech/host-manager/internal/cache"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
)

// kdex-tech/host-manager#261 (T2b review M5/M6): a revoke whose counter
// update loses every one of its retries to concurrent revokes of the same
// subject is a retryable 503 revocation_contended with Retry-After: 1, not
// a 500.

// contendedCache makes every counter Update of a subject lose its race:
// before each one, a rival replica on the same store revokes another key
// of the subject with a later expiry than any before it, so the expiry
// the Update guessed is stale on every attempt.
type contendedCache struct {
	cache.Cache
	rival *apitoken.TokenManager
	sub   string
	n     atomic.Int32
}

func (c *contendedCache) Update(ctx context.Context, key string, fn cache.UpdateFunc, opts ...cache.SetOption) (bool, error) {
	if strings.HasPrefix(key, "revcount:") {
		n := c.n.Add(1)
		ttl := 20*365*24*time.Hour + time.Duration(n)*time.Hour
		if err := c.rival.RevokeByMetadata(ctx, audActAudA, c.sub, fmt.Sprintf("rival-%d", n), ttl, apitoken.RevokeAny()); err != nil {
			return false, err
		}
	}
	return c.Cache.Update(ctx, key, fn, opts...)
}

// contendedHost is audActHost whose TokenManager's counter for alice is
// always contended.
func contendedHost(t *testing.T) (*HostHandler, *apitoken.TokenManager) {
	t.Helper()
	hh, _ := audActHost(t)
	cm, err := cache.NewCacheManager("", "host", nil)
	if err != nil {
		t.Fatal(err)
	}
	store := cm.GetCache("revocation", cache.CacheOptions{})
	rival, err := apitoken.NewTokenManager("issuer", apitoken.GenerateDevmodeKeyPair(), store)
	if err != nil {
		t.Fatal(err)
	}
	tm, err := apitoken.NewTokenManager("issuer", apitoken.GenerateDevmodeKeyPair(), &contendedCache{Cache: store, rival: rival, sub: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	hh.authConfig.TokenManager = tm
	return hh, tm
}

func expectRevocationContended(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	expectStatus(t, rr, http.StatusServiceUnavailable)
	if got := refusalReason(t, rr); got != "revocation_contended" {
		t.Fatalf("reason = %q, want revocation_contended", got)
	}
	if ct := rr.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	if ra := rr.Header().Get("Retry-After"); ra != "1" {
		t.Fatalf("Retry-After = %q, want 1", ra)
	}
}

func TestApitokenRevoke_ContendedCounterIs503(t *testing.T) {
	t.Run("self-service metadata", func(t *testing.T) {
		hh, _ := contendedHost(t)
		expectRevocationContended(t, revokeAs(t, hh, "alice", selfServiceGrant,
			RevokeRequest{Audience: audActAudA, Sub: "alice", Action: "laptop"}))
	})
	t.Run("self-service token", func(t *testing.T) {
		hh, tm := contendedHost(t)
		token, err := tm.MintStatelessKey(audActAudA, "alice", "User", "laptop", "", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		expectRevocationContended(t, revokeAs(t, hh, "alice", selfServiceGrant, RevokeRequest{Token: token}))
	})
	t.Run("revoke-any metadata", func(t *testing.T) {
		hh, _ := contendedHost(t)
		expectRevocationContended(t, revokeAs(t, hh, "ops", []any{"apitokens:alice:revoke-any"},
			RevokeRequest{Audience: audActAudA, Sub: "alice", Action: "laptop"}))
	})
}

func TestApitokenOpenAPI_DocumentsTheRevocationContended503(t *testing.T) {
	hh, _ := audActHost(t)
	paths := map[string]ko.PathInfo{}
	hh.apitokensHandler(http.NewServeMux(), paths)
	path := "/-/apitokens/revoke"

	resp := paths[path].API.Paths[path].Post.Responses.Status(http.StatusServiceUnavailable)
	if resp == nil || resp.Value == nil {
		t.Fatal("no 503 documented")
	}
	if d := *resp.Value.Description; !strings.Contains(d, "Retry-After") || !strings.Contains(d, "revocation_contended") {
		t.Fatalf("503 description = %q, want Retry-After and revocation_contended", d)
	}
	content := resp.Value.Content.Get("application/json")
	if content == nil {
		t.Fatal("503 documents no JSON body")
	}
	reason := content.Schema.Value.Properties["reason"].Value
	if len(reason.Enum) != 2 || reason.Enum[0] != "revocation_contended" || reason.Enum[1] != "revocation_store_timeout" {
		t.Fatalf("503 reason enum = %v, want [revocation_contended revocation_store_timeout]", reason.Enum)
	}
	if d := *resp.Value.Description; !strings.Contains(d, "revocation_store_timeout") {
		t.Fatalf("503 description = %q, want revocation_store_timeout", d)
	}
}
