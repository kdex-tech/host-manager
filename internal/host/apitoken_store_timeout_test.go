package host

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	"github.com/kdex-tech/host-manager/internal/cache"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// The quad's perf P1 (#261, #250): the revoke and mint handlers do their
// revocation-store work under hh.mu.RLock, so it runs on the request
// context bounded by apitoken.RevocationStoreTimeout (5 s). A store that
// hangs past it answers 503, Retry-After: 1, reason
// revocation_store_timeout, in the JSON refusal shape, instead of pinning
// the host's lock for as long as the store hangs.

// blockingCache is a revocation store that, once armed, hangs every Get and
// Update until the caller's context ends, as a Valkey brownout would.
type blockingCache struct {
	cache.Cache
	armed atomic.Bool
}

func (c *blockingCache) block(ctx context.Context) error {
	if !c.armed.Load() {
		return nil
	}
	<-ctx.Done()
	return ctx.Err()
}

func (c *blockingCache) Get(ctx context.Context, key string) (string, bool, bool, error) {
	if err := c.block(ctx); err != nil {
		return "", false, false, err
	}
	return c.Cache.Get(ctx, key)
}

func (c *blockingCache) Update(ctx context.Context, key string, fn cache.UpdateFunc, opts ...cache.SetOption) (bool, error) {
	if err := c.block(ctx); err != nil {
		return false, err
	}
	return c.Cache.Update(ctx, key, fn, opts...)
}

func blockingStoreHost(t *testing.T) (*HostHandler, *apitoken.TokenManager, *blockingCache) {
	t.Helper()
	cm, err := cache.NewCacheManager("", "host", nil)
	if err != nil {
		t.Fatal(err)
	}
	bc := &blockingCache{Cache: cm.GetCache("revocation", cache.CacheOptions{})}
	tm, err := apitoken.NewTokenManager("issuer", apitoken.GenerateDevmodeKeyPair(), bc)
	if err != nil {
		t.Fatal(err)
	}
	return &HostHandler{
		authConfig:  &auth.Config{TokenManager: tm},
		authChecker: auth.NewAuthorizationChecker(nil, logr.Discard()),
		host:        &kdexv1alpha1.KDexHostSpec{Routing: kdexv1alpha1.Routing{Domains: []string{crossSubjectDomain}}},
		scheme:      schemeHTTPS,
	}, tm, bc
}

// withinDeadline runs call and fails the test when it has not answered
// well past the store timeout: the handler is still pinned by the store.
func withinDeadline(t *testing.T, call func() *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- call() }()
	select {
	case rr := <-done:
		return rr
	case <-time.After(2*revocationStoreTimeout + time.Second):
		t.Fatalf("the handler still waits on a hung revocation store after %s", 2*revocationStoreTimeout+time.Second)
		return nil
	}
}

// revocationStoreTimeout is apitoken.RevocationStoreTimeout, the 5 s the
// quad ruled.
const revocationStoreTimeout = 5 * time.Second

func expectRevocationStoreTimeout(t *testing.T, rr *httptest.ResponseRecorder) {
	t.Helper()
	expectStatus(t, rr, http.StatusServiceUnavailable)
	if got := refusalReason(t, rr); got != "revocation_store_timeout" {
		t.Fatalf("reason = %q, want revocation_store_timeout", got)
	}
	if ra := rr.Header().Get("Retry-After"); ra != "1" {
		t.Fatalf("Retry-After = %q, want 1", ra)
	}
}

func TestApitokenRevoke_AHungStoreTimesOut(t *testing.T) {
	for _, form := range []string{"metadata", "token", "all"} {
		t.Run(form, func(t *testing.T) {
			t.Parallel()
			hh, tm, bc := blockingStoreHost(t)
			req := selfRevokeForms(t, tm)[form]
			bc.armed.Store(true)

			expectRevocationStoreTimeout(t, withinDeadline(t, func() *httptest.ResponseRecorder {
				return revokeAs(t, hh, "alice", selfServiceGrant, req)
			}))
		})
	}
}

func TestApitokenMint_AHungStoreTimesOut(t *testing.T) {
	t.Parallel()
	hh, _, bc := blockingStoreHost(t)
	bc.armed.Store(true)

	expectRevocationStoreTimeout(t, withinDeadline(t, func() *httptest.ResponseRecorder {
		return mintAs(t, hh, "alice", selfServiceGrant, "alice")
	}))
}
