package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The quad's perf P1 (#261, #250): the token endpoint's resource-PAT
// pre-check reads the revocation store on the request context bounded by
// apitoken.RevocationStoreTimeout (5 s). A store that hangs past it answers
// 503, Retry-After: 1, error revocation_store_timeout, before the grant is
// redeemed.

// hangingRevocations is a revocation store that, once armed, hangs every
// Get until the caller's context ends.
type hangingRevocations struct {
	cache.Cache
	armed atomic.Bool
}

func (c *hangingRevocations) Get(ctx context.Context, key string) (string, bool, bool, error) {
	if c.armed.Load() {
		<-ctx.Done()
		return "", false, false, ctx.Err()
	}
	return c.Cache.Get(ctx, key)
}

// tokenStoreTimeout is apitoken.RevocationStoreTimeout, the 5 s the quad
// ruled.
const tokenStoreTimeout = 5 * time.Second

func TestTokenEndpoint_AHungRevocationStoreTimesOutBeforeRedemption(t *testing.T) {
	hung := &hangingRevocations{}
	e := newCapTokenEndpointOn(t, func(c cache.Cache) cache.Cache { hung.Cache = c; return hung })
	token := e.refreshToken(t, "valid-client")
	hung.armed.Store(true)

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- e.post(refreshForm(token, capTestResource)) }()
	var w *httptest.ResponseRecorder
	select {
	case w = <-done:
	case <-time.After(2*tokenStoreTimeout + time.Second):
		t.Fatalf("the token endpoint still waits on a hung revocation store after %s", 2*tokenStoreTimeout+time.Second)
	}

	require.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
	assert.Equal(t, "revocation_store_timeout", oauthBody(t, w)["error"])
	assert.Equal(t, "1", w.Header().Get("Retry-After"))
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))

	// The grant was not spent: with the store back, it redeems.
	hung.armed.Store(false)
	w = e.post(refreshForm(token, ""))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
}
