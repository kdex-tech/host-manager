package host

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kdex-tech/host-manager/internal/host/ico"
	"github.com/kdex-tech/host-manager/internal/keys"
	"github.com/stretchr/testify/require"
	"kdex.dev/crds/render"
)

// readLockHost is renderHost with the auth key set and favicon the
// discovery, JWKS and favicon routes need.
func readLockHost(t *testing.T) *HostHandler {
	t.Helper()
	hh := renderHost(t, nil)
	hh.authConfig.KeyPairs = &keys.KeyPairs{hh.authConfig.ActivePair}
	hh.favicon = ico.NewICO("", render.TemplateData{BrandName: "Kdex"})
	hh.RebuildMux()
	return hh
}

// requireBlocksOnWriteLock serves path while the test holds hh.mu's write
// lock, as SetHost does, and asserts the handler does not finish until the
// lock is released: every host field it reads (hh.reconcileTime and
// hh.authConfig for the caching headers, hh.scheme, hh.favicon,
// hh.authConfig.KeyPairs) is read under hh.mu.RLock (#254). It checks both a
// plain GET and a conditional GET, whose 304 path returns from the caching
// headers before any body is built.
func requireBlocksOnWriteLock(t *testing.T, path string) {
	t.Helper()
	hh := readLockHost(t)
	mux := hh.Mux

	for _, conditional := range []bool{false, true} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if conditional {
			req.Header.Set("If-Modified-Since", time.Now().Add(time.Hour).UTC().Format(http.TimeFormat))
		}
		rr := httptest.NewRecorder()

		hh.mu.Lock()
		done := make(chan struct{})
		go func() {
			defer close(done)
			mux.ServeHTTP(rr, req)
		}()

		select {
		case <-done:
			hh.mu.Unlock()
			t.Fatalf("%s (conditional=%v) finished while hh.mu was write-locked: it reads host state without the read lock", path, conditional)
		case <-time.After(100 * time.Millisecond):
		}
		hh.mu.Unlock()

		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("%s (conditional=%v) did not finish after hh.mu was released", path, conditional)
		}
		require.Contains(t, []int{http.StatusOK, http.StatusNotModified, http.StatusNotFound}, rr.Code, path)
	}
}

func TestReadLock_SchemaGet(t *testing.T) {
	requireBlocksOnWriteLock(t, "/-/schemas/Anything")
}

func TestReadLock_SchemaListGet(t *testing.T) {
	requireBlocksOnWriteLock(t, "/-/schemas")
}

func TestReadLock_OAuthAuthorizationServerDiscovery(t *testing.T) {
	requireBlocksOnWriteLock(t, "/.well-known/oauth-authorization-server")
}

func TestReadLock_OpenIDConfiguration(t *testing.T) {
	requireBlocksOnWriteLock(t, "/.well-known/openid-configuration")
}

func TestReadLock_Favicon(t *testing.T) {
	requireBlocksOnWriteLock(t, "/favicon.ico")
}

func TestReadLock_JWKS(t *testing.T) {
	requireBlocksOnWriteLock(t, "/.well-known/jwks.json")
}
