package host

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/stretchr/testify/require"
)

const wantSnifferDeprecationLink = `<https://github.com/kdex-tech/host-manager/issues/335>; rel="deprecation"`

func requireSnifferDeprecationHeaders(t *testing.T, h http.Header) {
	t.Helper()
	require.Equal(t, "@1797984000", h.Get("Deprecation"), "RFC 9745: a Structured Field Date, 2026-12-23T00:00:00Z")
	require.Equal(t, wantSnifferDeprecationLink, h.Get("Link"))
}

// Every Request Sniffer route announces its deprecation (RFC 9745) and
// links the removal issue (#335).
func TestSnifferDeprecationHeaders_Docs(t *testing.T) {
	hh := snifferHost(t)
	rr := compressGet(t, hh, "/-/sniffer/docs", nil)
	require.Equal(t, http.StatusOK, rr.Code)
	requireSnifferDeprecationHeaders(t, rr.Header())

	again := compressGet(t, hh, "/-/sniffer/docs", map[string]string{"If-None-Match": rr.Header().Get("ETag")})
	require.Equal(t, http.StatusNotModified, again.Code)
	requireSnifferDeprecationHeaders(t, again.Header())
}

func TestSnifferDeprecationHeaders_Inspect(t *testing.T) {
	hh := snifferHost(t)
	path := seedAnalysis(t, hh)
	for _, format := range []string{"", "?format=text", "?format=json"} {
		rr := compressGet(t, hh, path+format, map[string]string{"Accept": "text/html"})
		require.Equal(t, http.StatusOK, rr.Code, format)
		requireSnifferDeprecationHeaders(t, rr.Header())
	}

	missing := compressGet(t, hh, "/-/sniffer/inspect/no-such-id", nil)
	require.Equal(t, http.StatusNotFound, missing.Code)
	requireSnifferDeprecationHeaders(t, missing.Header())
}

// The 404 a caller without functions:create gets where the sniffer would
// have answered names the suppressed sniffer (X-KDex-Sniffer-Suppressed), so
// it is a sniffer response too, and carries the deprecation (#335), for an
// HTML caller (whose error page is re-rendered) and any other.
func TestSnifferDeprecationHeaders_SuppressedNotFound(t *testing.T) {
	notFound := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	for _, accept := range []string{"text/html", ""} {
		t.Run("accept="+accept, func(t *testing.T) {
			hh, ctx := newSnifferTestHandler(t, &snifferGateChecker{allow: false})
			req := httptest.NewRequest(http.MethodGet, "/v2/sniffer", nil)
			if accept != "" {
				req.Header.Set("Accept", accept)
			}
			req = req.WithContext(auth.SetAuthContext(ctx, auth.AuthContext{"sub": "alice"}))
			w := httptest.NewRecorder()

			hh.DesignMiddleware(notFound).ServeHTTP(w, req)

			require.Equal(t, http.StatusNotFound, w.Code)
			require.Equal(t, "functions:create", w.Header().Get("X-KDex-Sniffer-Suppressed"))
			requireSnifferDeprecationHeaders(t, w.Header())
		})
	}
}
