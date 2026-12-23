package host

import (
	"net/http"
	"testing"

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
