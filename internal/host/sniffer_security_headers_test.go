package host

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kdex-tech/host-manager/internal/sniffer"
	"github.com/stretchr/testify/require"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// snifferHost is securityHost with the Request Sniffer wired, so the
// /-/sniffer/* routes are registered.
func snifferHost(t *testing.T) *HostHandler {
	t.Helper()
	hh := securityHost(t, nil)
	hh.sniffer = &sniffer.RequestSniffer{ReconcileTime: time.Now()}
	hh.RebuildMux()
	return hh
}

// seedAnalysis stores one sniffer result and returns its inspect path.
func seedAnalysis(t *testing.T, hh *HostHandler) string {
	t.Helper()
	orig := httptest.NewRequest(http.MethodGet, "/v2/things", nil)
	id := hh.analysisCache.Store(&sniffer.AnalysisResult{
		OriginalRequest: orig,
		Function:        &kdexv1alpha1.KDexFunction{},
	})
	return "/-/sniffer/inspect/" + id
}

// The API Workbench page is host HTML: it carries the page security headers
// every host render does (#253).
func TestSecurityHeaders_SnifferInspectHTML(t *testing.T) {
	hh := snifferHost(t)
	rr := compressGet(t, hh, seedAnalysis(t, hh), map[string]string{"Accept": "text/html"})
	require.Equal(t, http.StatusOK, rr.Code)
	require.Contains(t, rr.Header().Get("Content-Type"), "text/html")
	requirePageSecurityHeaders(t, rr.Header(), testHSTS)
}

// The sniffer docs page carries them too, on the 200 and on the 304 (#253).
func TestSecurityHeaders_SnifferDocs(t *testing.T) {
	hh := snifferHost(t)
	rr := compressGet(t, hh, "/-/sniffer/docs", nil)
	require.Equal(t, http.StatusOK, rr.Code)
	require.Contains(t, rr.Header().Get("Content-Type"), "text/html")
	requirePageSecurityHeaders(t, rr.Header(), testHSTS)

	again := compressGet(t, hh, "/-/sniffer/docs", map[string]string{"If-None-Match": rr.Header().Get("ETag")})
	require.Equal(t, http.StatusNotModified, again.Code)
	requirePageSecurityHeaders(t, again.Header(), testHSTS)
}
