package host

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kdex-tech/host-manager/internal/sniffer"
	"github.com/stretchr/testify/require"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// The quad's security S2 (#253): every value the API Workbench page
// interpolates into its HTML is HTML-escaped, quotes included, so a request
// path (URL.Path is percent-DECODED) cannot break out of the title
// attribute or open a script element.
func TestSnifferInspect_EscapesEveryInterpolation(t *testing.T) {
	hh := snifferHost(t)
	orig := httptest.NewRequest(http.MethodGet, `/x%22%20onmouseover=%22alert(1)%22%3E%3Cscript%3Ealert(2)%3C/script%3E`, nil)
	require.Contains(t, orig.URL.Path, `"`, "the decoded path holds a quote")
	orig.Method = `GET"><b>`
	id := hh.analysisCache.Store(&sniffer.AnalysisResult{
		OriginalRequest: orig,
		Function:        &kdexv1alpha1.KDexFunction{},
		Lints:           []string{`a "quoted" <i>lint</i>`},
	})

	rr := compressGet(t, hh, "/-/sniffer/inspect/"+id, map[string]string{"Accept": "text/html"})
	require.Equal(t, http.StatusOK, rr.Code)
	body := rr.Body.String()

	for _, raw := range []string{`<script>`, `" onmouseover="`, `GET"`, `<b>`, `<i>lint`, `"quoted"`} {
		require.NotContains(t, body, raw, "an unescaped interpolation")
	}
	for _, escaped := range []string{
		`&lt;script&gt;alert(2)&lt;/script&gt;`,
		`&#34; onmouseover=&#34;alert(1)&#34;`,
		`GET&#34;&gt;&lt;b&gt;`,
		`a &#34;quoted&#34; &lt;i&gt;lint&lt;/i&gt;`,
	} {
		require.True(t, strings.Contains(body, escaped), "want %q in the page", escaped)
	}
}
