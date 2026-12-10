package host

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-logr/logr/funcr"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// gateFn builds a one-route KDexFunction for the binder gate tests: a GET on
// pattern with the given operation body (security and any binding).
func gateFn(name, basePath, pattern, op string) *kdexv1alpha1.KDexFunction {
	return &kdexv1alpha1.KDexFunction{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "default"},
		Spec: kdexv1alpha1.KDexFunctionSpec{
			HostRef: corev1.LocalObjectReference{Name: "h"},
			API: kdexv1alpha1.API{
				BasePath: basePath,
				Paths: map[string]kdexv1alpha1.PathItem{
					pattern: {Get: &runtime.RawExtension{Raw: []byte(op)}},
				},
			},
		},
	}
}

// contextualTagFn declares the #277 requirement vector_stores:{vs}@tags:{tag}:read,
// both placeholders bound by path identity.
func contextualTagFn() *kdexv1alpha1.KDexFunction {
	return gateFn("fn-tags", "/api/v1/vector_stores", "/api/v1/vector_stores/{vs}/tags/{tag}", `{
		"operationId": "getTag",
		"security": [{"bearer": [
			"functions:/api/v1/vector_stores:read",
			"vector_stores:{vs}@tags:{tag}:read"
		]}]
	}`)
}

// heldWith is a held set carrying a function's identity scope plus grants.
func heldWith(fnScope string, grants ...string) []string {
	return append([]string{fnScope}, grants...)
}

func tagHeld(grants ...string) []string {
	return heldWith("functions:/api/v1/vector_stores:read", grants...)
}

// gateCase is one request through a binder fixture and the status it gets;
// the backend is reached exactly when the status is 200.
type gateCase struct {
	name    string
	target  string
	headers map[string]string
	held    []string
	want    int
}

func runGateCases(t *testing.T, h http.Handler, reached *bool, cases []gateCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			*reached = false
			code := requestAs(t, h, "GET", tc.target, tc.held, tc.headers)
			assert.Equal(t, tc.want, code)
			assert.Equal(t, tc.want == http.StatusOK, *reached)
		})
	}
}

// A contextual held grant must be canonically encoded (entitlements 0.7.0
// ValidateEntitlement), and matching compares bytes. So a contextual
// placeholder binds the canonical encoding of the decoded value, never the
// decoded value itself (#277).
func TestGate_ContextualPlaceholder_BindsCanonicalEncoding(t *testing.T) {
	h, reached := binderFixture(t, contextualTagFn())
	runGateCases(t, h, reached, []gateCase{
		{name: "non-ASCII tag matches its canonical grant",
			target: "/api/v1/vector_stores/vs1/tags/caf%C3%A9", held: tagHeld("vector_stores:vs1@tags:caf%C3%A9:read"), want: http.StatusOK},
		{name: "a decoded (non-canonical) grant no longer matches",
			target: "/api/v1/vector_stores/vs1/tags/caf%C3%A9", held: tagHeld("vector_stores:vs1@tags:café:read"), want: http.StatusForbidden},
		{name: "the SPEC tag vis:members is servable",
			target: "/api/v1/vector_stores/vs1/tags/vis%3Amembers", held: tagHeld("vector_stores:vs1@tags:vis%3Amembers:read"), want: http.StatusOK},
		{name: "another tag is still denied",
			target: "/api/v1/vector_stores/vs1/tags/vis%3Amembers", held: tagHeld("vector_stores:vs1@tags:other:read"), want: http.StatusForbidden},
		{name: "the same tag in another store is denied",
			target: "/api/v1/vector_stores/vs2/tags/vis%3Amembers", held: tagHeld("vector_stores:vs1@tags:vis%3Amembers:read"), want: http.StatusForbidden},
		{name: "a context name is encoded too",
			target: "/api/v1/vector_stores/st%C3%B8re/tags/t1", held: tagHeld("vector_stores:st%C3%B8re@tags:t1:read"), want: http.StatusOK},
		{name: "a context name with ':' is servable",
			target: "/api/v1/vector_stores/a%3Ab/tags/t1", held: tagHeld("vector_stores:a%3Ab@tags:t1:read"), want: http.StatusOK},
		{name: "a percent-encoded '*' is the name *, refused like a raw one",
			target: "/api/v1/vector_stores/vs1/tags/%2A", held: tagHeld("vector_stores:vs1@tags:%2A:read"), want: http.StatusBadRequest},
		{name: "an already-encoded value is encoded again, as the backend decodes it once",
			target: "/api/v1/vector_stores/vs1/tags/caf%25C3%25A9", held: tagHeld("vector_stores:vs1@tags:caf%C3%A9:read"), want: http.StatusForbidden},
	})
}

// A contextual value with no canonical encoding (not well-formed UTF-8) can
// name no grant. It fails closed, as a client error: the caller sent it, so a
// 500 would let anyone drive error-logged 5xx with one bad byte.
func TestGate_ContextualPlaceholder_UnencodableValueIs400(t *testing.T) {
	h, reached := binderFixture(t, contextualTagFn())
	for _, held := range [][]string{nil, tagHeld("vector_stores:*@tags:*:read"), tagHeld("vector_stores::all")} {
		code := requestAs(t, h, "GET", "/api/v1/vector_stores/vs1/tags/%FF", held, nil)
		assert.Equal(t, http.StatusBadRequest, code, "held=%v", held)
		assert.False(t, *reached)
	}
}

// A raw value of exactly "*" in a contextual slot is refused (400) before it
// is encoded, whatever the caller holds: encoded it would bind the name %2A
// and pass a wildcard holder, while the backend receives a literal "*" it may
// read as "all" (#277 quad, sec F2). It answers as the unencodable value does.
func TestGate_ContextualPlaceholder_RawStarIs400(t *testing.T) {
	h, reached := binderFixture(t, contextualTagFn())
	for _, held := range [][]string{
		nil,
		tagHeld("vector_stores:*@tags:*:read"),
		tagHeld("vector_stores:vs1@tags:%2A:read"),
		tagHeld("vector_stores:%2A@tags:t1:read"),
	} {
		for _, path := range []string{
			"/api/v1/vector_stores/vs1/tags/*",
			"/api/v1/vector_stores/*/tags/t1",
		} {
			*reached = false
			assert.Equal(t, http.StatusBadRequest, requestAs(t, h, "GET", path, held, nil), "%s held=%v", path, held)
			assert.False(t, *reached)
		}
	}
}

// Regression pin: a placeholder used only in 3-segment requirements binds
// exactly as before #277 -- the decoded value, byte for byte -- and a raw "*"
// there is still the library's invalid bound value, a 400.
func TestGate_ThreeSegmentPlaceholder_StillBindsDecoded(t *testing.T) {
	fn := gateFn("fn-files", "/api/v1/files", "/api/v1/files/{name}", `{
		"operationId": "getFile",
		"security": [{"bearer": ["functions:/api/v1/files:read", "files:{name}:read"]}]
	}`)
	h, reached := binderFixture(t, fn)
	held := func(g string) []string { return heldWith("functions:/api/v1/files:read", g) }

	runGateCases(t, h, reached, []gateCase{
		{name: "the decoded value binds",
			target: "/api/v1/files/caf%C3%A9", held: held("files:café:read"), want: http.StatusOK},
		{name: "the encoded value does not bind on a 3-segment requirement",
			target: "/api/v1/files/caf%C3%A9", held: held("files:caf%C3%A9:read"), want: http.StatusForbidden},
		{name: "a decoded ':' is still an invalid bound value",
			target: "/api/v1/files/a%3Ab", held: held("files::all"), want: http.StatusBadRequest},
		{name: "a raw '*' is still an invalid bound value",
			target: "/api/v1/files/*", held: held("files::all"), want: http.StatusBadRequest},
		{name: "a percent-encoded '*' is too",
			target: "/api/v1/files/%2A", held: held("files::all"), want: http.StatusBadRequest},
	})
}

// A key used by both a contextual and a 3-segment requirement on one
// operation would need two bindings (decoded for the 3-segment one, encoded
// for the contextual one); one binding for both lets a plain grant whose
// literal name looks like an encoding admit a different name (#277 quad, sec
// F1). The route is refused at build time, as a malformed
// x-entitlement-binding is: nothing binds, so every request is a CR fault.
func TestGate_KeyInBothForms_IsRejectedAtBuild(t *testing.T) {
	fn := gateFn("fn-mixed", "/api/v1/vector_stores", "/api/v1/vector_stores/{vs}/tags/{tag}", `{
		"operationId": "getTagMixed",
		"security": [{"bearer": [
			"functions:/api/v1/vector_stores:read",
			"vector_stores:{vs}:read",
			"vector_stores:{vs}@tags:{tag}:read"
		]}]
	}`)
	h, reached := binderFixture(t, fn)
	runGateCases(t, h, reached, []gateCase{
		{name: "a plain name",
			target: "/api/v1/vector_stores/vs1/tags/t1",
			held:   tagHeld("vector_stores:vs1:read", "vector_stores:vs1@tags:t1:read"), want: http.StatusInternalServerError},
		{name: "the encoding collision",
			target: "/api/v1/vector_stores/a%20b/tags/t1",
			held:   tagHeld("vector_stores:a%20b:read", "vector_stores:a%20b@tags:t1:read"), want: http.StatusInternalServerError},
		{name: "a wildcard holder",
			target: "/api/v1/vector_stores/vs1/tags/t1",
			held:   tagHeld("vector_stores::all", "vector_stores:*@tags:*:all"), want: http.StatusInternalServerError},
	})
}

// The per-request line of a binding fault names its cause -- the function,
// route, keys and the build-time reason -- so a CR author reading request
// logs need not find the one build line. The body stays generic (#314 quad,
// S2).
func TestGate_BindingFault_RequestLogNamesTheCause(t *testing.T) {
	requestLog := func(t *testing.T, fn *kdexv1alpha1.KDexFunction, target string) (int, string, string) {
		t.Helper()
		h, _ := binderFixture(t, fn)
		var lines []string
		log := funcr.New(func(_, args string) { lines = append(lines, args) }, funcr.Options{})
		req := httptest.NewRequest("GET", target, nil)
		ctx := auth.SetAuthContext(req.Context(), auth.AuthContext{"sub": "tester", "entitlements": tagHeld("vector_stores:*@tags:*:all", "vector_stores::all")})
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req.WithContext(logf.IntoContext(ctx, log)))
		return rr.Code, rr.Body.String(), strings.Join(lines, "\n")
	}

	t.Run("a key in both forms", func(t *testing.T) {
		code, body, logged := requestLog(t, gateFn("fn-mixed", "/api/v1/vector_stores", "/api/v1/vector_stores/{vs}/tags/{tag}", `{
			"operationId": "getTagMixed",
			"security": [{"bearer": [
				"functions:/api/v1/vector_stores:read",
				"vector_stores:{vs}:read",
				"vector_stores:{vs}@tags:{tag}:read"
			]}]
		}`), "/api/v1/vector_stores/vs1/tags/t1")
		assert.Equal(t, http.StatusInternalServerError, code)
		assert.Equal(t, http.StatusText(http.StatusInternalServerError)+"\n", body, "the body stays generic")
		for _, want := range []string{`"function"="fn-mixed"`, `"route"="GET /api/v1/vector_stores/{vs}/tags/{tag}"`,
			`"keys"=["vs"]`, `"reason"="placeholder used in both a contextual and a 3-segment requirement`} {
			assert.Contains(t, logged, want)
		}
	})

	t.Run("a malformed x-entitlement-binding", func(t *testing.T) {
		code, _, logged := requestLog(t, gateFn("fn-bad-binding", "/api/v1/vector_stores", "/api/v1/vector_stores/{vs}/tags/{tag}", `{
			"operationId": "getTagBadBinding",
			"security": [{"bearer": ["functions:/api/v1/vector_stores:read", "vector_stores:{vs}@tags:{tag}:read"]}],
			"x-entitlement-binding": {"vs": "not a list"}
		}`), "/api/v1/vector_stores/vs1/tags/t1")
		assert.Equal(t, http.StatusInternalServerError, code)
		assert.Contains(t, logged, `"function"="fn-bad-binding"`)
		assert.Contains(t, logged, `"reason"="invalid x-entitlement-binding`)
	})
}

// Across alternatives too: the binding is per operation, not per alternative.
func TestGate_KeyInBothForms_AcrossAlternatives_IsRejectedAtBuild(t *testing.T) {
	fn := gateFn("fn-mixed-alt", "/api/v1/vector_stores", "/api/v1/vector_stores/{vs}/tags/{tag}", `{
		"operationId": "getTagMixedAlt",
		"security": [
			{"bearer": ["functions:/api/v1/vector_stores:read", "vector_stores:{vs}:read"]},
			{"bearer": ["functions:/api/v1/vector_stores:read", "vector_stores:{vs}@tags:{tag}:read"]}
		]
	}`)
	h, reached := binderFixture(t, fn)
	assert.Equal(t, http.StatusInternalServerError, requestAs(t, h, "GET", "/api/v1/vector_stores/vs1/tags/t1",
		tagHeld("vector_stores:vs1:read"), nil))
	assert.False(t, *reached)
}

// Two DIFFERENT keys, one per form, on one operation still work, even when
// they read the same path segment: the 3-segment key binds the decoded value
// and the contextual key the encoded one.
func TestGate_DifferentKeysPerForm_StillWork(t *testing.T) {
	fn := gateFn("fn-split", "/api/v1/vector_stores", "/api/v1/vector_stores/{vs}/tags/{tag}", `{
		"operationId": "getTagSplit",
		"security": [{"bearer": [
			"functions:/api/v1/vector_stores:read",
			"vector_stores:{vs}:read",
			"vector_stores:{store}@tags:{tag}:read"
		]}],
		"x-entitlement-binding": {"store": [{"in": "path", "name": "vs"}]}
	}`)
	h, reached := binderFixture(t, fn)
	runGateCases(t, h, reached, []gateCase{
		{name: "a plain name",
			target: "/api/v1/vector_stores/vs1/tags/t1",
			held:   tagHeld("vector_stores:vs1:read", "vector_stores:vs1@tags:t1:read"), want: http.StatusOK},
		{name: "each key binds its own form",
			target: "/api/v1/vector_stores/st%C3%B8re/tags/t1",
			held:   tagHeld("vector_stores:støre:read", "vector_stores:st%C3%B8re@tags:t1:read"), want: http.StatusOK},
		{name: "an encoded 3-segment grant does not match the decoded value",
			target: "/api/v1/vector_stores/st%C3%B8re/tags/t1",
			held:   tagHeld("vector_stores:st%C3%B8re:read", "vector_stores:st%C3%B8re@tags:t1:read"), want: http.StatusForbidden},
		{name: "another store is denied",
			target: "/api/v1/vector_stores/vs2/tags/t1",
			held:   tagHeld("vector_stores:vs1:read", "vector_stores:vs1@tags:t1:read"), want: http.StatusForbidden},
	})
}

// Every source that can feed a contextual placeholder binds canonically:
// a header (never percent-decoded) and a query parameter (decoded once). A
// raw "*" is refused from every source.
func TestGate_ContextualPlaceholder_HeaderAndQuerySources(t *testing.T) {
	fn := gateFn("fn-search", "/api/v1/search", "/api/v1/search", `{
		"operationId": "searchTag",
		"security": [{"bearer": [
			"functions:/api/v1/search:read",
			"vector_stores:{vs}@tags:{tag}:read"
		]}],
		"x-entitlement-binding": {
			"vs": [{"in": "header", "name": "X-Store"}],
			"tag": [{"in": "header", "name": "X-Tag"}, {"in": "query", "name": "tag"}]
		}
	}`)
	h, reached := binderFixture(t, fn)
	held := func(g string) []string { return heldWith("functions:/api/v1/search:read", g) }
	store := map[string]string{"X-Store": "vs1"}

	runGateCases(t, h, reached, []gateCase{
		{name: "query tag with ':'", target: "/api/v1/search?tag=vis%3Amembers", headers: store,
			held: held("vector_stores:vs1@tags:vis%3Amembers:read"), want: http.StatusOK},
		{name: "query tag, wrong grant", target: "/api/v1/search?tag=vis%3Amembers", headers: store,
			held: held("vector_stores:vs1@tags:other:read"), want: http.StatusForbidden},
		{name: "query tag non-ASCII", target: "/api/v1/search?tag=caf%C3%A9", headers: store,
			held: held("vector_stores:vs1@tags:caf%C3%A9:read"), want: http.StatusOK},
		{name: "header tag with ':'", target: "/api/v1/search", headers: map[string]string{"X-Store": "vs1", "X-Tag": "vis:members"},
			held: held("vector_stores:vs1@tags:vis%3Amembers:read"), want: http.StatusOK},
		{name: "header tag is not percent-decoded", target: "/api/v1/search", headers: map[string]string{"X-Store": "vs1", "X-Tag": "vis%3Amembers"},
			held: held("vector_stores:vs1@tags:vis%3Amembers:read"), want: http.StatusForbidden},
		{name: "header context name with ':'", target: "/api/v1/search?tag=t1", headers: map[string]string{"X-Store": "a:b"},
			held: held("vector_stores:a%3Ab@tags:t1:read"), want: http.StatusOK},
		{name: "query tag raw '*'", target: "/api/v1/search?tag=*", headers: store,
			held: held("vector_stores:*@tags:*:read"), want: http.StatusBadRequest},
		{name: "query tag percent-encoded '*'", target: "/api/v1/search?tag=%2A", headers: store,
			held: held("vector_stores:vs1@tags:%2A:read"), want: http.StatusBadRequest},
		{name: "header tag raw '*'", target: "/api/v1/search", headers: map[string]string{"X-Store": "vs1", "X-Tag": "*"},
			held: held("vector_stores:*@tags:*:read"), want: http.StatusBadRequest},
		{name: "header context name raw '*'", target: "/api/v1/search?tag=t1", headers: map[string]string{"X-Store": "*"},
			held: held("vector_stores:*@tags:*:read"), want: http.StatusBadRequest},
		{name: "header '%2A' is a literal name, not '*'", target: "/api/v1/search?tag=t1", headers: map[string]string{"X-Store": "%2A"},
			held: held("vector_stores:%252A@tags:t1:read"), want: http.StatusOK},
	})
}
