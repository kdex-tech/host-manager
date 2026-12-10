package host

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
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

func tagHeld(grant string) []string {
	return []string{"functions:/api/v1/vector_stores:read", grant}
}

// A contextual held grant must be canonically encoded (entitlements 0.7.0
// ValidateEntitlement), and matching compares bytes. So a contextual
// placeholder binds the canonical encoding of the decoded value, never the
// decoded value itself (#277).
func TestGate_ContextualPlaceholder_BindsCanonicalEncoding(t *testing.T) {
	h, reached := binderFixture(t, contextualTagFn())

	cases := []struct {
		name string
		path string
		held string
		want int
	}{
		{"non-ASCII tag matches its canonical grant",
			"/api/v1/vector_stores/vs1/tags/caf%C3%A9", "vector_stores:vs1@tags:caf%C3%A9:read", http.StatusOK},
		{"a decoded (non-canonical) grant no longer matches",
			"/api/v1/vector_stores/vs1/tags/caf%C3%A9", "vector_stores:vs1@tags:café:read", http.StatusForbidden},
		{"the SPEC tag vis:members is servable",
			"/api/v1/vector_stores/vs1/tags/vis%3Amembers", "vector_stores:vs1@tags:vis%3Amembers:read", http.StatusOK},
		{"another tag is still denied",
			"/api/v1/vector_stores/vs1/tags/vis%3Amembers", "vector_stores:vs1@tags:other:read", http.StatusForbidden},
		{"the same tag in another store is denied",
			"/api/v1/vector_stores/vs2/tags/vis%3Amembers", "vector_stores:vs1@tags:vis%3Amembers:read", http.StatusForbidden},
		{"a context name is encoded too",
			"/api/v1/vector_stores/st%C3%B8re/tags/t1", "vector_stores:st%C3%B8re@tags:t1:read", http.StatusOK},
		{"a context name with ':' is servable",
			"/api/v1/vector_stores/a%3Ab/tags/t1", "vector_stores:a%3Ab@tags:t1:read", http.StatusOK},
		{"a literal '*' tag is the name %2A, not a wildcard",
			"/api/v1/vector_stores/vs1/tags/*", "vector_stores:vs1@tags:t1:read", http.StatusForbidden},
		{"a literal '*' tag matches its canonical grant",
			"/api/v1/vector_stores/vs1/tags/*", "vector_stores:vs1@tags:%2A:read", http.StatusOK},
		{"an already-encoded value is encoded again, as the backend decodes it once",
			"/api/v1/vector_stores/vs1/tags/caf%25C3%25A9", "vector_stores:vs1@tags:caf%C3%A9:read", http.StatusForbidden},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			*reached = false
			code := requestAs(t, h, "GET", tc.path, tagHeld(tc.held), nil)
			assert.Equal(t, tc.want, code)
			assert.Equal(t, tc.want == http.StatusOK, *reached)
		})
	}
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

// Regression pin: a placeholder used only in 3-segment requirements binds
// exactly as before #277 -- the decoded value, byte for byte.
func TestGate_ThreeSegmentPlaceholder_StillBindsDecoded(t *testing.T) {
	fn := gateFn("fn-files", "/api/v1/files", "/api/v1/files/{name}", `{
		"operationId": "getFile",
		"security": [{"bearer": ["functions:/api/v1/files:read", "files:{name}:read"]}]
	}`)
	h, reached := binderFixture(t, fn)
	held := func(g string) []string { return []string{"functions:/api/v1/files:read", g} }

	assert.Equal(t, http.StatusOK, requestAs(t, h, "GET", "/api/v1/files/caf%C3%A9", held("files:café:read"), nil),
		"the decoded value binds")
	assert.True(t, *reached)

	*reached = false
	assert.Equal(t, http.StatusForbidden, requestAs(t, h, "GET", "/api/v1/files/caf%C3%A9", held("files:caf%C3%A9:read"), nil),
		"the encoded value does not bind on a 3-segment requirement")
	assert.False(t, *reached)

	assert.Equal(t, http.StatusBadRequest, requestAs(t, h, "GET", "/api/v1/files/a%3Ab", held("files::all"), nil),
		"a decoded ':' is still an invalid bound value")
	assert.False(t, *reached)
}

// R1: a key used by both a contextual and a 3-segment requirement on one
// operation binds the encoded value in both. The 3-segment requirement then
// fails closed for a name with reserved characters: its decoded grant no
// longer matches. Deny, never widen.
func TestGate_KeyInBothForms_TakesEncodedValue(t *testing.T) {
	fn := gateFn("fn-mixed", "/api/v1/vector_stores", "/api/v1/vector_stores/{vs}/tags/{tag}", `{
		"operationId": "getTagMixed",
		"security": [{"bearer": [
			"functions:/api/v1/vector_stores:read",
			"vector_stores:{vs}:read",
			"vector_stores:{vs}@tags:{tag}:read"
		]}]
	}`)
	h, reached := binderFixture(t, fn)
	held := func(gs ...string) []string { return append([]string{"functions:/api/v1/vector_stores:read"}, gs...) }

	assert.Equal(t, http.StatusOK, requestAs(t, h, "GET", "/api/v1/vector_stores/vs1/tags/t1",
		held("vector_stores:vs1:read", "vector_stores:vs1@tags:t1:read"), nil), "a plain name is unaffected")
	assert.True(t, *reached)

	*reached = false
	assert.Equal(t, http.StatusOK, requestAs(t, h, "GET", "/api/v1/vector_stores/st%C3%B8re/tags/t1",
		held("vector_stores:st%C3%B8re:read", "vector_stores:st%C3%B8re@tags:t1:read"), nil),
		"the shared key binds the encoded value in the 3-segment requirement too")
	assert.True(t, *reached)

	*reached = false
	assert.Equal(t, http.StatusForbidden, requestAs(t, h, "GET", "/api/v1/vector_stores/st%C3%B8re/tags/t1",
		held("vector_stores:støre:read", "vector_stores:st%C3%B8re@tags:t1:read"), nil),
		"the decoded 3-segment grant fails closed for the shared key")
	assert.False(t, *reached)
}

// Every source that can feed a contextual placeholder binds canonically:
// a header (never percent-decoded) and a query parameter (decoded once).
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
	held := func(g string) []string { return []string{"functions:/api/v1/search:read", g} }

	cases := []struct {
		name    string
		target  string
		headers map[string]string
		held    string
		want    int
	}{
		{"query tag with ':'", "/api/v1/search?tag=vis%3Amembers", map[string]string{"X-Store": "vs1"},
			"vector_stores:vs1@tags:vis%3Amembers:read", http.StatusOK},
		{"query tag, wrong grant", "/api/v1/search?tag=vis%3Amembers", map[string]string{"X-Store": "vs1"},
			"vector_stores:vs1@tags:other:read", http.StatusForbidden},
		{"query tag non-ASCII", "/api/v1/search?tag=caf%C3%A9", map[string]string{"X-Store": "vs1"},
			"vector_stores:vs1@tags:caf%C3%A9:read", http.StatusOK},
		{"header tag with ':'", "/api/v1/search", map[string]string{"X-Store": "vs1", "X-Tag": "vis:members"},
			"vector_stores:vs1@tags:vis%3Amembers:read", http.StatusOK},
		{"header tag is not percent-decoded", "/api/v1/search", map[string]string{"X-Store": "vs1", "X-Tag": "vis%3Amembers"},
			"vector_stores:vs1@tags:vis%3Amembers:read", http.StatusForbidden},
		{"header context name with ':'", "/api/v1/search?tag=t1", map[string]string{"X-Store": "a:b"},
			"vector_stores:a%3Ab@tags:t1:read", http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			*reached = false
			code := requestAs(t, h, "GET", tc.target, held(tc.held), tc.headers)
			assert.Equal(t, tc.want, code)
			assert.Equal(t, tc.want == http.StatusOK, *reached)
		})
	}
}
