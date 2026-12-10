package host

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-logr/logr"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/keys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// binderFixture builds a reverse-proxy handler for fn with a REAL
// AuthorizationChecker, and returns the handler plus a flag reporting whether
// the upstream was reached (i.e. the gate passed).
//
// runProxy (proxy_test.go) cannot exercise the gate: it builds a HostHandler
// with a nil authChecker, so the whole gate block is skipped. This fixture
// therefore supplies a real checker -- the binder's deny path is only
// meaningful against the real entitlements implementation.
func binderFixture(t *testing.T, fn *kdexv1alpha1.KDexFunction) (http.Handler, *bool) {
	t.Helper()
	logf.SetLogger(logr.Discard())

	reached := new(bool)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*reached = true
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)
	fn.Status.URL = upstream.URL
	return binderHost(t).reverseProxyHandler(fn, "https://test-host.example.com"), reached
}

// binderHost is the host a binder fixture builds its function handler on: a
// FAT signer and an auth checker, nothing else.
func binderHost(t *testing.T) *HostHandler {
	t.Helper()
	// keys.KeyPair.Private is a crypto.Signer; P-256 mirrors the existing
	// apitokenBridgeFixture and keygen is instant.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	var signerKey crypto.Signer = priv

	cacheManager, err := cache.NewCacheManager("", "binder-test", nil)
	require.NoError(t, err)

	// No TokenManager and no apiKey/oauth2 scheme on these fixtures, so the
	// PASETO bridge never runs and authExchanger may stay nil.
	return &HostHandler{
		log:          logr.Discard(),
		cacheManager: cacheManager,
		authChecker:  auth.NewAuthorizationChecker(nil, logr.Discard()),
		authConfig: &auth.Config{
			ActivePair: &keys.KeyPair{ActiveKey: true, KeyId: "test-kid", Private: signerKey},
		},
	}
}

// scopedStoreFn is a function whose GET op is path-scoped and declares a
// {vector_store_id} placeholder -- the shape the CR migration will adopt.
func scopedStoreFn() *kdexv1alpha1.KDexFunction {
	return &kdexv1alpha1.KDexFunction{
		ObjectMeta: metav1.ObjectMeta{Name: "fn-stores", Namespace: "default"},
		Spec: kdexv1alpha1.KDexFunctionSpec{
			HostRef: corev1.LocalObjectReference{Name: "h"},
			API: kdexv1alpha1.API{
				BasePath: "/api/v1/vector_stores",
				Paths: map[string]kdexv1alpha1.PathItem{
					"/api/v1/vector_stores/{vector_store_id}": {
						Get: &runtime.RawExtension{Raw: []byte(`{
							"operationId": "getStore",
							"security": [{"bearer": [
								"functions:/api/v1/vector_stores:read",
								"vector_stores:{vector_store_id}:read"
							]}]
						}`)},
					},
				},
			},
		},
	}
}

// requestAs drives one request through the handler carrying `held`
// entitlements.
//
// auth.AuthContext is a jwt.MapClaims (map[string]any) and has no
// SetEntitlements method: entitlements ride under the "entitlements" claim,
// which AuthContext.GetEntitlements reads and GetParsedEntitlements buckets
// under the "bearer" scheme -- matching the fixtures' security blocks.
func requestAs(t *testing.T, h http.Handler, method, path string, held []string, headers map[string]string) int {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	ac := auth.AuthContext{"sub": "tester", "entitlements": held}
	req = req.WithContext(auth.SetAuthContext(req.Context(), ac))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr.Code
}

// The entitlements#4 regression: a caller holding ONE store must not pass a
// {vector_store_id} gate while addressing a DIFFERENT store. Pre-binding, the
// requirement was vector_stores:*:read and any single grant satisfied it.
func TestGate_BindsPathPlaceholder_DeniesOtherStore(t *testing.T) {
	h, reached := binderFixture(t, scopedStoreFn())
	held := []string{"functions:/api/v1/vector_stores:read", "vector_stores:vs_alice:all"}

	code := requestAs(t, h, "GET", "/api/v1/vector_stores/vs_alice", held, nil)
	assert.Equal(t, http.StatusOK, code, "own store must pass")
	assert.True(t, *reached)

	*reached = false
	code = requestAs(t, h, "GET", "/api/v1/vector_stores/vs_bob", held, nil)
	assert.NotEqual(t, http.StatusOK, code, "another store must DENY -- this is entitlements#4")
	assert.False(t, *reached, "upstream must not be reached")
}

// A caller who OMITS a declared header/query binding source is making a CLIENT
// error, not triggering a server fault: the source is declared, the request
// simply lacks it, and a corrected request (supplying the header) binds. So the
// gate answers 400 -- NOT the 500 reserved for a genuinely unresolvable
// placeholder (#195). Answering 500 here would let an unauthenticated caller
// drive error-logged 5xx just by omitting a header (security review of #195).
// The security invariant is unchanged: the wildcard holder is refused and the
// upstream is never reached until the header is supplied.
func TestGate_UnboundPlaceholder_CallerOmittedSource_Is400(t *testing.T) {
	fn := &kdexv1alpha1.KDexFunction{
		ObjectMeta: metav1.ObjectMeta{Name: "fn-ingest", Namespace: "default"},
		Spec: kdexv1alpha1.KDexFunctionSpec{
			HostRef: corev1.LocalObjectReference{Name: "h"},
			API: kdexv1alpha1.API{
				BasePath: "/api/v1/ingest",
				Paths: map[string]kdexv1alpha1.PathItem{
					"/api/v1/ingest": {
						Post: &runtime.RawExtension{Raw: []byte(`{
							"operationId": "ingest",
							"security": [{"bearer": [
								"functions:/api/v1/ingest:create",
								"vector_stores:{vector_store_id}:write"
							]}],
							"x-entitlement-binding": {
								"vector_store_id": [{"in": "header", "name": "X-Vector-Store-Id"}]
							}
						}`)},
					},
				},
			},
		},
	}
	h, reached := binderFixture(t, fn)
	// The `functions:` grant must use `all`, not `create`: the gate's identity
	// requirement defaults to verb "read", so a `create`-only grant would deny
	// on IDENTITY for the bound-header assertion below (expected 200) -- unlike
	// the pre-fix belief, this never depends on the placeholder outcome.
	held := []string{"functions:/api/v1/ingest:all", "vector_stores::all"} // wildcard holder

	code := requestAs(t, h, "POST", "/api/v1/ingest", held, nil) // no header -> declared source omitted
	assert.Equal(t, http.StatusBadRequest, code, "a declared header the caller omitted is a client error (400), not a server fault (#195)")
	assert.False(t, *reached)

	*reached = false
	code = requestAs(t, h, "POST", "/api/v1/ingest", held, map[string]string{"X-Vector-Store-Id": "vs_abc"})
	assert.Equal(t, http.StatusOK, code, "a bound header must pass for a wildcard holder")
}

// A requirement placeholder with NO caller-suppliable source -- here a
// {vector_store_id} the operation neither declares an x-entitlement-binding for
// nor exposes as a path segment -- is a genuine server-side CR-configuration
// fault: no request the caller could make would bind it. That is the 500 case
// (#195), distinct from the caller-omitted-source 400 above. The header is
// supplied here precisely to prove it cannot help: with no binding declaring
// that header, the placeholder stays unbound regardless.
func TestGate_UnboundPlaceholder_NoSuppliableSource_Is500(t *testing.T) {
	fn := &kdexv1alpha1.KDexFunction{
		ObjectMeta: metav1.ObjectMeta{Name: "fn-misconfigured", Namespace: "default"},
		Spec: kdexv1alpha1.KDexFunctionSpec{
			HostRef: corev1.LocalObjectReference{Name: "h"},
			API: kdexv1alpha1.API{
				BasePath: "/api/v1/ingest",
				Paths: map[string]kdexv1alpha1.PathItem{
					"/api/v1/ingest": {
						Post: &runtime.RawExtension{Raw: []byte(`{
							"operationId": "ingest",
							"security": [{"bearer": [
								"functions:/api/v1/ingest:create",
								"vector_stores:{vector_store_id}:write"
							]}]
						}`)},
					},
				},
			},
		},
	}
	h, reached := binderFixture(t, fn)
	held := []string{"functions:/api/v1/ingest:all", "vector_stores::all"} // wildcard holder

	code := requestAs(t, h, "POST", "/api/v1/ingest", held, map[string]string{"X-Vector-Store-Id": "vs_abc"})
	assert.Equal(t, http.StatusInternalServerError, code, "a placeholder with no caller-suppliable source is a server fault (500) (#195)")
	assert.False(t, *reached)
}

// A bound value of "*", one containing ':', or one shaped like a {placeholder}
// (entitlements v0.7.0) is ErrInvalidBoundValue. The value
// came from the caller's own request, so it is a client error (400) -- not the
// error-logged 500 reserved for a CR fault, which any anonymous caller could
// otherwise drive just by putting "*" in a path.
func TestGate_InvalidBoundValue_Is400(t *testing.T) {
	h, reached := binderFixture(t, scopedStoreFn())
	for _, p := range []string{"/api/v1/vector_stores/*", "/api/v1/vector_stores/a:b", "/api/v1/vector_stores/%7Bx%7D"} {
		for _, held := range [][]string{nil, {"functions:/api/v1/vector_stores:read", "vector_stores::all"}} {
			code := requestAs(t, h, "GET", p, held, nil)
			assert.Equal(t, http.StatusBadRequest, code, "%s held=%v", p, held)
			assert.False(t, *reached)
		}
	}
}

// The gate checks the raw value the backend receives: a holder of vs_alice
// asking for "vs_alice " addresses a different instance and is denied.
func TestGate_BoundValueIsNotTrimmed(t *testing.T) {
	fn := &kdexv1alpha1.KDexFunction{
		ObjectMeta: metav1.ObjectMeta{Name: "fn-search", Namespace: "default"},
		Spec: kdexv1alpha1.KDexFunctionSpec{
			HostRef: corev1.LocalObjectReference{Name: "h"},
			API: kdexv1alpha1.API{
				BasePath: "/api/v1/search",
				Paths: map[string]kdexv1alpha1.PathItem{
					"/api/v1/search": {
						Get: &runtime.RawExtension{Raw: []byte(`{
							"operationId": "search",
							"security": [{"bearer": [
								"functions:/api/v1/search:read",
								"vector_stores:{vector_store_id}:read"
							]}],
							"x-entitlement-binding": {
								"vector_store_id": [{"in": "query", "name": "vector_store_id"}]
							}
						}`)},
					},
				},
			},
		},
	}
	h, reached := binderFixture(t, fn)
	held := []string{"functions:/api/v1/search:read", "vector_stores:vs_alice:read"}

	assert.Equal(t, http.StatusOK, requestAs(t, h, "GET", "/api/v1/search?vector_store_id=vs_alice", held, nil))
	*reached = false
	code := requestAs(t, h, "GET", "/api/v1/search?vector_store_id=vs_alice%20", held, nil)
	assert.NotEqual(t, http.StatusOK, code, "a padded value is a different instance")
	assert.False(t, *reached)
}

// A bound source with two values is refused: the gate checks the first, and a
// backend that takes the last would act on the instance the gate never
// checked.
func TestGate_BoundSourceWithTwoValuesIs400(t *testing.T) {
	fn := &kdexv1alpha1.KDexFunction{
		ObjectMeta: metav1.ObjectMeta{Name: "fn-search", Namespace: "default"},
		Spec: kdexv1alpha1.KDexFunctionSpec{
			HostRef: corev1.LocalObjectReference{Name: "h"},
			API: kdexv1alpha1.API{
				BasePath: "/api/v1/search",
				Paths: map[string]kdexv1alpha1.PathItem{
					"/api/v1/search": {
						Get: &runtime.RawExtension{Raw: []byte(`{
							"operationId": "search",
							"security": [{"bearer": [
								"functions:/api/v1/search:read",
								"vector_stores:{vector_store_id}:read"
							]}],
							"x-entitlement-binding": {
								"vector_store_id": [
									{"in": "header", "name": "X-Store"},
									{"in": "query", "name": "vector_store_id"}
								]
							}
						}`)},
					},
				},
			},
		},
	}
	h, reached := binderFixture(t, fn)
	held := []string{"functions:/api/v1/search:read", "vector_stores:vs_alice:read"}

	code := requestAs(t, h, "GET", "/api/v1/search?vector_store_id=vs_alice&vector_store_id=vs_victim", held, nil)
	assert.Equal(t, http.StatusBadRequest, code, "a repeated query source")
	assert.False(t, *reached)

	req := httptest.NewRequest("GET", "/api/v1/search", nil)
	req.Header.Add("X-Store", "vs_alice")
	req.Header.Add("X-Store", "vs_victim")
	req = req.WithContext(auth.SetAuthContext(req.Context(), auth.AuthContext{"sub": "tester", "entitlements": held}))
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	assert.Equal(t, http.StatusBadRequest, rr.Code, "a repeated header source")
	assert.False(t, *reached)

	// A name a backend folds into the bound one counts as the same source:
	// PHP reads vector.store.id as vector_store_id and vector_store_id[x] as
	// an array of it, ASP.NET ignores case.
	for _, query := range []string{
		"vector_store_id=vs_alice&vector.store.id=vs_victim",
		"vector_store_id=vs_alice&VECTOR_STORE_ID=vs_victim",
		"vector_store_id=vs_alice&vector_store_id[]=vs_victim",
	} {
		code = requestAs(t, h, "GET", "/api/v1/search?"+query, held, nil)
		assert.Equal(t, http.StatusBadRequest, code, query)
	}

	// An alias sent alone is refused too: the gate would find no
	// vector_store_id and bind the header, while the backend read the alias.
	for _, query := range []string{
		"VECTOR_STORE_ID=vs_victim", "vector.store.id=vs_victim",
		"%20vector_store_id=vs_victim", "vector_store_id%00x=vs_victim",
	} {
		code = requestAs(t, h, "GET", "/api/v1/search?"+query, held, map[string]string{"X-Store": "vs_alice"})
		assert.Equal(t, http.StatusBadRequest, code, "an alias alone: "+query)
	}

	// A CGI-style server reads X_Store as X-Store.
	req = httptest.NewRequest("GET", "/api/v1/search", nil)
	req.Header.Set("X-Store", "vs_alice")
	req.Header["X_Store"] = []string{"vs_victim"}
	req = req.WithContext(auth.SetAuthContext(req.Context(), auth.AuthContext{"sub": "tester", "entitlements": held}))
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	assert.Equal(t, http.StatusBadRequest, rr.Code, "a header a backend folds into the bound one")

	// A repeated source the gate does not bind from still counts: the header
	// binds first here, but the backend may read the query.
	code = requestAs(t, h, "GET", "/api/v1/search?vector_store_id=vs_alice&vector_store_id=vs_victim",
		held, map[string]string{"X-Store": "vs_alice"})
	assert.Equal(t, http.StatusBadRequest, code, "a repeated source later in the chain")

	// A header alias sent alone: the gate would bind nothing from X-Store
	// and fall through to the query, while a CGI backend read X_Store.
	req = httptest.NewRequest("GET", "/api/v1/search?vector_store_id=vs_alice", nil)
	req.Header["X_Store"] = []string{"vs_victim"}
	req = req.WithContext(auth.SetAuthContext(req.Context(), auth.AuthContext{"sub": "tester", "entitlements": held}))
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	assert.Equal(t, http.StatusBadRequest, rr.Code, "a header alias alone")

	assert.Equal(t, http.StatusOK, requestAs(t, h, "GET", "/api/v1/search?vector_store_id=vs_alice", held, nil),
		"one value still binds")
	assert.Equal(t, http.StatusOK, requestAs(t, h, "GET", "/api/v1/search?vector_store_id=vs_alice&other=1&Other=2", held, nil),
		"a repeated parameter no binding reads is the backend's business")
}

// A bracketed bound name: PHP reads filter[store]x as filter[store], so it is
// refused as an alias, while a sibling filter[status] is an ordinary parameter.
func TestGate_BracketedBoundSource(t *testing.T) {
	fn := &kdexv1alpha1.KDexFunction{
		ObjectMeta: metav1.ObjectMeta{Name: "fn-search", Namespace: "default"},
		Spec: kdexv1alpha1.KDexFunctionSpec{
			HostRef: corev1.LocalObjectReference{Name: "h"},
			API: kdexv1alpha1.API{
				BasePath: "/api/v1/search",
				Paths: map[string]kdexv1alpha1.PathItem{
					"/api/v1/search": {
						Get: &runtime.RawExtension{Raw: []byte(`{
							"operationId": "search",
							"security": [{"bearer": [
								"functions:/api/v1/search:read",
								"vector_stores:{vector_store_id}:read"
							]}],
							"x-entitlement-binding": {
								"vector_store_id": [{"in": "query", "name": "filter[store]"}]
							}
						}`)},
					},
				},
			},
		},
	}
	h, reached := binderFixture(t, fn)
	held := []string{"functions:/api/v1/search:read", "vector_stores:vs_alice:read"}

	assert.Equal(t, http.StatusOK,
		requestAs(t, h, "GET", "/api/v1/search?filter[store]=vs_alice&filter[status]=open", held, nil),
		"a sibling segment is not an alias")
	*reached = false
	code := requestAs(t, h, "GET", "/api/v1/search?filter[store]=vs_alice&filter[store]x=vs_victim", held, nil)
	assert.Equal(t, http.StatusBadRequest, code, "PHP drops the text after ']'")
	assert.False(t, *reached)

	// A pair Go cannot decode is invisible to Query() but not to PHP.
	for _, query := range []string{"filter[store]%=vs_victim", "filter[store];=vs_victim"} {
		code = requestAs(t, h, "GET", "/api/v1/search?filter[store]=vs_alice&"+query, held, nil)
		assert.Equal(t, http.StatusBadRequest, code, query)
	}
	assert.False(t, *reached)
}

// A malformed x-entitlement-binding must not fall back to binding the
// same-named path parameter: the author declared a different source (here a
// header the backend reads first), so binding the path would authorize one
// instance while the backend acts on another. The route's placeholders stay
// unbound and every request is refused as a CR fault.
func TestGate_MalformedBindingDoesNotFallBackToPath(t *testing.T) {
	fn := &kdexv1alpha1.KDexFunction{
		ObjectMeta: metav1.ObjectMeta{Name: "fn-stores", Namespace: "default"},
		Spec: kdexv1alpha1.KDexFunctionSpec{
			HostRef: corev1.LocalObjectReference{Name: "h"},
			API: kdexv1alpha1.API{
				BasePath: "/api/v1/vector_stores",
				Paths: map[string]kdexv1alpha1.PathItem{
					"/api/v1/vector_stores/{vector_store_id}": {
						Get: &runtime.RawExtension{Raw: []byte(`{
							"operationId": "getStore",
							"security": [{"bearer": [
								"functions:/api/v1/vector_stores:read",
								"vector_stores:{vector_store_id}:read"
							]}],
							"x-entitlement-binding": {"vector_store_id": [
								{"in": "header", "name": "X-Vector-Store-Id"},
								{"in": "body", "name": "store"}
							]}
						}`)},
					},
				},
			},
		},
	}
	h, reached := binderFixture(t, fn)
	held := []string{"functions:/api/v1/vector_stores:read", "vector_stores:vs_alice:read"}

	code := requestAs(t, h, "GET", "/api/v1/vector_stores/vs_alice", held,
		map[string]string{"X-Vector-Store-Id": "vs_bob"})
	assert.Equal(t, http.StatusInternalServerError, code, "a malformed declaration is a CR fault")
	assert.False(t, *reached, "the path must not stand in for the declared source")
}

// Additivity: a CR with no {param} must behave exactly as before.
func TestGate_NoPlaceholderIsUnchanged(t *testing.T) {
	fn := scopedStoreFn()
	fn.Spec.API.Paths["/api/v1/vector_stores/{vector_store_id}"] = kdexv1alpha1.PathItem{
		Get: &runtime.RawExtension{Raw: []byte(`{
			"operationId": "getStore",
			"security": [{"bearer": ["functions:/api/v1/vector_stores:read"]}]
		}`)},
	}
	h, _ := binderFixture(t, fn)
	held := []string{"functions:/api/v1/vector_stores:read"}
	assert.Equal(t, http.StatusOK, requestAs(t, h, "GET", "/api/v1/vector_stores/vs_bob", held, nil))
}
