package host

import (
	"net/http"
	"net/http/httptest"
	"testing"

	openapi "github.com/getkin/kin-openapi/openapi3"
	"github.com/go-logr/logr"
	"github.com/kdex-tech/host-manager/internal/auth"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// securedGet is a function route whose GET declares reqs (one alternative).
func securedGet(route string, reqs ...string) ko.PathInfo {
	return ko.PathInfo{
		Type: ko.FunctionPathType,
		API: ko.OpenAPI{Paths: map[string]ko.PathItem{
			route: {Get: &openapi.Operation{Security: &openapi.SecurityRequirements{{"bearer": reqs}}}},
		}},
	}
}

// rawCatalog serves the catalog over paths and returns its body: unclamped
// when held is nil.
func rawCatalog(t *testing.T, paths map[string]ko.PathInfo, held []string) string {
	t.Helper()
	hh := &HostHandler{log: logr.Discard(), authChecker: auth.NewAuthorizationChecker(nil, logr.Discard())}
	publishPaths(hh, paths)
	mux := http.NewServeMux()
	hh.entitlementCatalogHandler(mux, map[string]ko.PathInfo{})
	target := entitlementCatalogPath
	req := httptest.NewRequest("GET", target+"?all=true", nil)
	if held != nil {
		req = httptest.NewRequest("GET", target, nil)
		req = req.WithContext(auth.SetAuthContext(req.Context(), auth.AuthContext{"sub": "tester", "entitlements": held}))
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code)
	return rr.Body.String()
}

// A resource declared ONLY contextually is marked with its immediate context
// resources, so a role builder makes the user pick a Within for it; one
// context-less declaration of it removes the mark (Ray, 2026-12-10, #314).
func TestEntitlementCatalog_MarksContextOnlyResources(t *testing.T) {
	const fnID = "functions:/api/v1/stores:read"
	contextOnly := map[string]ko.PathInfo{
		"/api/v1/stores/{vs}/tags/{tag}": securedGet("/api/v1/stores/{vs}/tags/{tag}", fnID, "vector_stores:{vs}@tags:{tag}:read"),
	}

	t.Run("declared only contextually, unclamped", func(t *testing.T) {
		assert.Equal(t, `{"resources":[`+
			`{"resource":"functions","verbs":[{"verb":"read"}]},`+
			`{"resource":"tags","verbs":[{"verb":"read"}],"contextual":["vector_stores"]}`+
			`],"scopes":[]}`+"\n", rawCatalog(t, contextOnly, nil))
	})

	t.Run("declared only contextually, clamped to a contextual hold", func(t *testing.T) {
		assert.Equal(t, `{"resources":[`+
			`{"resource":"tags","verbs":[{"verb":"read","all":false,"contexts":[{"context":"vector_stores:vs_x","all":true}]}],"contextual":["vector_stores"]}`+
			`],"scopes":[]}`+"\n", rawCatalog(t, contextOnly, []string{"vector_stores:vs_x@tags:*:read"}))
	})

	t.Run("a context-less hold is still all-contexts authority", func(t *testing.T) {
		assert.Equal(t, `{"resources":[`+
			`{"resource":"tags","verbs":[{"verb":"read","all":true}],"contextual":["vector_stores"]}`+
			`],"scopes":[]}`+"\n", rawCatalog(t, contextOnly, []string{"tags:*:read"}))
	})

	t.Run("a context-less declaration removes the mark", func(t *testing.T) {
		paths := map[string]ko.PathInfo{
			"/api/v1/stores/{vs}/tags/{tag}": contextOnly["/api/v1/stores/{vs}/tags/{tag}"],
			"/api/v1/tags/{t}":               securedGet("/api/v1/tags/{t}", "functions:/api/v1/tags:read", "tags:{t}:update"),
		}
		assert.Equal(t, `{"resources":[`+
			`{"resource":"functions","verbs":[{"verb":"read"}]},`+
			`{"resource":"tags","verbs":[{"verb":"read"},{"verb":"update"}]}`+
			`],"scopes":[]}`+"\n", rawCatalog(t, paths, nil), "any context-less declaration of the resource, whatever its verb")
		assert.Equal(t, `{"resources":[`+
			`{"resource":"tags","verbs":[{"verb":"read","all":true},{"verb":"update","all":true}]}`+
			`],"scopes":[]}`+"\n", rawCatalog(t, paths, []string{"tags::all"}))
	})

	t.Run("immediate context resources, sorted and de-duplicated", func(t *testing.T) {
		paths := map[string]ko.PathInfo{
			"/a/{t}/{vs}/{tag}": securedGet("/a/{t}/{vs}/{tag}", "tenants:{t}@vector_stores:{vs}@tags:{tag}:read"),
			"/b/{vs}/{tag}":     securedGet("/b/{vs}/{tag}", "vector_stores:{vs}@tags:{tag}:update"),
			"/c/{u}/{tag}":      securedGet("/c/{u}/{tag}", "users:{u}@tags:{tag}:read"),
			"/d/{x}/{tag}":      securedGet("/d/{x}/{tag}", "users:a@b@tags:{tag}:read"),
		}
		assert.Equal(t, `{"resources":[`+
			`{"resource":"functions","verbs":[{"verb":"read"}]},`+
			`{"resource":"tags","verbs":[{"verb":"read"},{"verb":"update"}],"contextual":["users","vector_stores"]}`+
			`],"scopes":[]}`+"\n", rawCatalog(t, paths, nil))
	})

	t.Run("context-less-only resources are byte-identical", func(t *testing.T) {
		paths := map[string]ko.PathInfo{
			"/api/v1/roles/{key}": securedGet("/api/v1/roles/{key}", "roles:{key}:assign", "roles_create"),
			"/docs":               {Type: ko.PagePathType, API: ko.OpenAPI{BasePath: "/docs"}},
		}
		assert.Equal(t, `{"resources":[`+
			`{"resource":"functions","verbs":[{"verb":"read"}]},`+
			`{"resource":"pages","verbs":[{"verb":"read"}]},`+
			`{"resource":"roles","verbs":[{"verb":"assign"}]}`+
			`],"scopes":["roles_create"]}`+"\n", rawCatalog(t, paths, nil))
		assert.Equal(t, `{"resources":[`+
			`{"resource":"roles","verbs":[{"verb":"assign","all":false,"names":["analysts"]}]}`+
			`],"scopes":[]}`+"\n", rawCatalog(t, paths, []string{"roles:analysts:assign"}))
	})
}

// A response's contextual slice is its own: editing it never reaches the
// per-publish cache other requests share (#314 quad, cache aliasing).
func TestMarkContextual_CopiesTheCachedSlices(t *testing.T) {
	cached := map[string][]string{"tags": {"vector_stores"}}
	cat := markContextual(entitlementCatalog{Resources: []catalogResource{{Resource: "tags"}, {Resource: "roles"}}}, cached)
	require.Equal(t, []string{"vector_stores"}, cat.Resources[0].Contextual)
	assert.Nil(t, cat.Resources[1].Contextual, "absent stays nil, so omitempty keeps the bytes")
	cat.Resources[0].Contextual[0] = "mutated"
	assert.Equal(t, map[string][]string{"tags": {"vector_stores"}}, cached)
}

// The served description tells a builder what contextual means.
func TestEntitlementCatalog_OpenAPIDescribesContextual(t *testing.T) {
	hh := &HostHandler{log: logr.Discard()}
	paths := map[string]ko.PathInfo{}
	hh.entitlementCatalogHandler(http.NewServeMux(), paths)
	op := paths[entitlementCatalogPath].API.Paths[entitlementCatalogPath].Get
	require.NotNil(t, op)
	assert.Contains(t, op.Description, "contextual: the builder must pick a context (a Within) for this resource")
	assert.Contains(t, *op.Responses.Status(http.StatusOK).Value.Description, "contextual?")
}
