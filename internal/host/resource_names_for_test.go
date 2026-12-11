package host

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"testing"

	openapi "github.com/getkin/kin-openapi/openapi3"
	"github.com/go-logr/logr"
	"github.com/kdex-tech/host-manager/internal/auth"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// storesListing declares the #324 listing: vector stores, filterable for
// tags (only the stores a tags grant means something in), and for files and
// notes, which the catalog does not mark contextual within vector_stores.
var storesListing = map[string]any{"resource": "vector_stores", "for": []any{"tags", "files", "notes"}}

// forPaths declares tags ONLY within vector_stores (so the catalog marks it
// contextual, [vector_stores]), files context-less, and notes only within
// tenants.
var forPaths = map[string]ko.PathInfo{
	"/api/v1/stores/{vs}/tags/{tag}": securedGet("/api/v1/stores/{vs}/tags/{tag}", "vector_stores:{vs}@tags:{tag}:read"),
	"/api/v1/files/{f}":              securedGet("/api/v1/files/{f}", "files:{f}:read"),
	"/api/v1/tenants/{t}/notes/{n}":  securedGet("/api/v1/tenants/{t}/notes/{n}", "tenants:{t}@notes:{n}:read"),
}

// newForFixture is a names fixture whose vector_stores listing declares ext,
// over forPaths.
func newForFixture(t *testing.T, ext any) *namesFixture {
	t.Helper()
	f := newNamesFixture(t)
	f.publish(forPaths)
	f.withListing("/api/v1/vector_stores", ext)
	f.ownerBody = `{"items":[{"name":"vs_x"},{"name":"vs_y"}]}`
	return f
}

// The declaration may list the resources its names can be filtered for,
// read from every form an extension value arrives in. Absent or null is
// none; anything that is not a list of resource tokens is a configuration
// fault charged to the listing's own resource.
func TestParseListingDecl_For(t *testing.T) {
	ok := []struct {
		name     string
		v        any
		resource string
		contexts []string
		forRes   []string
	}{
		{"no for", map[string]any{"resource": "vector_stores"}, "vector_stores", nil, nil},
		{"null for", map[string]any{"resource": "vector_stores", "for": nil}, "vector_stores", nil, nil},
		{"empty for", map[string]any{"resource": "vector_stores", "for": []any{}}, "vector_stores", nil, nil},
		{"[]any from a CR", map[string]any{"resource": "vector_stores", "for": []any{"tags"}}, "vector_stores", nil, []string{"tags"}},
		{"[]string from code", map[string]any{"resource": "vector_stores", "for": []string{"tags", "files"}}, "vector_stores", nil, []string{"tags", "files"}},
		{"raw for value", map[string]any{"resource": "vector_stores", "for": json.RawMessage(`["tags"]`)}, "vector_stores", nil, []string{"tags"}},
		{"raw declaration", json.RawMessage(`{"resource":"vector_stores","for":["tags"]}`), "vector_stores", nil, []string{"tags"}},
		{"with contexts", map[string]any{"resource": "vector_stores", "contexts": []any{"tenants"}, "for": []any{"tags"}},
			"vector_stores", []string{"tenants"}, []string{"tags"}},
		{"raw, with null contexts", json.RawMessage(`{"resource":"vector_stores","contexts":null,"for":["tags"]}`), "vector_stores", nil, []string{"tags"}},
	}
	for _, tc := range ok {
		t.Run(tc.name, func(t *testing.T) {
			d, err := parseListingDecl(tc.v)
			require.NoError(t, err)
			assert.Equal(t, tc.resource, d.resource)
			assert.Equal(t, tc.contexts, d.contexts)
			assert.Equal(t, tc.forRes, d.forResources)
		})
	}

	for name, forRes := range map[string]any{
		"a bare string":         "tags",
		"a non-string entry":    []any{"tags", 1},
		"an empty entry":        []any{""},
		"a wildcard":            []any{"*"},
		"a ':'":                 []any{"tags:t1"},
		"an '@'":                []any{"a@b"},
		"whitespace":            []any{"vector tags"},
		"a control character":   []any{"a\tb"},
		"raw, not a list":       json.RawMessage(`"tags"`),
		"raw, a bad entry":      json.RawMessage(`["tags", "*"]`),
		"an object":             map[string]any{"resource": "tags"},
		"[]string, a bad entry": []string{"ok", "a:b"},
	} {
		t.Run("fault: "+name, func(t *testing.T) {
			d, err := parseListingDecl(map[string]any{"resource": "vector_stores", "for": forRes})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "for")
			assert.Equal(t, "vector_stores", d.resource, "the resource is still read, so the fault is attributed to its listing")
		})
	}
	_, err := parseListingDecl(json.RawMessage(`{"resource":"vector_stores","for":"tags"}`))
	assert.Error(t, err, "raw declaration with a bad for")
	_, err = parseListingDecl(map[string]any{"resource": "vector_stores", "contexts": []any{"tenants"}, "for": []any{"*"}})
	assert.Error(t, err, "a good contexts does not excuse a bad for")
}

// A listing whose for declaration is faulty is a configuration fault, as a
// faulty contexts is: 500, the owner never asked, whatever the request.
func TestResourceNames_FaultyForDeclarationFailsClosed(t *testing.T) {
	for _, target := range []string{
		"/-/entitlements/resources/vector_stores/names",
		"/-/entitlements/resources/vector_stores/names?for=tags",
	} {
		f := newForFixture(t, map[string]any{"resource": "vector_stores", "for": []any{"tags", "*"}})
		code, _ := f.get(t, target, []string{"vector_stores:*:read"})
		assert.Equal(t, http.StatusInternalServerError, code, target)
		assert.False(t, f.owner.hit, target)
	}
	// Another resource's faulty declaration does not break this one.
	f := newForFixture(t, map[string]any{"resource": "vector_stores", "for": "tags"})
	code, _ := f.get(t, "/-/entitlements/resources/roles/names", []string{"x"})
	assert.Equal(t, http.StatusOK, code)
}

// Two declarations of the SAME listing route that disagree on for would
// leave map order to decide what the listing accepts: a configuration fault,
// as disagreeing contexts are. The same for, in any order, agrees.
func TestResourceNames_SameRouteDifferentForIsAFault(t *testing.T) {
	sameRoute := func(f *namesFixture, other any) {
		f.publish(map[string]ko.PathInfo{"/api/v1/other": {
			Type: ko.FunctionPathType,
			API: ko.OpenAPI{Paths: map[string]ko.PathItem{
				"/api/v1/vector_stores": {Get: &openapi.Operation{Extensions: map[string]any{kdexResourceListingExtension: other}}},
			}},
		}})
	}
	for name, other := range map[string]any{
		"one without for": map[string]any{"resource": "vector_stores"},
		"another for":     map[string]any{"resource": "vector_stores", "for": []any{"files"}},
		"one more for":    map[string]any{"resource": "vector_stores", "for": []any{"tags", "files", "notes", "roles"}},
		"an empty for":    map[string]any{"resource": "vector_stores", "for": []any{}},
	} {
		for _, target := range []string{
			"/-/entitlements/resources/vector_stores/names",
			"/-/entitlements/resources/vector_stores/names?for=tags",
		} {
			f := newForFixture(t, storesListing)
			sameRoute(f, other)
			code, _ := f.get(t, target, []string{"vector_stores:*:read"})
			assert.Equal(t, http.StatusInternalServerError, code, "%s: %s", name, target)
			assert.False(t, f.owner.hit, "%s: %s", name, target)
		}
	}

	f := newForFixture(t, storesListing)
	sameRoute(f, map[string]any{"resource": "vector_stores", "for": []string{"notes", "tags", "files"}})
	code, _ := f.get(t, "/-/entitlements/resources/vector_stores/names?for=tags", []string{"vector_stores:*:read"})
	assert.Equal(t, http.StatusOK, code, "the same for in another order agrees")
	assert.True(t, f.owner.hit)
}

// A bad for is a 400 before the owner is asked, with a message that says
// which rule it broke (and, for an undeclared one, names the listing and the
// value).
func TestResourceNames_BadForIs400(t *testing.T) {
	cases := []struct {
		name, resource, forRes, want string
	}{
		{"a wildcard", "vector_stores", "*", "resource token"},
		{"a ':'", "vector_stores", "tags:t1", "resource token"},
		{"an '@'", "vector_stores", "a@tags", "resource token"},
		{"whitespace", "vector_stores", "vector tags", "resource token"},
		{"undeclared", "vector_stores", "secrets", `the vector_stores listing does not accept for="secrets"`},
		{"a listing that declares no for", "roles", "tags", `the roles listing does not accept for="tags"`},
		{"declared, but not contextual", "vector_stores", "files", "not contextual within vector_stores"},
		{"declared, contextual only elsewhere", "vector_stores", "notes", "not contextual within vector_stores"},
		{"host-native pages", "pages", "tags", "host-native"},
		{"host-native functions", "functions", "tags", "host-native"},
		{"host-native, a bad shape first", "pages", "a:b", "resource token"},
	}
	ruleOf := map[string]string{} // message -> the rule it reported
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newForFixture(t, storesListing)
			rr := f.rawGet(t, "/-/entitlements/resources/"+tc.resource+"/names?for="+url.QueryEscape(tc.forRes),
				[]string{"vector_stores:*:read", "roles::all", "pages::read", "functions::read"})
			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Contains(t, rr.Body.String(), tc.want)
			assert.False(t, f.owner.hit, "the provider is not called")
			if prev, dup := ruleOf[rr.Body.String()]; dup {
				assert.Equal(t, prev, tc.want, "two rules share the message %q", rr.Body.String())
			}
			ruleOf[rr.Body.String()] = tc.want
		})
	}

	f := newForFixture(t, storesListing)
	rr := f.rawGet(t, "/-/entitlements/resources/vector_stores/names?for=tags&for=tags", []string{"x"})
	assert.Equal(t, http.StatusBadRequest, rr.Code, "for given twice")
	assert.Contains(t, rr.Body.String(), "for must be given once")
	assert.False(t, f.owner.hit)

	// tags IS contextual within vector_stores, but a listing that does not
	// declare for: [tags] is never sent it: the declaration alone gates it.
	f = newForFixture(t, map[string]any{"resource": "vector_stores", "for": []any{"files"}})
	rr = f.rawGet(t, "/-/entitlements/resources/vector_stores/names?for=tags", []string{"x"})
	assert.Equal(t, http.StatusBadRequest, rr.Code, "contextual, but undeclared")
	assert.Contains(t, rr.Body.String(), `the vector_stores listing does not accept for="tags"`)
	assert.False(t, f.owner.hit)
}

// The resource is resolved before ?for= is judged, so an unknown resource is
// a 404 whatever its for says.
func TestResourceNames_UnknownResourceIs404BeforeABadFor(t *testing.T) {
	for _, forRes := range []string{"tags", "*", "a:b"} {
		f := newForFixture(t, storesListing)
		code, _ := f.get(t, "/-/entitlements/resources/invoices/names?for="+url.QueryEscape(forRes), []string{"x"})
		assert.Equal(t, http.StatusNotFound, code, forRes)
	}
}

// for is forwarded verbatim to the declaring listing, with limit, q and
// cursor and nothing else; ?verb= still filters the page and the response
// shape is unchanged. An empty for is no for.
func TestResourceNames_ForIsForwardedToTheOwner(t *testing.T) {
	f := newForFixture(t, storesListing)
	code, body := f.get(t, "/-/entitlements/resources/vector_stores/names?for=tags&q=v&cursor=c1&limit=2&smuggled=1", []string{"x"})
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, []string{"vs_x", "vs_y"}, names(body))
	require.True(t, f.owner.hit)
	got, err := url.ParseQuery(f.owner.rawQuery)
	require.NoError(t, err)
	assert.Equal(t, url.Values{
		"for": {"tags"}, "cursor": {"c1"}, "limit": {"2"}, "q": {"v"},
	}, got, "only for, q, cursor and limit reach the owner")

	code, body = f.get(t, "/-/entitlements/resources/vector_stores/names?for=tags&verb=read", []string{"vector_stores:vs_y:read"})
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, []string{"vs_y"}, names(body), "?verb= filters as before, on vector_stores:<name>:read")

	for _, target := range []string{
		"/-/entitlements/resources/vector_stores/names?for=",
		"/-/entitlements/resources/vector_stores/names",
	} {
		f.owner.rawQuery = ""
		code, _ = f.get(t, target, []string{"x"})
		require.Equal(t, http.StatusOK, code, target)
		assert.Equal(t, "limit=50", f.owner.rawQuery, "%s: no for is forwarded", target)
	}
}

// for and context are independent: a listing that declares both takes both
// and forwards both. Without ?context= such a listing still answers no names
// and is not called, whatever for says (#314).
func TestResourceNames_ForCombinesWithContext(t *testing.T) {
	both := map[string]any{"resource": "vector_stores", "contexts": []any{"tenants"}, "for": []any{"tags"}}
	f := newForFixture(t, both)
	code, body := f.get(t, "/-/entitlements/resources/vector_stores/names?context=tenants:t1&for=tags", []string{"x"})
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, []string{"vs_x", "vs_y"}, names(body))
	got, err := url.ParseQuery(f.owner.rawQuery)
	require.NoError(t, err)
	assert.Equal(t, url.Values{"context": {"tenants:t1"}, "for": {"tags"}, "limit": {"50"}}, got)

	f = newForFixture(t, both)
	rr := f.rawGet(t, "/-/entitlements/resources/vector_stores/names?for=tags", []string{"x"})
	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, `{"items":[]}`+"\n", rr.Body.String())
	assert.False(t, f.owner.hit, "no context: the provider is not asked")
}

// The catalog advertises, on a contextual resource, which of its context
// resources' listings can be filtered for it, so a builder knows when to
// send ?for=.
func TestEntitlementCatalog_ContextFilters(t *testing.T) {
	listing := func(ext any) ko.PathInfo {
		return ko.PathInfo{
			Type: ko.FunctionPathType,
			API: ko.OpenAPI{Paths: map[string]ko.PathItem{
				"/api/v1/vector_stores": {Get: &openapi.Operation{Extensions: map[string]any{kdexResourceListingExtension: ext}}},
			}},
		}
	}
	withListing := func(ext any) map[string]ko.PathInfo {
		paths := map[string]ko.PathInfo{"/api/v1/vector_stores": listing(ext)}
		for k, v := range forPaths {
			paths[k] = v
		}
		return paths
	}

	t.Run("on the contextual resource, unclamped and clamped", func(t *testing.T) {
		paths := withListing(storesListing)
		assert.Equal(t, `{"resources":[`+
			`{"resource":"files","verbs":[{"verb":"read"}]},`+
			`{"resource":"functions","verbs":[{"verb":"read"}]},`+
			`{"resource":"notes","verbs":[{"verb":"read"}],"contextual":["tenants"]},`+
			`{"resource":"tags","verbs":[{"verb":"read"}],"contextual":["vector_stores"],"contextFilters":["vector_stores"]}`+
			`],"scopes":[]}`+"\n", rawCatalog(t, paths, nil))
		assert.Equal(t, `{"resources":[`+
			`{"resource":"tags","verbs":[{"verb":"read","all":false,"contexts":[{"context":"vector_stores:vs_x","all":true}]}],`+
			`"contextual":["vector_stores"],"contextFilters":["vector_stores"]}`+
			`],"scopes":[]}`+"\n", rawCatalog(t, paths, []string{"vector_stores:vs_x@tags:*:read"}))
	})

	t.Run("sorted, only context resources whose listing declares for", func(t *testing.T) {
		paths := withListing(storesListing)
		paths["/api/v1/users/{u}/tags/{tag}"] = securedGet("/api/v1/users/{u}/tags/{tag}", "users:{u}@tags:{tag}:update")
		paths["/api/v1/tenants/{t}/tags/{tag}"] = securedGet("/api/v1/tenants/{t}/tags/{tag}", "tenants:{t}@tags:{tag}:update")
		paths["/api/v1/tenants"] = ko.PathInfo{Type: ko.FunctionPathType, API: ko.OpenAPI{Paths: map[string]ko.PathItem{
			"/api/v1/tenants": {Get: &openapi.Operation{Extensions: map[string]any{
				kdexResourceListingExtension: map[string]any{"resource": "tenants", "for": []any{"tags"}}}}},
		}}}
		var cat entitlementCatalog
		require.NoError(t, json.Unmarshal([]byte(rawCatalog(t, paths, nil)), &cat))
		for _, r := range cat.Resources {
			if r.Resource == "tags" {
				assert.Equal(t, []string{"tenants", "users", "vector_stores"}, r.Contextual)
				assert.Equal(t, []string{"tenants", "vector_stores"}, r.ContextFilters, "users has no listing declaring for tags")
			} else {
				assert.Nil(t, r.ContextFilters, r.Resource)
			}
		}
	})

	byteIdentical := `{"resources":[` +
		`{"resource":"files","verbs":[{"verb":"read"}]},` +
		`{"resource":"functions","verbs":[{"verb":"read"}]},` +
		`{"resource":"notes","verbs":[{"verb":"read"}],"contextual":["tenants"]},` +
		`{"resource":"tags","verbs":[{"verb":"read"}],"contextual":["vector_stores"]}` +
		`],"scopes":[]}` + "\n"
	for name, ext := range map[string]any{
		"a listing without for":              map[string]any{"resource": "vector_stores"},
		"a listing for another resource":     map[string]any{"resource": "vector_stores", "for": []any{"files"}},
		"a faulty listing is not advertised": map[string]any{"resource": "vector_stores", "for": []any{"tags", "*"}},
	} {
		t.Run(name+": omitted, byte-identical", func(t *testing.T) {
			assert.Equal(t, byteIdentical, rawCatalog(t, withListing(ext), nil))
		})
	}
	t.Run("no listing at all: omitted, byte-identical", func(t *testing.T) {
		assert.Equal(t, byteIdentical, rawCatalog(t, forPaths, nil))
	})
}

// The catalog advertises a context filter exactly when the names route
// accepts that for: both ask acceptsFor, so they cannot drift (#324).
func TestContextFilters_AgreeWithForRefusal(t *testing.T) {
	contextOnly := map[string][]string{"tags": {"tenants", "vector_stores"}, "notes": {"tenants"}}
	listings := map[string]listingEntry{
		"vector_stores": {route: "/api/v1/vector_stores", forResources: []string{"tags", "notes"}},
		"tenants":       {route: "/api/v1/tenants", forResources: []string{"notes"}},
	}
	filters := contextFiltersOf(contextOnly, listings)
	for listed, l := range listings {
		for _, forRes := range []string{"tags", "notes", "files"} {
			advertised := slices.Contains(filters[forRes], listed)
			accepted := forRefusal(listed, forRes, l, contextOnly) == ""
			assert.Equal(t, advertised, accepted, "listing %s, for=%s", listed, forRes)
		}
	}
	assert.Equal(t, map[string][]string{"tags": {"vector_stores"}, "notes": {"tenants"}}, filters)
}

// A response's contextFilters slice is its own: editing it never reaches the
// per-publish cache other requests share.
func TestMarkContextual_CopiesTheCachedContextFilters(t *testing.T) {
	filters := map[string][]string{"tags": {"vector_stores"}}
	cat := markContextual(entitlementCatalog{Resources: []catalogResource{{Resource: "tags"}, {Resource: "roles"}}},
		map[string][]string{"tags": {"vector_stores"}}, filters)
	require.Equal(t, []string{"vector_stores"}, cat.Resources[0].ContextFilters)
	assert.Nil(t, cat.Resources[1].ContextFilters, "absent stays nil, so omitempty keeps the bytes")
	cat.Resources[0].ContextFilters[0] = "mutated"
	assert.Equal(t, map[string][]string{"tags": {"vector_stores"}}, filters)
}

// The served contracts document ?for= on the names route and contextFilters
// on the catalog.
func TestOpenAPIDescribesFor(t *testing.T) {
	hh := &HostHandler{log: logr.Discard(), authChecker: auth.NewAuthorizationChecker(nil, logr.Discard())}
	paths := map[string]ko.PathInfo{}
	hh.resourceNamesHandler(http.NewServeMux(), paths)
	op := paths[resourceNamesPath].API.Paths[resourceNamesPath].Get
	require.NotNil(t, op)
	for _, want := range []string{"?for=", "for: [tags]", "bind its cursor to for", "only narrows"} {
		assert.Contains(t, op.Description, want)
	}
	var forParam *openapi.Parameter
	for _, p := range op.Parameters {
		if p.Value.Name == "for" {
			forParam = p.Value
		}
	}
	require.NotNil(t, forParam, "for is a declared parameter")
	assert.Equal(t, "query", forParam.In)
	for _, want := range []string{"contextual", "contextFilters", "400", "declare"} {
		assert.Contains(t, forParam.Description, want)
	}

	paths = map[string]ko.PathInfo{}
	hh.entitlementCatalogHandler(http.NewServeMux(), paths)
	cop := paths[entitlementCatalogPath].API.Paths[entitlementCatalogPath].Get
	require.NotNil(t, cop)
	assert.Contains(t, cop.Description, "contextFilters: ")
	assert.Contains(t, cop.Description, "?for=")
	assert.Contains(t, *cop.Responses.Status(http.StatusOK).Value.Description, "contextFilters?")
}
