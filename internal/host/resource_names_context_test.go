package host

import (
	"encoding/json"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	openapi "github.com/getkin/kin-openapi/openapi3"
	"github.com/go-logr/logr"
	entitlements "github.com/kdex-tech/entitlements/go"
	"github.com/kdex-tech/host-manager/internal/auth"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tagsListing declares the #314 listing: tags, scoped to a vector store.
var tagsListing = map[string]any{"resource": "tags", "contexts": []any{"vector_stores"}}

// withListing declares ext (an x-kdex-resource-listing value) on a GET at
// route and serves that route with the fixture's owner stand-in, recording
// the call in f.owner and answering f.ownerStatus / f.ownerBody.
func (f *namesFixture) withListing(route string, ext any) {
	f.publish(map[string]ko.PathInfo{route: {
		Type: ko.FunctionPathType,
		API: ko.OpenAPI{Paths: map[string]ko.PathItem{
			route: {Get: &openapi.Operation{Extensions: map[string]any{kdexResourceListingExtension: ext}}},
		}},
	}})
	f.mux.HandleFunc("GET "+route, func(w http.ResponseWriter, r *http.Request) {
		f.owner.hit = true
		f.owner.method = r.Method
		f.owner.rawQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(f.ownerStatus)
		_, _ = w.Write([]byte(f.ownerBody))
	})
}

// publish adds paths to the fixture's registered paths through
// publishRegisteredPathsLocked, the one way they change in production.
func (f *namesFixture) publish(paths map[string]ko.PathInfo) {
	f.hh.mu.Lock()
	defer f.hh.mu.Unlock()
	next := map[string]ko.PathInfo{}
	maps.Copy(next, f.hh.registeredPaths)
	maps.Copy(next, paths)
	f.hh.publishRegisteredPathsLocked(next)
}

// rawGet is get, returning the raw response.
func (f *namesFixture) rawGet(t *testing.T, target string, held []string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("GET", target, nil)
	req = req.WithContext(auth.SetAuthContext(req.Context(), auth.AuthContext{"sub": "tester", "entitlements": held}))
	rr := httptest.NewRecorder()
	f.mux.ServeHTTP(rr, req)
	return rr
}

// The declaration may list context resources, read from every form an
// extension value arrives in. An entry that is not a resource token makes
// the whole declaration a configuration fault.
func TestParseListingDecl_Contexts(t *testing.T) {
	ok := []struct {
		name     string
		v        any
		resource string
		contexts []string
	}{
		{"no contexts", map[string]any{"resource": "roles"}, "roles", nil},
		{"null contexts", map[string]any{"resource": "roles", "contexts": nil}, "roles", nil},
		{"empty contexts", map[string]any{"resource": "roles", "contexts": []any{}}, "roles", nil},
		{"[]any from a CR", map[string]any{"resource": "tags", "contexts": []any{"vector_stores"}}, "tags", []string{"vector_stores"}},
		{"[]string from code", map[string]any{"resource": "tags", "contexts": []string{"vector_stores", "tenants"}}, "tags", []string{"vector_stores", "tenants"}},
		{"raw contexts value", map[string]any{"resource": "tags", "contexts": json.RawMessage(`["vector_stores"]`)}, "tags", []string{"vector_stores"}},
		{"raw declaration", json.RawMessage(`{"resource":"tags","contexts":["vector_stores"]}`), "tags", []string{"vector_stores"}},
		{"raw declaration, no contexts", json.RawMessage(`{"resource":"roles"}`), "roles", nil},
		{"not a declaration", "tags", "", nil},
	}
	for _, tc := range ok {
		t.Run(tc.name, func(t *testing.T) {
			d, err := parseListingDecl(tc.v)
			require.NoError(t, err)
			assert.Equal(t, tc.resource, d.resource)
			assert.Equal(t, tc.contexts, d.contexts)
		})
	}

	for name, contexts := range map[string]any{
		"a bare string":         "vector_stores",
		"a non-string entry":    []any{"vector_stores", 1},
		"an empty entry":        []any{""},
		"a wildcard":            []any{"*"},
		"a ':'":                 []any{"vector_stores:vs_x"},
		"an '@'":                []any{"a@b"},
		"whitespace":            []any{"vector stores"},
		"a control character":   []any{"a\tb"},
		"raw, not a list":       json.RawMessage(`"vector_stores"`),
		"raw, a bad entry":      json.RawMessage(`["vector_stores", "*"]`),
		"an object":             map[string]any{"resource": "vector_stores"},
		"[]string, a bad entry": []string{"ok", "a:b"},
	} {
		t.Run("fault: "+name, func(t *testing.T) {
			d, err := parseListingDecl(map[string]any{"resource": "tags", "contexts": contexts})
			assert.Error(t, err)
			assert.Equal(t, "tags", d.resource, "the resource is still read, so the fault is attributed to its listing")
		})
	}
	_, err := parseListingDecl(json.RawMessage(`{"resource":"tags","contexts":"vector_stores"}`))
	assert.Error(t, err, "raw declaration with a bad contexts")
}

// A listing whose contexts declaration is faulty is a configuration fault,
// as two declarations are: logged, 500, the owner never asked.
func TestResourceNames_FaultyContextsDeclarationFailsClosed(t *testing.T) {
	for _, target := range []string{
		"/-/entitlements/resources/tags/names",
		"/-/entitlements/resources/tags/names?context=vector_stores:vs_x",
	} {
		f := newNamesFixture(t)
		f.withListing("/api/v1/tags", map[string]any{"resource": "tags", "contexts": []any{"vector_stores", "*"}})
		code, _ := f.get(t, target, []string{"tags:*:read"})
		assert.Equal(t, http.StatusInternalServerError, code, target)
		assert.False(t, f.owner.hit, target)
	}
	// Another resource's faulty declaration does not break this one.
	f := newNamesFixture(t)
	f.withListing("/api/v1/tags", map[string]any{"resource": "tags", "contexts": []any{"*"}})
	code, _ := f.get(t, "/-/entitlements/resources/roles/names", []string{"x"})
	assert.Equal(t, http.StatusOK, code)
}

// context is forwarded verbatim to the declaring listing, with limit, q and
// cursor and nothing else; the owner reads back exactly what was sent.
func TestResourceNames_ContextIsForwardedToTheOwner(t *testing.T) {
	f := newNamesFixture(t)
	f.withListing("/api/v1/tags", tagsListing)
	code, body := f.get(t, "/-/entitlements/resources/tags/names?context=vector_stores:vs_x&q=a&cursor=c1&limit=2&verb=&smuggled=1", []string{"x"})
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, []string{"analysts", "engineers"}, names(body))
	assert.Equal(t, "c2", body.Next)
	require.True(t, f.owner.hit)
	got, err := url.ParseQuery(f.owner.rawQuery)
	require.NoError(t, err)
	assert.Equal(t, url.Values{
		"context": {"vector_stores:vs_x"}, "cursor": {"c1"}, "limit": {"2"}, "q": {"a"},
	}, got, "only context, q, cursor and limit reach the owner")

	// An encoded context name reaches the owner as sent, not decoded.
	_, _ = f.get(t, "/-/entitlements/resources/tags/names?context=vector_stores:caf%25C3%25A9", []string{"x"})
	got, _ = url.ParseQuery(f.owner.rawQuery)
	assert.Equal(t, "vector_stores:caf%C3%A9", got.Get("context"))
}

// Contextual names mean nothing outside their context: a context-less tags
// name would become a grant in EVERY store. So without ?context= a listing
// that declares contexts answers no names, and its provider is never asked
// (Ray, 2026-12-10).
func TestResourceNames_ContextualListingWithoutContextIsEmpty(t *testing.T) {
	f := newNamesFixture(t)
	f.registeredPathsListingThatMustNotBeCalled(t)
	for _, q := range []string{"", "?q=st", "?limit=5", "?verb=read", "?cursor=c1", "?context="} {
		rr := f.rawGet(t, "/-/entitlements/resources/tags/names"+q, []string{"tags:*:read", "vector_stores:*@tags:*:read"})
		assert.Equal(t, http.StatusOK, rr.Code, q)
		assert.Equal(t, `{"items":[]}`+"\n", rr.Body.String(), q)
		assert.Contains(t, rr.Header().Get("Cache-Control"), "private", q)
	}
}

func (f *namesFixture) registeredPathsListingThatMustNotBeCalled(t *testing.T) {
	route := "/api/v1/tags"
	f.publish(map[string]ko.PathInfo{route: {
		Type: ko.FunctionPathType,
		API: ko.OpenAPI{Paths: map[string]ko.PathItem{
			route: {Get: &openapi.Operation{Extensions: map[string]any{kdexResourceListingExtension: tagsListing}}},
		}},
	}})
	f.mux.HandleFunc("GET "+route, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("the provider was called without a context: %s", r.URL.RawQuery)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"items":[{"name":"staff"}]}`))
	})
}

// A bad context is a 400 before the owner is asked, with a message that says
// which rule it broke.
func TestResourceNames_BadContextIs400(t *testing.T) {
	cases := []struct {
		name, resource, context, want string
	}{
		{"wildcard name", "tags", "vector_stores:*", "wildcard"},
		{"empty name", "tags", "vector_stores:", "wildcard"},
		{"multi-level chain", "tags", "tenants:t1@vector_stores:vs_x", "chain"},
		{"multi-level chain, '@' in a name", "tags", "tenants:t1@vector_stores:alice@x.com", "chain"},
		{"an '@' in the ctxResource", "tags", "t1@vector_stores:vs_x", "resource token"},
		{"no ':'", "tags", "vs_x", "<ctxResource>:<ctxName>"},
		{"two ':'", "tags", "vector_stores:a:b", "<ctxResource>:<ctxName>"},
		{"empty resource", "tags", ":vs_x", "resource token"},
		{"wildcard resource", "tags", "*:vs_x", "resource token"},
		{"non-canonical name", "tags", "vector_stores:café", "canonical"},
		{"non-canonical space", "tags", "vector_stores:a b", "canonical"},
		{"undeclared context resource", "tags", "tenants:t1", "does not accept"},
		{"a listing with no contexts", "roles", "vector_stores:vs_x", "does not accept"},
		{"host-native pages", "pages", "vector_stores:vs_x", "host-native"},
		{"host-native functions", "functions", "vector_stores:vs_x", "host-native"},
	}
	ruleOf := map[string]string{} // message -> the rule it reported
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newNamesFixture(t)
			f.withListing("/api/v1/tags", tagsListing)
			rr := f.rawGet(t, "/-/entitlements/resources/"+tc.resource+"/names?context="+url.QueryEscape(tc.context),
				[]string{"tags:*:read", "roles::all", "pages::read", "functions::read"})
			assert.Equal(t, http.StatusBadRequest, rr.Code)
			assert.Contains(t, rr.Body.String(), tc.want)
			assert.False(t, f.owner.hit)
			if prev, dup := ruleOf[rr.Body.String()]; dup {
				assert.Equal(t, prev, tc.want, "two rules share the message %q", rr.Body.String())
			}
			ruleOf[rr.Body.String()] = tc.want
		})
	}

	f := newNamesFixture(t)
	f.withListing("/api/v1/tags", tagsListing)
	rr := f.rawGet(t, "/-/entitlements/resources/tags/names?context=vector_stores:a&context=vector_stores:b", []string{"x"})
	assert.Equal(t, http.StatusBadRequest, rr.Code, "context given twice")
	assert.Contains(t, rr.Body.String(), "once")
	assert.False(t, f.owner.hit)
}

// A canonical ctxName may carry an '@' (an email): the library reads
// <ctxResource>:alice@x.com@tags:<name>:<verb> as one context, splitting at
// the LAST '@' (TestContextNameWithAt_AgreesWithLibrary). It is forwarded and
// judged like any other name; the catalog's contexts[].context for a held
// vector_stores:alice@x.com@tags:... grant is accepted back as is.
func TestResourceNames_ContextNameMayContainAt(t *testing.T) {
	f := newNamesFixture(t)
	f.withListing("/api/v1/tags", tagsListing)
	f.ownerBody = `{"items":[{"name":"public"},{"name":"staff"}]}`
	for ctx, want := range map[string]struct {
		held  []string
		names []string
	}{
		"vector_stores:alice@x.com": {[]string{"vector_stores:alice@x.com@tags:staff:read"}, []string{"staff"}},
		"vector_stores:a@":          {[]string{"vector_stores:*@tags:*:read"}, []string{"public", "staff"}},
		"vector_stores:bob@x.com":   {[]string{"vector_stores:alice@x.com@tags:staff:read", "vector_stores:x.com@tags:*:read"}, []string{}},
	} {
		code, body := f.get(t, "/-/entitlements/resources/tags/names?verb=read&context="+url.QueryEscape(ctx), want.held)
		require.Equal(t, http.StatusOK, code, ctx)
		assert.Equal(t, want.names, names(body), ctx)
		got, _ := url.ParseQuery(f.owner.rawQuery)
		assert.Equal(t, ctx, got.Get("context"), "forwarded verbatim")
	}
}

// Two functions serving the SAME listing route for one resource with
// different contexts would leave map order to decide whether its names are
// context-scoped: a configuration fault, as two routes are (#314 quad, S3).
// The same contexts, in any order, are one declaration.
func TestResourceNames_SameRouteDifferentContextsIsAFault(t *testing.T) {
	sameRoute := func(f *namesFixture, other any) {
		f.publish(map[string]ko.PathInfo{"/api/v1/other": {
			Type: ko.FunctionPathType,
			API: ko.OpenAPI{Paths: map[string]ko.PathItem{
				"/api/v1/tags": {Get: &openapi.Operation{Extensions: map[string]any{kdexResourceListingExtension: other}}},
			}},
		}})
	}
	for name, other := range map[string]any{
		"one without contexts": map[string]any{"resource": "tags"},
		"another context":      map[string]any{"resource": "tags", "contexts": []any{"tenants"}},
		"one more context":     map[string]any{"resource": "tags", "contexts": []any{"vector_stores", "tenants"}},
		"an empty contexts":    map[string]any{"resource": "tags", "contexts": []any{}},
	} {
		for _, target := range []string{
			"/-/entitlements/resources/tags/names",
			"/-/entitlements/resources/tags/names?context=vector_stores:vs_x",
		} {
			f := newNamesFixture(t)
			f.withListing("/api/v1/tags", tagsListing)
			sameRoute(f, other)
			code, _ := f.get(t, target, []string{"tags:*:read"})
			assert.Equal(t, http.StatusInternalServerError, code, "%s: %s", name, target)
			assert.False(t, f.owner.hit, "%s: %s", name, target)
		}
	}

	f := newNamesFixture(t)
	f.withListing("/api/v1/tags", map[string]any{"resource": "tags", "contexts": []any{"vector_stores", "tenants"}})
	sameRoute(f, map[string]any{"resource": "tags", "contexts": []string{"tenants", "vector_stores"}})
	code, _ := f.get(t, "/-/entitlements/resources/tags/names?context=vector_stores:vs_x", []string{"tags:*:read"})
	assert.Equal(t, http.StatusOK, code, "the same contexts in another order agree")
	assert.True(t, f.owner.hit)
}

// The resource is resolved before ?context= is judged, so an unknown
// resource is a 404 whether its context is well-formed or not (#314 quad).
func TestResourceNames_UnknownResourceIs404BeforeABadContext(t *testing.T) {
	for _, ctx := range []string{"vector_stores:vs_x", "vector_stores:*", "tenants:t1@vector_stores:vs_x", "nocolon"} {
		f := newNamesFixture(t)
		code, _ := f.get(t, "/-/entitlements/resources/invoices/names?context="+url.QueryEscape(ctx), []string{"x"})
		assert.Equal(t, http.StatusNotFound, code, ctx)
	}
}

// Under a context, ?verb= keeps the names the caller can grant IN that
// context: VerifyAttenuation(held, [<ctx>@<resource>:<name>:<verb>]).
func TestResourceNames_VerbUnderContext(t *testing.T) {
	cases := []struct {
		name, context string
		held          []string
		want          []string
	}{
		{"context-less wildcard covers every context", "vector_stores:vs_x", []string{"tags:*:read"}, []string{"public", "secret", "staff"}},
		{"context-less name covers it in every context", "vector_stores:vs_y", []string{"tags:staff:read"}, []string{"staff"}},
		{"a held contextual name, in its context", "vector_stores:vs_x", []string{"vector_stores:vs_x@tags:staff:read"}, []string{"staff"}},
		{"a held contextual name, in another context", "vector_stores:vs_y", []string{"vector_stores:vs_x@tags:staff:read"}, []string{}},
		{"wildcard context and leaf", "vector_stores:vs_y", []string{"vector_stores:*@tags:*:read"}, []string{"public", "secret", "staff"}},
		{"a grant on the context resource is not a tags grant", "vector_stores:vs_x", []string{"vector_stores:*:read", "vector_stores:vs_x:all"}, []string{}},
		{"wrong verb", "vector_stores:vs_x", []string{"vector_stores:vs_x@tags:*:update"}, []string{}},
		{"verb all held", "vector_stores:vs_x", []string{"vector_stores:vs_x@tags:secret:all"}, []string{"secret"}},
		{"another leaf resource in the context", "vector_stores:vs_x", []string{"vector_stores:vs_x@files:*:read"}, []string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newNamesFixture(t)
			f.withListing("/api/v1/tags", tagsListing)
			f.ownerBody = `{"items":[{"name":"public"},{"name":"secret"},{"name":"staff"}]}`
			code, body := f.get(t, "/-/entitlements/resources/tags/names?verb=read&context="+tc.context, tc.held)
			require.Equal(t, http.StatusOK, code)
			assert.Equal(t, tc.want, names(body))

			_, body = f.get(t, "/-/entitlements/resources/tags/names?context="+tc.context, tc.held)
			assert.Equal(t, []string{"public", "secret", "staff"}, names(body), "no verb, no filter")
		})
	}
}

// heldForContext drops only grants that cannot dominate a contextual
// <ctx>@<resource>:<name>:<verb>: over every candidate here, attenuation
// against the pre-filtered list answers exactly as against the whole list,
// on a fixed table and on seeded random held sets.
func TestHeldForContext_SameAnswersAsTheWholeList(t *testing.T) {
	held := []string{
		"tags:*:read", "tags:staff:read", "tags:read", "tags::all", "tags:public:all",
		"vector_stores:vs_x@tags:staff:read", "vector_stores:*@tags:*:read", "vector_stores:vs_y@tags:*:all",
		"vector_stores:*:read", "vector_stores:vs_x:all", "vector_stores:vs_x@files:*:read",
		"tenants:t1@vector_stores:vs_x@tags:staff:read", "tenants:*@vector_stores:*@tags:*:all",
		"tags:x@tags:*:read", "users:alice@x.com@tags:*:read", "vector_stores:a@b@tags:staff:read",
		"vector_stores:@tags:*:read", "vector_stores:vs_x@tags:*:update",
		"tagsx:*:read", "tag:*:read", "tags", "tags:a:b:c", "x",
	}
	contexts := []string{"vector_stores:vs_x", "vector_stores:vs_y", "tags:x", "users:alice@x.com", "vector_stores:a@b", "t:x"}
	reqNames := []string{"staff", "public", "caf%C3%A9", "%2A", "alice@example.com", "a"}
	verbs := []string{"read", "update", "all"}
	same := func(set []string) {
		t.Helper()
		for _, c := range contexts {
			ctxResource, ctxName, _ := strings.Cut(c, ":")
			for _, v := range verbs {
				pre := heldForContext(set, "tags", ctxResource, ctxName, v)
				for _, n := range reqNames {
					req := []string{c + "@tags:" + n + ":" + v}
					_, whole := entitlements.VerifyAttenuation(set, req)
					_, filtered := entitlements.VerifyAttenuation(pre, req)
					require.Equal(t, whole, filtered, "held %q, requested %s, kept %q", set, req[0], pre)
				}
			}
		}
	}
	for i := range held {
		for j := i + 1; j <= len(held); j++ {
			same(held[i:j])
		}
	}
	r := rand.New(rand.NewPCG(314, 2))
	for range 3000 {
		same(randomHeld(r))
	}

	assert.Equal(t,
		[]string{"tags:*:read", "tags:update", "vector_stores:vs_x@tags:staff:read", "vector_stores:*@tags:*:all", "vector_stores:@tags:n:read"},
		heldForContext([]string{
			"tags:*:read", "tags:update", "vector_stores:vs_x@tags:staff:read", "vector_stores:*@tags:*:all", "vector_stores:@tags:n:read",
			"vector_stores:vs_y@tags:staff:read", "vector_stores:vs_x@tags:staff:update", "tenants:t1@vector_stores:vs_x@tags:staff:read",
			"users:vs_x@tags:*:read", "vector_stores:*:read", "vector_stores:vs_x@files:*:read", "tags:x@tags:*:read",
			"tagsx:*:read", "tags", "tags:a:b:c",
		}, "tags", "vector_stores", "vs_x", "read"),
		"kept: context-less tags grants, and one-link vector_stores contextual tags grants for read or all whose context name is vs_x or a wildcard")
}

// A listing that declares no contexts is unchanged: the same bytes and the
// same forwarded query as before #314, whatever the other params are. An
// empty contexts list declares none.
func TestResourceNames_NoContextsListingIsUnchanged(t *testing.T) {
	for _, ext := range []any{
		map[string]any{"resource": "roles"},
		map[string]any{"resource": "roles", "contexts": []any{}},
	} {
		for target, want := range map[string]struct{ body, query string }{
			"/-/entitlements/resources/roles/names": {
				`{"items":[{"name":"analysts","label":"Data Analysts"},{"name":"engineers"}],"next":"c2"}` + "\n", "limit=50"},
			"/-/entitlements/resources/roles/names?q=a&cursor=c1&limit=2&smuggled=1": {
				`{"items":[{"name":"analysts","label":"Data Analysts"},{"name":"engineers"}],"next":"c2"}` + "\n", "cursor=c1&limit=2&q=a"},
			"/-/entitlements/resources/roles/names?verb=assign": {
				`{"items":[{"name":"analysts","label":"Data Analysts"}],"next":"c2"}` + "\n", "limit=50"},
			"/-/entitlements/resources/roles/names?context=": {
				`{"items":[{"name":"analysts","label":"Data Analysts"},{"name":"engineers"}],"next":"c2"}` + "\n", "limit=50"},
		} {
			f := newNamesFixture(t)
			f.publish(map[string]ko.PathInfo{"/api/v1/roles": {
				Type: ko.FunctionPathType,
				API: ko.OpenAPI{Paths: map[string]ko.PathItem{
					"/api/v1/roles": {Get: &openapi.Operation{Extensions: map[string]any{kdexResourceListingExtension: ext}}},
				}},
			}})
			rr := f.rawGet(t, target, []string{"roles:analysts:assign"})
			assert.Equal(t, http.StatusOK, rr.Code, target)
			assert.Equal(t, want.body, rr.Body.String(), target)
			assert.Equal(t, want.query, f.owner.rawQuery, target)
		}
	}
}

// BenchmarkResourceNamesContext is the quad 2 perf lens's P2: a 200-name
// page under ?context= with ?verb=, against held sets of wildcard-named
// context-less grants for other verbs plus contextual grants in other
// stores, all on the listed resource. Each name is one VerifyAttenuation
// over what heldForContext keeps.
func BenchmarkResourceNamesContext(b *testing.B) {
	var items []string
	for i := range resourceNamesMaxLimit {
		items = append(items, fmt.Sprintf(`{"name":"n%d"}`, i))
	}
	for _, n := range []int{200, 2000} {
		var held []string
		for i := range n / 2 {
			held = append(held, fmt.Sprintf("tags:*:v%d", i), fmt.Sprintf("vector_stores:vs%d@tags:*:read", i))
		}
		held = append(held, "vector_stores:vs_x@tags:n7:read")
		f := newNamesFixture(b)
		f.withListing("/api/v1/tags", tagsListing)
		f.ownerBody = `{"items":[` + strings.Join(items, ",") + `]}`
		target := fmt.Sprintf("/-/entitlements/resources/tags/names?verb=read&context=vector_stores:vs_x&limit=%d", resourceNamesMaxLimit)
		b.Run(fmt.Sprintf("held=%d/page=%d", len(held), resourceNamesMaxLimit), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				req := httptest.NewRequest("GET", target, nil)
				req = req.WithContext(auth.SetAuthContext(req.Context(), auth.AuthContext{"sub": "tester", "entitlements": held}))
				rr := httptest.NewRecorder()
				f.mux.ServeHTTP(rr, req)
				if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"n7"`) || strings.Contains(rr.Body.String(), `"n8"`) {
					b.Fatalf("unexpected answer %d %s", rr.Code, rr.Body.String())
				}
			}
		})
	}
}

// The served contract documents ?context=, its 400s, and the empty answer
// for a contextual listing without one.
func TestResourceNames_OpenAPIDescribesContext(t *testing.T) {
	hh := &HostHandler{log: logr.Discard(), authChecker: auth.NewAuthorizationChecker(nil, logr.Discard())}
	paths := map[string]ko.PathInfo{}
	hh.resourceNamesHandler(http.NewServeMux(), paths)
	op := paths[resourceNamesPath].API.Paths[resourceNamesPath].Get
	require.NotNil(t, op)
	for _, want := range []string{"contexts", "?context=", "{items: []}", "MUST"} {
		assert.Contains(t, op.Description, want)
	}
	var ctx *openapi.Parameter
	for _, p := range op.Parameters {
		if p.Value.Name == "context" {
			ctx = p.Value
		}
	}
	require.NotNil(t, ctx, "context is a declared parameter")
	assert.Equal(t, "query", ctx.In)
	for _, want := range []string{"<ctxResource>:<ctxName>", "400", "wildcard", "@", "canonical", "contexts"} {
		assert.Contains(t, ctx.Description, want)
	}
}

// Through the owner's real gate: the listing function's own security runs
// with the caller's credentials, and the function upstream receives context.
func TestResourceNames_ContextReachesTheFunctionThroughItsGate(t *testing.T) {
	var upstreamQuery url.Values
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamQuery = r.URL.Query()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"items":[{"name":"staff"},{"name":"public"}]}`))
	}))
	t.Cleanup(upstream.Close)

	fn := gateFn("fn-tag-names", "/vector_store_names/v1", "/vector_store_names/v1/tags", `{
		"operationId": "listTagNames",
		"x-kdex-resource-listing": {"resource": "tags", "contexts": ["vector_stores"]},
		"security": [{"bearer": ["functions:/vector_store_names/v1:read"]}]
	}`)
	fn.Status.URL = upstream.URL

	hh := binderHost(t)
	publishPaths(hh, map[string]ko.PathInfo{
		fn.Spec.API.BasePath: {Type: ko.FunctionPathType, API: *ko.FromKDexAPI(&fn.Spec.API)},
	})
	mux := http.NewServeMux()
	mux.Handle("GET /vector_store_names/v1/tags", hh.reverseProxyHandler(fn, "https://test-host.example.com"))
	hh.resourceNamesHandler(mux, map[string]ko.PathInfo{})

	target := "/-/entitlements/resources/tags/names?verb=read&context=vector_stores:vs_x"
	held := heldWith("functions:/vector_store_names/v1:read", "vector_stores:vs_x@tags:staff:read")
	req := httptest.NewRequest("GET", target, nil)
	req = req.WithContext(auth.SetAuthContext(req.Context(), auth.AuthContext{"sub": "tester", "entitlements": held}))
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
	assert.Equal(t, `{"items":[{"name":"staff"}]}`+"\n", rr.Body.String())
	assert.Equal(t, "vector_stores:vs_x", upstreamQuery.Get("context"))

	// The owner's own gate still decides: without its identity, 403.
	upstreamQuery = nil
	req = httptest.NewRequest("GET", target, nil)
	req = req.WithContext(auth.SetAuthContext(req.Context(), auth.AuthContext{"sub": "tester",
		"entitlements": []string{"vector_stores:vs_x@tags:staff:read"}}))
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	assert.Equal(t, http.StatusForbidden, rr.Code)
	assert.Nil(t, upstreamQuery, "the function was not reached")

	// Without a context the function is never reached at all.
	req = httptest.NewRequest("GET", "/-/entitlements/resources/tags/names", nil)
	req = req.WithContext(auth.SetAuthContext(req.Context(), auth.AuthContext{"sub": "tester", "entitlements": held}))
	rr = httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, `{"items":[]}`+"\n", rr.Body.String())
	assert.Nil(t, upstreamQuery)
}
