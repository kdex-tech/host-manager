package host

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	openapi "github.com/getkin/kin-openapi/openapi3"
	"github.com/go-logr/logr"
	entitlements "github.com/kdex-tech/entitlements/go"
	"github.com/kdex-tech/host-manager/internal/auth"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

func catalogFixture(t *testing.T) *http.ServeMux {
	t.Helper()
	hh := &HostHandler{
		log:         logr.Discard(),
		scheme:      "https",
		authChecker: auth.NewAuthorizationChecker(nil, logr.Discard()),
		host: &kdexv1alpha1.KDexHostSpec{
			Routing: kdexv1alpha1.Routing{Domains: []string{"catalog.example"}},
		},
		registeredPaths: map[string]ko.PathInfo{
			// A page contributes the implicit identity requirement pages/read.
			"/docs": {Type: ko.PagePathType, API: ko.OpenAPI{BasePath: "/docs"}},
			// A function contributes functions/read (its implicit identity),
			// every security entry, and every x-kdex-entitlements entry.
			"/api/v1/roles/{key}": {
				Type: ko.FunctionPathType,
				API: ko.OpenAPI{
					BasePath: "/api/v1/roles",
					Paths: map[string]ko.PathItem{
						"/api/v1/roles/{key}": {
							Put: &openapi.Operation{
								Security: &openapi.SecurityRequirements{
									{"bearer": {"roles:{key}:assign", "roles_create"}},
									{"apiKeyHeader": {"roles:{key}:assign"}},
								},
								Extensions: map[string]any{
									"x-kdex-entitlements": []any{"users:{id}:update_roles", "a:b:c:d"},
								},
							},
						},
					},
				},
			},
			// A contextual requirement contributes its LEAF pair (#277): tags
			// in a vector store declare tags/read and tags/update, never a
			// vector_stores pair.
			"/api/v1/stores/{vs}/tags/{tag}": {
				Type: ko.FunctionPathType,
				API: ko.OpenAPI{
					BasePath: "/api/v1/stores",
					Paths: map[string]ko.PathItem{
						"/api/v1/stores/{vs}/tags/{tag}": {
							Get: &openapi.Operation{
								Security: &openapi.SecurityRequirements{{"bearer": {"vector_stores:{vs}@tags:{tag}:read"}}},
							},
							Put: &openapi.Operation{
								Extensions: map[string]any{
									"x-kdex-entitlements": []any{"vector_stores:{vs}@tags:{tag}:update"},
								},
							},
						},
					},
				},
			},
			// A host system path contributes its declared security.
			"/-/apitokens/mint": {
				Type: ko.SystemPathType,
				API: ko.OpenAPI{
					Paths: map[string]ko.PathItem{
						"/-/apitokens/mint": {
							Post: &openapi.Operation{
								Security: &openapi.SecurityRequirements{{"bearer": {"apitokens:mint"}}},
							},
						},
					},
				},
			},
		},
	}
	mux := http.NewServeMux()
	paths := map[string]ko.PathInfo{}
	// Publish the literal's paths the production way, so the catalog's
	// declared set is derived from them.
	publishPaths(hh, hh.registeredPaths)
	hh.entitlementCatalogHandler(mux, paths)
	assert.Contains(t, paths, entitlementCatalogPath, "the catalog must appear in /-/openapi")
	return mux
}

// catalogVerb and catalogContext re-declare the production wire types on
// purpose: decoding into independent structs pins the JSON shape, so do not
// replace them with catalogVerbChoice / catalogContextChoice.
type catalogVerb struct {
	Verb     string           `json:"verb"`
	All      *bool            `json:"all,omitempty"`
	Names    []string         `json:"names,omitempty"`
	Contexts []catalogContext `json:"contexts,omitempty"`
}

type catalogContext struct {
	Context string   `json:"context"`
	All     bool     `json:"all"`
	Names   []string `json:"names,omitempty"`
}

type catalogBody struct {
	Resources []struct {
		Resource string        `json:"resource"`
		Verbs    []catalogVerb `json:"verbs"`
	} `json:"resources"`
	Scopes []string `json:"scopes"`
}

// authedGet serves GET target on h as an authenticated caller holding held;
// nil held sends no auth context (an anonymous caller).
func authedGet(h http.Handler, target string, held []string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("GET", target, nil)
	if held != nil {
		req = req.WithContext(auth.SetAuthContext(req.Context(), auth.AuthContext{"sub": "tester", "entitlements": held}))
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func getCatalog(t *testing.T, mux *http.ServeMux, query string, held []string) (int, catalogBody) {
	t.Helper()
	rr := authedGet(mux, entitlementCatalogPath+query, held)
	var body catalogBody
	if rr.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body), rr.Body.String())
		assert.Contains(t, rr.Header().Get("Cache-Control"), "private")
	}
	return rr.Code, body
}

func flatten(b catalogBody) map[string]catalogVerb {
	out := map[string]catalogVerb{}
	for _, r := range b.Resources {
		for _, v := range r.Verbs {
			out[r.Resource+"/"+v.Verb] = v
		}
	}
	return out
}

// ?all=true is the unclamped catalog: every (resource, verb) and every scope
// the site declares it checks. Names -- placeholders included -- are not part
// of it, and a malformed declaration is skipped, not reported as a scope.
func TestEntitlementCatalog_Unclamped(t *testing.T) {
	code, body := getCatalog(t, catalogFixture(t), "?all=true", nil)
	require.Equal(t, http.StatusOK, code, "the unclamped catalog says no more than /-/openapi, which is public")

	got := map[string]bool{}
	for k, v := range flatten(body) {
		got[k] = true
		assert.Nil(t, v.All, "%s: no clamp fields when unclamped", k)
		assert.Empty(t, v.Names, "%s", k)
		assert.Empty(t, v.Contexts, "%s: no contexts when unclamped, only the leaf pair", k)
	}
	assert.Equal(t, map[string]bool{
		"apitokens/mint":     true,
		"functions/read":     true,
		"pages/read":         true,
		"roles/assign":       true,
		"tags/read":          true,
		"tags/update":        true,
		"users/update_roles": true,
	}, got, "a contextual requirement declares its leaf pair; a:b:c:d (opaque) is skipped")
	assert.Equal(t, []string{"roles_create"}, body.Scopes)

	var order []string
	for _, r := range body.Resources {
		order = append(order, r.Resource)
	}
	assert.Equal(t, []string{"apitokens", "functions", "pages", "roles", "tags", "users"}, order, "resources are sorted")
}

// A held contextual grant is offered under its context chain (#277, ruling
// R2). The top-level all/names stay context-less only; contexts carry the
// held chain verbatim, "all" when the leaf dominates <ctx>@tags:*:<verb>, else
// the specific leaf names, merged per context and sorted by context.
func TestEntitlementCatalog_Contextual(t *testing.T) {
	tests := []struct {
		name string
		held []string
		want map[string]catalogVerb // tags/<verb> entries only; absent = no entry
	}{
		{
			name: "contextual wildcard leaf only",
			held: []string{"vector_stores:vs_x@tags:*:read"},
			want: map[string]catalogVerb{
				"tags/read": {Verb: "read", All: new(false), Contexts: []catalogContext{
					{Context: "vector_stores:vs_x", All: true},
				}},
			},
		},
		{
			name: "contextual specific leaf names",
			held: []string{"vector_stores:vs_x@tags:staff:read"},
			want: map[string]catalogVerb{
				"tags/read": {Verb: "read", All: new(false), Contexts: []catalogContext{
					{Context: "vector_stores:vs_x", Names: []string{"staff"}},
				}},
			},
		},
		{
			name: "wildcard context with verb all covers every declared tags verb",
			held: []string{"vector_stores:*@tags:*:all"},
			want: map[string]catalogVerb{
				"tags/read": {Verb: "read", All: new(false), Contexts: []catalogContext{
					{Context: "vector_stores:*", All: true},
				}},
				"tags/update": {Verb: "update", All: new(false), Contexts: []catalogContext{
					{Context: "vector_stores:*", All: true},
				}},
			},
		},
		{
			name: "same context merges, all wins over names, contexts sorted",
			held: []string{
				"vector_stores:vs_y@tags:beta:read",
				"vector_stores:vs_x@tags:b:read",
				"vector_stores:vs_y@tags:alpha:read",
				"vector_stores:vs_x@tags:*:all",
				"vector_stores:vs_y@tags:beta:read",
			},
			want: map[string]catalogVerb{
				"tags/read": {Verb: "read", All: new(false), Contexts: []catalogContext{
					{Context: "vector_stores:vs_x", All: true},
					{Context: "vector_stores:vs_y", Names: []string{"alpha", "beta"}},
				}},
				"tags/update": {Verb: "update", All: new(false), Contexts: []catalogContext{
					{Context: "vector_stores:vs_x", All: true},
				}},
			},
		},
		{
			// A context-less grant covers every context, so a contextual
			// offer it already dominates is suppressed (by Dominates): the
			// top-level all/names already say it.
			name: "context-less grant suppresses the contexts it dominates",
			held: []string{
				"tags:*:read",
				"vector_stores:vs_x@tags:*:read",
				"tags:staff:update",
				"vector_stores:vs_x@tags:staff:update",
				"vector_stores:vs_x@tags:other:update",
			},
			want: map[string]catalogVerb{
				"tags/read": {Verb: "read", All: new(true)},
				"tags/update": {Verb: "update", All: new(false), Names: []string{"staff"}, Contexts: []catalogContext{
					{Context: "vector_stores:vs_x", Names: []string{"other"}},
				}},
			},
		},
		{
			name: "a grant on the context resource is not a tags grant",
			held: []string{"vector_stores:*:read", "vector_stores:vs_x:all"},
			want: map[string]catalogVerb{},
		},
		{
			name: "multi-level chain is kept verbatim",
			held: []string{"tenants:t1@vector_stores:vs_x@tags:a:read"},
			want: map[string]catalogVerb{
				"tags/read": {Verb: "read", All: new(false), Contexts: []catalogContext{
					{Context: "tenants:t1@vector_stores:vs_x", Names: []string{"a"}},
				}},
			},
		},
		{
			name: "a context name may carry an at sign",
			held: []string{"users:alice@x.com@tags:*:read"},
			want: map[string]catalogVerb{
				"tags/read": {Verb: "read", All: new(false), Contexts: []catalogContext{
					{Context: "users:alice@x.com", All: true},
				}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, body := getCatalog(t, catalogFixture(t), "", tt.held)
			require.Equal(t, http.StatusOK, code)
			got := map[string]catalogVerb{}
			for k, v := range flatten(body) {
				if strings.HasPrefix(k, "tags/") {
					got[k] = v
				}
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

// Every offered context is one VerifyAttenuation accepts against the held set:
// the catalog never offers more than a save-time check would accept.
func TestEntitlementCatalog_ContextualOffersAttenuate(t *testing.T) {
	held := []string{
		"vector_stores:*@tags:*:all",
		"tenants:t1@vector_stores:vs_x@tags:a:read",
		"vector_stores:vs_y@tags:staff:update",
	}
	code, body := getCatalog(t, catalogFixture(t), "", held)
	require.Equal(t, http.StatusOK, code)
	var offered []string
	for _, r := range body.Resources {
		for _, v := range r.Verbs {
			for _, c := range v.Contexts {
				if c.All {
					offered = append(offered, c.Context+"@"+r.Resource+":*:"+v.Verb)
				}
				for _, n := range c.Names {
					offered = append(offered, c.Context+"@"+r.Resource+":"+n+":"+v.Verb)
				}
			}
		}
	}
	require.NotEmpty(t, offered)
	offender, ok := entitlements.VerifyAttenuation(held, offered)
	assert.True(t, ok, "offered %q, which the held set does not dominate", offender)
}

// The wire shape is additive: a caller holding only context-less grants gets
// byte-identical JSON to before contexts existed (contexts omitted when
// empty), and a contextual hold adds contexts with all always present.
func TestEntitlementCatalog_WireGolden(t *testing.T) {
	raw := func(held []string) string {
		t.Helper()
		req := httptest.NewRequest("GET", entitlementCatalogPath, nil)
		req = req.WithContext(auth.SetAuthContext(req.Context(), auth.AuthContext{"sub": "tester", "entitlements": held}))
		rr := httptest.NewRecorder()
		catalogFixture(t).ServeHTTP(rr, req)
		require.Equal(t, http.StatusOK, rr.Code)
		return rr.Body.String()
	}

	t.Run("context-less hold is byte-identical", func(t *testing.T) {
		got := raw([]string{
			"roles:analysts:assign",
			"roles:engineers:all",
			"pages::read",
			"functions:/api/v1/roles:read",
			"users:*:update_roles",
			"roles_create",
			"unrelated_scope",
		})
		// The same held set and bytes as before #277: this subtest passes
		// unchanged against the pre-contexts code, pinning the wire shape.
		assert.Equal(t, `{"resources":[`+
			`{"resource":"functions","verbs":[{"verb":"read","all":false,"names":["/api/v1/roles"]}]},`+
			`{"resource":"pages","verbs":[{"verb":"read","all":true}]},`+
			`{"resource":"roles","verbs":[{"verb":"assign","all":false,"names":["analysts","engineers"]}]},`+
			`{"resource":"users","verbs":[{"verb":"update_roles","all":true}]}`+
			`],"scopes":["roles_create"]}`+"\n", got)
	})

	t.Run("contextual hold adds contexts", func(t *testing.T) {
		got := raw([]string{
			"vector_stores:vs_y@tags:staff:read",
			"vector_stores:vs_x@tags:*:read",
			"vector_stores:vs_y@tags:alpha:read",
		})
		assert.Equal(t, `{"resources":[`+
			`{"resource":"tags","verbs":[{"verb":"read","all":false,"contexts":[`+
			`{"context":"vector_stores:vs_x","all":true},`+
			`{"context":"vector_stores:vs_y","all":false,"names":["alpha","staff"]}`+
			`]}],"contextual":["vector_stores"]}`+
			`],"scopes":[]}`+"\n", got)
	})
}

// The default catalog is clamped to what the caller holds (the token's
// entitlements, the set mint_token attenuates against): a pair appears only
// when some held entitlement dominates it for some name; "all" when one
// dominates it for every name; otherwise the specific names held.
func TestEntitlementCatalog_ClampedToCaller(t *testing.T) {
	held := []string{
		"roles:analysts:assign",
		"roles:engineers:all", // verb "all" dominates assign
		"pages::read",
		"functions:/api/v1/roles:read",
		"users:*:update_roles",
		"roles_create",
		"unrelated_scope",
	}
	code, body := getCatalog(t, catalogFixture(t), "", held)
	require.Equal(t, http.StatusOK, code)

	got := flatten(body)
	assert.Equal(t, map[string]catalogVerb{
		"roles/assign":       {Verb: "assign", All: new(false), Names: []string{"analysts", "engineers"}},
		"pages/read":         {Verb: "read", All: new(true)},
		"functions/read":     {Verb: "read", All: new(false), Names: []string{"/api/v1/roles"}},
		"users/update_roles": {Verb: "update_roles", All: new(true)},
	}, got, "apitokens/mint is not held, so it is absent")
	assert.Equal(t, []string{"roles_create"}, body.Scopes, "only declared scopes the caller holds exactly")
}

func TestEntitlementCatalog_ClampedNeedsACaller(t *testing.T) {
	code, _ := getCatalog(t, catalogFixture(t), "", nil)
	assert.Equal(t, http.StatusUnauthorized, code)
}

// The catalog is derived from the real role routes: /-/roles declares the
// contract's roles/read, /-/rolebindings the opaque role_assignments_read,
// and the deprecated kdexroles alias is never advertised (#303 quad).
func TestEntitlementCatalog_RoleRoutes(t *testing.T) {
	ex, err := auth.NewExchanger(context.Background(), auth.Config{}, nil, roleListingProvider{roles: testRoles}, nil)
	require.NoError(t, err)
	hh := &HostHandler{
		log:           logr.Discard(),
		authChecker:   auth.NewAuthorizationChecker(nil, logr.Discard()),
		authExchanger: ex,
	}
	mux := http.NewServeMux()
	paths := map[string]ko.PathInfo{}
	hh.kdexRolesHandler(mux, paths)
	hh.roleBindingsHandler(mux, paths)

	pairs, scopes, _ := declaredEntitlements(paths)
	require.Contains(t, pairs, rolesResource)
	assert.Contains(t, pairs[rolesResource], rolesVerb)
	assert.Contains(t, scopes, roleAssignmentsReadScope)
	assert.NotContains(t, pairs, legacyRolesResource, "the deprecated alias is accepted, never declared")
}
