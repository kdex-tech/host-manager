package host

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/auth"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// roleListingProvider is an identity provider that can list roles, standing in
// for the cluster-backed scopeProvider.
type roleListingProvider struct{ roles []auth.RoleInfo }

func (roleListingProvider) FindInternal(string, string) (jwt.MapClaims, error) { return nil, nil }
func (roleListingProvider) FindInternalRolesAndEntitlements(auth.BindingSubject, *auth.BindingNames) ([]string, []string, error) {
	return nil, nil, nil
}
func (p roleListingProvider) Roles() []auth.RoleInfo { return p.roles }

var testRoles = []auth.RoleInfo{
	{
		Name:         "admin",
		Rules:        []kdexv1alpha1.PolicyRule{{Scopes: []string{"roles_create"}}},
		Entitlements: []string{"roles_create"},
	},
	{
		Name:         "viewer",
		Rules:        []kdexv1alpha1.PolicyRule{{Resources: []string{"pages"}, Verbs: []string{"read"}}},
		Entitlements: []string{"pages::read"},
	},
}

func kdexRolesMux(t *testing.T) *http.ServeMux {
	t.Helper()
	mux, _ := kdexRolesMuxLogged(t)
	return mux
}

// logLines captures what a handler logs.
type logLines struct {
	mu    sync.Mutex
	lines []string
}

func (l *logLines) count(substr string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, line := range l.lines {
		if strings.Contains(line, substr) {
			n++
		}
	}
	return n
}

func kdexRolesMuxLogged(t *testing.T) (*http.ServeMux, *logLines) {
	t.Helper()
	logged := &logLines{}
	log := funcr.New(func(prefix, args string) {
		logged.mu.Lock()
		defer logged.mu.Unlock()
		logged.lines = append(logged.lines, args)
	}, funcr.Options{})
	ex, err := auth.NewExchanger(context.Background(), auth.Config{}, nil, roleListingProvider{roles: testRoles}, nil)
	require.NoError(t, err)
	hh := &HostHandler{
		Name:          "roles-host",
		log:           log,
		scheme:        "https",
		authChecker:   auth.NewAuthorizationChecker(nil, logr.Discard()),
		authExchanger: ex,
		host: &kdexv1alpha1.KDexHostSpec{
			Routing: kdexv1alpha1.Routing{Domains: []string{"roles.example"}},
		},
	}
	mux := http.NewServeMux()
	paths := map[string]ko.PathInfo{}
	hh.kdexRolesHandler(mux, paths)
	assert.Contains(t, paths, "/-/roles", "the list must be registered so it appears in /-/openapi")
	assert.Contains(t, paths, "/-/roles/{name}")
	return mux, logged
}

// held == nil means no auth context at all (anonymous).
func getRoles(t *testing.T, mux *http.ServeMux, path string, held []string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	if held != nil {
		req = req.WithContext(auth.SetAuthContext(req.Context(), auth.AuthContext{"sub": "tester", "entitlements": held}))
	}
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, req)
	return rr
}

func roleNames(t *testing.T, rr *httptest.ResponseRecorder) []string {
	t.Helper()
	var body struct {
		Items []auth.RoleInfo `json:"items"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body), rr.Body.String())
	names := []string{}
	for _, r := range body.Items {
		names = append(names, r.Name)
	}
	return names
}

// GET /-/roles lists only the roles the caller may read: a per-role grant
// roles:<name>:read shows that role, roles::read shows them all (#231). The
// resource is the kdex-roles contract's, so a KDexRole and an app's custom
// role share one key space (#303).
func TestKDexRoles_ListIsFilteredPerRole(t *testing.T) {
	mux := kdexRolesMux(t)

	rr := getRoles(t, mux, "/-/roles", []string{"roles:viewer:read"})
	require.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, []string{"viewer"}, roleNames(t, rr))
	assert.Contains(t, rr.Header().Get("Cache-Control"), "private")

	rr = getRoles(t, mux, "/-/roles", []string{"roles::read"})
	require.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, []string{"admin", "viewer"}, roleNames(t, rr))

	var body struct {
		Items []auth.RoleInfo `json:"items"`
	}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	assert.Equal(t, testRoles, body.Items, "rules and compiled entitlements are returned as-is")

	for _, held := range [][]string{{"pages::read"}, {"roles:viewer:update"}, {"roles_list"}, {"role_assignments_read"}} {
		rr = getRoles(t, mux, "/-/roles", held)
		require.Equal(t, http.StatusOK, rr.Code, "an authenticated caller who may read no role gets an empty list")
		assert.Empty(t, roleNames(t, rr), "%v", held)
	}
}

// The kdexroles:<name>:read alias is removed (#304): it admits no role. A
// caller holding only the alias is answered like any caller who may read no
// role (an empty list, a 403 on a named role), and nothing logs the alias.
func TestKDexRoles_LegacyGrantNoLongerAdmits(t *testing.T) {
	mux, logged := kdexRolesMuxLogged(t)

	rr := getRoles(t, mux, "/-/roles", []string{"kdexroles:viewer:read"})
	require.Equal(t, http.StatusOK, rr.Code)
	assert.Empty(t, roleNames(t, rr))

	rr = getRoles(t, mux, "/-/roles", []string{"kdexroles::read"})
	require.Equal(t, http.StatusOK, rr.Code)
	assert.Empty(t, roleNames(t, rr))

	rr = getRoles(t, mux, "/-/roles", []string{"roles:viewer:read", "kdexroles:admin:read"})
	require.Equal(t, http.StatusOK, rr.Code)
	assert.Equal(t, []string{"viewer"}, roleNames(t, rr), "only roles:<name>:read admits")

	assert.Equal(t, http.StatusForbidden, getRoles(t, mux, "/-/roles/viewer", []string{"kdexroles:viewer:read"}).Code)
	assert.Equal(t, http.StatusForbidden, getRoles(t, mux, "/-/roles/viewer", []string{"kdexroles::read"}).Code)

	assert.Zero(t, logged.count("deprecated kdexroles entitlement used"))
}

// GET /-/roles/{name} decides authorization BEFORE existence, so a denial never
// tells a caller which role names exist.
func TestKDexRoles_GetByName(t *testing.T) {
	mux := kdexRolesMux(t)

	rr := getRoles(t, mux, "/-/roles/viewer", []string{"roles:viewer:read"})
	require.Equal(t, http.StatusOK, rr.Code)
	var got auth.RoleInfo
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &got))
	assert.Equal(t, testRoles[1], got)

	assert.Equal(t, http.StatusForbidden, getRoles(t, mux, "/-/roles/admin", []string{"roles:viewer:read"}).Code)
	assert.Equal(t, http.StatusForbidden, getRoles(t, mux, "/-/roles/viewer", []string{"pages::read"}).Code)
	assert.Equal(t, http.StatusForbidden, getRoles(t, mux, "/-/roles/missing", []string{"roles:viewer:read"}).Code,
		"a missing role is denied exactly like an existing one the caller may not read")
	assert.Equal(t, http.StatusNotFound, getRoles(t, mux, "/-/roles/missing", []string{"roles::read"}).Code)
	assert.Equal(t, http.StatusUnauthorized, getRoles(t, mux, "/-/roles/viewer", nil).Code)
}

// A ':' in the role name cannot name any KDexRole (Kubernetes object names
// have none). entitlements v0.7.0 errors on such an identity instead of
// matching nothing; the handler must still answer the ordinary denial, not a
// caller-triggerable 500 (the #195 class).
func TestKDexRoles_GetByNameWithColonIsDenied(t *testing.T) {
	mux := kdexRolesMux(t)
	for _, name := range []string{"a:b", "a%3Ab", "x@y:z"} {
		p := "/-/roles/" + name
		assert.Equal(t, http.StatusUnauthorized, getRoles(t, mux, p, nil).Code, "%s anonymous", p)
		for _, held := range [][]string{{"roles:viewer:read"}, {"roles::read"}} {
			assert.Equal(t, http.StatusForbidden, getRoles(t, mux, p, held).Code, "%s %v", p, held)
		}
	}
}

// The OpenAPI names the contract's grant, and no longer the removed kdexroles
// alias (#304).
func TestKDexRoles_OpenAPISecurity(t *testing.T) {
	hh := &HostHandler{log: logr.Discard(), authChecker: auth.NewAuthorizationChecker(nil, logr.Discard())}
	ex, err := auth.NewExchanger(context.Background(), auth.Config{}, nil, roleListingProvider{roles: testRoles}, nil)
	require.NoError(t, err)
	hh.authExchanger = ex
	paths := map[string]ko.PathInfo{}
	hh.kdexRolesHandler(http.NewServeMux(), paths)
	for _, p := range []string{kdexRolesPath, kdexRolePath} {
		op := paths[p].API.Paths[p].Get
		require.NotNil(t, op, p)
		require.NotNil(t, op.Security, p)
		assert.Equal(t, []string{"roles:{name}:read"}, (*op.Security)[0]["bearer"], p)
		assert.Contains(t, op.Description, "roles:<name>:read", p)
		assert.NotContains(t, op.Description, "kdexroles", p)
		assert.NotContains(t, op.Description, "deprecated", p)
	}
	assert.NotNil(t, paths[kdexRolePath].API.Paths[kdexRolePath].Get.Responses.Status(403),
		"a denied /-/roles/{name} is a 403")
}

// With auth disabled (no checker) there is nothing to gate the listing on, so
// the endpoints are not registered at all.
func TestKDexRoles_NotRegisteredWithoutAuth(t *testing.T) {
	hh := &HostHandler{log: logr.Discard()}
	mux := http.NewServeMux()
	paths := map[string]ko.PathInfo{}
	hh.kdexRolesHandler(mux, paths)
	assert.Empty(t, paths)
	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("GET", "/-/roles", nil))
	assert.Equal(t, http.StatusNotFound, rr.Code)
}
