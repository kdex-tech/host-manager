package host

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-logr/logr"
	entitlements "github.com/kdex-tech/entitlements/go"
	"github.com/kdex-tech/host-manager/internal"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/cache"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

// #331: /-/check evaluates a 1-part check string that passes
// entitlements.ValidateRequirement as an opaque scope. It passes iff the
// caller holds exactly that scope -- the decision the gate makes for a
// `security` requirement of that string -- and, when not held, appears in
// neither list, like any other evaluated check that does not pass.

// runRealCheckAs POSTs checks to /-/check against the REAL authorization
// checker, built with the host's anonymous entitlements anon, as the caller
// ac (nil: no auth context at all, an anonymous visitor).
func runRealCheckAs(t *testing.T, anon []string, ac auth.AuthContext, checks []string) (checkWire, map[string]json.RawMessage) {
	t.Helper()

	cacheManager, err := cache.NewCacheManager("", "foo", nil)
	require.NoError(t, err)
	hh := NewHostHandler(nil, "test-host", "default", logr.Discard(), cacheManager)
	hh.authChecker = auth.NewAuthorizationChecker(anon, logr.Discard())

	reqBody, err := json.Marshal(CheckRequest{Checks: checks})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/-/check", bytes.NewBuffer(reqBody))
	if ac != nil {
		req = req.WithContext(auth.SetAuthContext(req.Context(), ac))
	}
	w := httptest.NewRecorder()

	hh.CheckHandler(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	body := w.Body.Bytes()
	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(body, &raw))
	var resp checkWire
	require.NoError(t, json.Unmarshal(body, &resp))
	require.NotNil(t, resp.Passed, "passed must be a non-nil array")
	return resp, raw
}

// TestCheck_OpaqueScopes pins the opaque-scope rule: exact match only. A near
// miss either way, a prefix, a different case, a wildcard or verbs: [all] on
// a resource never implies an opaque scope. Every row is evaluated, so a
// check that does not pass is absent from BOTH lists.
func TestCheck_OpaqueScopes(t *testing.T) {
	tests := []struct {
		name  string
		held  []string
		check string
		pass  bool
	}{
		{"exact match", []string{"vector_stores_delete"}, "vector_stores_delete", true},
		{"exact match among others", []string{"pages::all", "email", "vector_stores_create"}, "email", true},
		{"not held", []string{"vector_stores_create"}, "vector_stores_delete", false},
		{"near miss: longer scope checked", []string{"vector_stores_delete"}, "vector_stores_delete_paid", false},
		{"near miss: shorter scope checked", []string{"vector_stores_delete_paid"}, "vector_stores_delete", false},
		{"prefix held", []string{"vector_stores"}, "vector_stores_delete", false},
		{"case differs", []string{"Email"}, "email", false},
		{"verbs all on the resource", []string{"vector_stores::all"}, "vector_stores_delete", false},
		{"verbs all, star name", []string{"vector_stores:*:all"}, "vector_stores_delete", false},
		{"verbs all, short form", []string{"vector_stores:all"}, "vector_stores_delete", false},
		{"verbs all on the scope's own name", []string{"vector_stores_delete::all"}, "vector_stores_delete", false},
		{"held star is literal", []string{"*"}, "vector_stores_delete", false},
		{"star checked, star held", []string{"*"}, "*", true},
		{"star checked, scope held", []string{"vector_stores_delete"}, "*", false},
		{"contextual grant does not imply it", []string{"vector_stores:*@tags:*:all"}, "vector_stores_delete", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, raw := runRealCheck(t, tt.held, []string{tt.check})
			if tt.pass {
				assert.Equal(t, []string{tt.check}, resp.Passed)
			} else {
				assert.Empty(t, resp.Passed)
			}
			assert.NotContains(t, raw, "unsupported", "an opaque scope is evaluated, never unsupported")
		})
	}
}

// TestCheck_InvalidOpaqueStringsStayUnsupported: a 1-part string that
// entitlements.ValidateRequirement rejects (empty, whitespace, control
// characters) is not an opaque scope; it stays unsupported, even for a caller
// holding it verbatim, and never reaches the checker. (Invalid UTF-8 cannot
// arrive: encoding/json decodes it to U+FFFD, a valid opaque character.)
func TestCheck_InvalidOpaqueStringsStayUnsupported(t *testing.T) {
	invalid := []string{
		"",
		"vector stores",
		"email\n",
		"tab\x09scope",
		"bad\x01scope",
		"nbsp\u00a0scope",
	}
	for _, s := range invalid {
		require.Error(t, entitlements.ValidateRequirement(s), "precondition: %q is invalid", s)
	}

	resp, _ := runRealCheck(t, invalid, invalid)
	assert.Empty(t, resp.Passed)
	assert.Len(t, unsupportedOf(resp), len(invalid))

	t.Run("never reaches the checker", func(t *testing.T) {
		cacheManager, err := cache.NewCacheManager("", "foo", nil)
		require.NoError(t, err)
		hh := NewHostHandler(nil, "test-host", "default", logr.Discard(), cacheManager)
		mockAC := &checkAuthChecker{allowed: map[string]bool{"email": true}}
		hh.authChecker = mockAC

		reqBody, err := json.Marshal(CheckRequest{Checks: append([]string{"email"}, invalid...)})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/-/check", bytes.NewBuffer(reqBody))
		w := httptest.NewRecorder()
		hh.CheckHandler(w, req)
		require.Equal(t, http.StatusOK, w.Code)

		assert.Equal(t, []string{"email"}, mockAC.seen, "only the valid opaque scope reaches the checker")
		var got checkWire
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &got))
		assert.Equal(t, []string{"email"}, got.Passed)
	})
}

// TestCheck_OpaqueScopesMatchTheGate is the gate-parity proof for #331: for
// each caller, /-/check's verdict on an opaque scope equals the verdict of
// the entitlements checker the gate runs -- VerifyEntitlements on the
// requirement {bearer: [scope]} -- built exactly as NewAuthorizationChecker
// builds it (the host's anonymous entitlements, the default scheme, no
// grant-ready default), over the entitlements the caller presents in the
// bearer bucket. The want column pins the expected answer, so a change that
// moved both sides together would still fail.
func TestCheck_OpaqueScopesMatchTheGate(t *testing.T) {
	const scope = "vector_stores_delete"
	tests := []struct {
		name  string
		anon  []string
		ac    auth.AuthContext // nil: no auth context
		check string
		want  bool
	}{
		{"held", nil, auth.AuthContext{"sub": "alice", "entitlements": []string{scope}}, scope, true},
		{"not held", nil, auth.AuthContext{"sub": "alice", "entitlements": []string{"vector_stores_create"}}, scope, false},
		{"near miss", nil, auth.AuthContext{"sub": "alice", "entitlements": []string{scope}}, scope + "_paid", false},
		{"wildcard grant", nil, auth.AuthContext{"sub": "alice", "entitlements": []string{"vector_stores:*:delete", "*"}}, scope, false},
		{"verbs all on a resource", nil, auth.AuthContext{"sub": "alice", "entitlements": []string{"vector_stores::all"}}, scope, false},
		{"placeholder-shaped opaque scope, held", nil, auth.AuthContext{"sub": "alice", "entitlements": []string{"{scope}"}}, "{scope}", true},

		{"anonymous, scope in the anonymous set", []string{scope}, nil, scope, true},
		{"anonymous, scope not in the anonymous set", []string{"vector_stores_create"}, nil, scope, false},
		{"anonymous, no anonymous set", nil, nil, scope, false},
		{"anonymous, near miss in the anonymous set", []string{scope}, nil, scope + "_paid", false},
		{"signed in with no entitlements, scope in the anonymous set", []string{scope}, auth.AuthContext{"sub": "alice"}, scope, true},
		{"signed in with entitlements, scope only in the anonymous set", []string{scope}, auth.AuthContext{"sub": "alice", "entitlements": []string{"pages::read"}}, scope, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The gate's verdict, from the library directly.
			presented := entitlements.Entitlements{}
			if tt.ac != nil {
				if held, _ := tt.ac.GetEntitlements(); len(held) > 0 {
					presented["bearer"] = held
				}
			}
			gate := entitlements.NewEntitlementsChecker(tt.anon, "", false).
				VerifyEntitlements(presented, entitlements.Requirements{{"bearer": {tt.check}}})
			require.Equal(t, tt.want, gate, "the gate's verdict")

			resp, raw := runRealCheckAs(t, tt.anon, tt.ac, []string{tt.check})
			assert.Equal(t, gate, len(resp.Passed) == 1 && resp.Passed[0] == tt.check,
				"/-/check must agree with the gate; passed=%v", resp.Passed)
			assert.NotContains(t, raw, "unsupported")
		})
	}
}

// TestCheck_OpaqueScopeFromAKDexRole: an opaque scope granted through a
// KDexRole's `scopes:` list reaches /-/check end to end, through the
// production gate (WithAuthentication, and WithAPITokenIdentity for the PAT),
// the REAL role provider and the live grant resolve (#313), on every token
// path: a bearer JWT, the same JWT as the session cookie, a PAT, and a
// client_credentials token from Exchanger.LoginClient. A verbs: [all] rule on
// the resource in the same role grants none of the opaque scopes.
func TestCheck_OpaqueScopeFromAKDexRole(t *testing.T) {
	const (
		clientID     = "svc-client"
		clientSecret = "s3cret"
	)
	idp := opaqueScopeRoleProvider(t)
	f := newLiveRoutesFixtureWith(t, liveRoutesOptions{
		idp:      idp,
		fnScopes: []string{},
		clients:  map[string]auth.AuthClient{clientID: {ClientID: clientID, ClientSecret: clientSecret}},
	})

	cc, err := f.ex.LoginClient(t.Context(), clientID, clientSecret, "")
	require.NoError(t, err)
	require.NotContains(t, liveClaims(t, cc.AccessToken), "entitlements", "precondition: the client_credentials token is thin")

	checks := []string{
		"vector_stores_create",      // role scope -> pass
		"vector_stores_delete",      // role scope -> pass
		"vector_stores_delete_paid", // near miss: not granted -> neither list
		"backoffice",                // not granted; vector_stores verbs: [all] does not imply it
		"vector_stores:vs1:delete",  // via vector_stores verbs: [all] -> pass
		"pages:read",                // 2-part short form -> unsupported
	}
	want := []string{"vector_stores_create", "vector_stores_delete", "vector_stores:vs1:delete"}

	post := func() *http.Request {
		body, err := json.Marshal(CheckRequest{Checks: checks})
		require.NoError(t, err)
		return httptest.NewRequest(http.MethodPost, "/-/check", bytes.NewReader(body))
	}
	assertResp := func(t *testing.T, w *httptest.ResponseRecorder) {
		t.Helper()
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var resp checkWire
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		assert.ElementsMatch(t, want, resp.Passed)
		assert.Equal(t, []string{"pages:read"}, unsupportedOf(resp))
	}

	t.Run("bearer jwt", func(t *testing.T) { assertResp(t, f.serve(t, post(), f.jwt)) })
	t.Run("pat", func(t *testing.T) { assertResp(t, f.serve(t, post(), f.pat)) })
	t.Run("client_credentials", func(t *testing.T) { assertResp(t, f.serve(t, post(), cc.AccessToken)) })
	t.Run("session cookie", func(t *testing.T) {
		mux := http.NewServeMux()
		f.hh.checkHandler(mux, map[string]ko.PathInfo{})
		r := post()
		r.AddCookie(&http.Cookie{Name: f.cfg.CookieName, Value: f.jwt})
		w := httptest.NewRecorder()
		f.cfg.WithAuthentication(f.ex)(mux).ServeHTTP(w, r)
		assertResp(t, w)
	})
}

// opaqueScopeRoleProvider is the REAL role provider over a fake client: a
// `*` binding narrowed to [User] and another narrowed to [Client], each to a
// KDexRole granting the opaque scopes vector_stores_create and
// vector_stores_delete through `scopes:` plus verbs: [all] on vector_stores.
func opaqueScopeRoleProvider(t *testing.T) auth.InternalIdentityProvider {
	t.Helper()
	s := runtime.NewScheme()
	require.NoError(t, corev1.AddToScheme(s))
	require.NoError(t, kdexv1alpha1.AddToScheme(s))

	rules := []kdexv1alpha1.PolicyRule{
		{Scopes: []string{"vector_stores_create", "vector_stores_delete"}},
		{Resources: []string{"vector_stores"}, Verbs: []string{"all"}},
	}
	var objs []client.Object
	for _, b := range []struct {
		name, role string
		kind       kdexv1alpha1.SubjectKind
	}{
		{"people", "store-admin", kdexv1alpha1.SubjectKindUser},
		{"machines", "store-client", kdexv1alpha1.SubjectKindClient},
	} {
		objs = append(objs,
			&kdexv1alpha1.KDexRoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: b.name, Namespace: kindsNamespace},
				Spec: kdexv1alpha1.KDexRoleBindingSpec{
					HostRef:      corev1.LocalObjectReference{Name: kindsHost},
					Subject:      "*",
					Roles:        []string{b.role},
					SubjectKinds: []kdexv1alpha1.SubjectKind{b.kind},
				},
			},
			&kdexv1alpha1.KDexRole{
				ObjectMeta: metav1.ObjectMeta{Name: b.role, Namespace: kindsNamespace},
				Spec: kdexv1alpha1.KDexRoleSpec{
					HostRef: corev1.LocalObjectReference{Name: kindsHost},
					Rules:   rules,
				},
			})
	}
	byHost := func(o client.Object) []string {
		switch v := o.(type) {
		case *kdexv1alpha1.KDexRoleBinding:
			return []string{v.Spec.HostRef.Name}
		case *kdexv1alpha1.KDexRole:
			return []string{v.Spec.HostRef.Name}
		}
		return nil
	}
	c := fake.NewClientBuilder().WithScheme(s).
		WithIndex(&kdexv1alpha1.KDexRoleBinding{}, internal.HOST_INDEX_KEY, byHost).
		WithIndex(&kdexv1alpha1.KDexRole{}, internal.HOST_INDEX_KEY, byHost).
		WithObjects(objs...).Build()

	sp, err := auth.NewRoleProvider(context.Background(), c, kindsHost, kindsNamespace, nil)
	require.NoError(t, err)
	return sp
}
