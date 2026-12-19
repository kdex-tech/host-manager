package host

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/go-logr/logr"
	"github.com/golang-jwt/jwt/v5"
	entitlements "github.com/kdex-tech/entitlements/go"
	"github.com/kdex-tech/host-manager/internal/auth"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// #331: /-/check evaluates a 1-part check string that passes
// entitlements.ValidateRequirement as an opaque scope. It passes iff the
// caller holds exactly that scope -- the decision the gate makes for a
// `security` requirement of that string -- and, when not held, appears in
// neither list, like any other evaluated check that does not pass.

// TestCheck_OpaqueScopes pins the opaque-scope rule, exact match only, and is
// the gate-parity proof for #331. For each caller, /-/check's verdict on an
// opaque scope equals the verdict of the entitlements checker the gate runs
// -- VerifyParsedEntitlements on the requirement {bearer: [scope]} -- built by
// the constructor production uses (auth.NewEntitlementsCheckerFor), over the
// entitlements the production bucketing (GetParsedEntitlements) files for
// the caller, the PAT bridge's oauth2 mirror included. A near miss either
// way, a prefix, a different case, a wildcard or verbs: [all] on a resource
// never implies an opaque scope. Every row is evaluated, so a check that
// does not pass is absent from BOTH lists. The want column pins the expected
// answer, so a change that moved both sides together would still fail.
func TestCheck_OpaqueScopes(t *testing.T) {
	const scope = "vector_stores_delete"
	holding := func(held ...string) auth.AuthContext {
		return auth.AuthContext{"sub": "alice", "entitlements": held}
	}
	tests := []struct {
		name  string
		anon  []string
		ac    auth.AuthContext // nil: no auth context
		check string
		want  bool
	}{
		{"held", nil, holding(scope), scope, true},
		{"held among others", nil, holding("pages::all", "email", "vector_stores_create"), "email", true},
		{"not held", nil, holding("vector_stores_create"), scope, false},
		{"near miss: longer scope checked", nil, holding(scope), scope + "_paid", false},
		{"near miss: shorter scope checked", nil, holding(scope + "_paid"), scope, false},
		{"prefix held", nil, holding("vector_stores"), scope, false},
		{"case differs", nil, holding("Email"), "email", false},
		{"wildcard grant", nil, holding("vector_stores:*:delete", "*"), scope, false},
		{"verbs all on the resource", nil, holding("vector_stores::all"), scope, false},
		{"verbs all, star name", nil, holding("vector_stores:*:all"), scope, false},
		{"verbs all, short form", nil, holding("vector_stores:all"), scope, false},
		{"verbs all on the scope's own name", nil, holding(scope + "::all"), scope, false},
		{"held star is literal", nil, holding("*"), scope, false},
		{"star checked, star held", nil, holding("*"), "*", true},
		{"star checked, scope held", nil, holding(scope), "*", false},
		{"contextual grant does not imply it", nil, holding("vector_stores:*@tags:*:all"), scope, false},
		{"placeholder-shaped opaque scope, held", nil, holding("{scope}"), "{scope}", true},
		{"PAT bridge, held", nil, auth.AuthContext{"sub": "alice", "entitlements": []string{scope}, auth.PATBridgeClaim: true}, scope, true},
		{"PAT bridge, not held", nil, auth.AuthContext{"sub": "alice", "entitlements": []string{"vector_stores_create"}, auth.PATBridgeClaim: true}, scope, false},

		{"anonymous, scope in the anonymous set", []string{scope}, nil, scope, true},
		{"anonymous, scope not in the anonymous set", []string{"vector_stores_create"}, nil, scope, false},
		{"anonymous, no anonymous set", nil, nil, scope, false},
		{"anonymous, near miss in the anonymous set", []string{scope}, nil, scope + "_paid", false},
		{"signed in with no entitlements, scope in the anonymous set", []string{scope}, auth.AuthContext{"sub": "alice"}, scope, true},
		{"signed in with entitlements, scope only in the anonymous set", []string{scope}, holding("pages::read"), scope, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.ac != nil {
				ctx = auth.SetAuthContext(ctx, tt.ac)
			}
			// The gate's verdict, from the library directly, over the
			// entitlements the production bucketing presents.
			presented := auth.NewAuthorizationChecker(tt.anon, logr.Discard()).GetParsedEntitlements(ctx)
			ec := auth.NewEntitlementsCheckerFor(tt.anon)
			gate := ec.VerifyParsedEntitlements(presented,
				ec.ParseRequirements(entitlements.Requirements{{"bearer": {tt.check}}}))
			require.Equal(t, tt.want, gate, "the gate's verdict")

			resp, raw := runRealCheckAs(t, tt.anon, tt.ac, []string{tt.check})
			if gate {
				assert.Equal(t, []string{tt.check}, resp.Passed, "/-/check must agree with the gate")
			} else {
				assert.Empty(t, resp.Passed, "/-/check must agree with the gate")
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
		mockAC := &checkAuthChecker{allowed: map[string]bool{"email": true}}
		got := runMockCheck(t, mockAC, append([]string{"email"}, invalid...))
		assert.Equal(t, []string{"email"}, mockAC.seen, "only the valid opaque scope reaches the checker")
		assert.Equal(t, []string{"email"}, got.Passed)
	})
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
	// A `*` binding narrowed to [User] and another narrowed to [Client], each
	// to a KDexRole granting the opaque scopes vector_stores_create and
	// vector_stores_delete through `scopes:`, plus verbs: [all] on
	// vector_stores and on functions (so a caller can reach a gated
	// function).
	rules := []kdexv1alpha1.PolicyRule{
		{Scopes: []string{"vector_stores_create", "vector_stores_delete"}},
		{Resources: []string{"vector_stores"}, Verbs: []string{"all"}},
		{Resources: []string{"functions"}, Verbs: []string{"all"}},
	}
	idp := roleProviderFor(t,
		roleGrant{name: "people", subject: "*", role: "store-admin", kinds: []kdexv1alpha1.SubjectKind{kdexv1alpha1.SubjectKindUser}, rules: rules},
		roleGrant{name: "machines", subject: "*", role: "store-client", kinds: []kdexv1alpha1.SubjectKind{kdexv1alpha1.SubjectKindClient}, rules: rules},
	)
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

	// The verdict matches a real gated route (#331 quad): for a function
	// declaring S under its security schemes, /-/check passes S exactly when
	// the same credential's POST to the function answers 200. The bearer
	// JWT's `scope` claim varies: a scope without the entitlements family
	// leaves the JWT holding no entitlements, an anonymous caller on both
	// sides, so the host's anonymous set (when it has one) decides for both.
	//
	// The PAT rows include the bearer-only shape: a PAT on Authorization:
	// Bearer is bridged on every secured function, whether or not it
	// declares an apiKey* or oauth2 scheme (#331). The auth scheme is
	// case-insensitive (RFC 7235), so a PAT on `bearer` agrees too.
	t.Run("matches a real gated route", func(t *testing.T) {
		scopeClaims := []string{"openid email roles entitlements", "openid", "openid email", "openid entitlements", "openid roles"}
		shapes := []struct {
			name    string
			schemes []string
		}{
			{"bearer only", []string{"bearer"}},
			{"bearer or apiKey", []string{"bearer", "apiKeyHeader", "apiKeyQuery"}},
			{"bearer or apiKey or oauth2", []string{"bearer", "apiKeyHeader", "apiKeyQuery", "oauth2"}},
		}
		for _, shape := range shapes {
			for _, s := range []string{"vector_stores_create", "vector_stores_delete", "backoffice"} {
				granted := s != "backoffice"
				for _, withAnon := range []bool{false, true} {
					var anonymous []string
					if withAnon {
						// The function's identity grant too, so the
						// anonymous set alone can pass the gate.
						anonymous = []string{s, "functions::read"}
					}
					for _, claim := range scopeClaims {
						g := newLiveRoutesFixtureWith(t, liveRoutesOptions{
							idp:       idp,
							fnScopes:  []string{s},
							fnSchemes: shape.schemes,
							jwtClaims: jwt.MapClaims{"scope": claim},
							anonymous: anonymous,
							clients:   map[string]auth.AuthClient{clientID: {ClientID: clientID, ClientSecret: clientSecret}},
						})
						gcc, err := g.ex.LoginClient(t.Context(), clientID, clientSecret, "")
						require.NoError(t, err)
						for _, cred := range []struct {
							name, token string
							holds       bool   // the credential presents entitlements
							scheme      string // the Authorization scheme; "" is Bearer
						}{
							{"bearer jwt", g.jwt, slices.Contains(strings.Fields(claim), "entitlements"), ""},
							{"pat", g.pat, true, ""},
							{"pat, lowercase scheme", g.pat, true, "bearer"},
							{"client_credentials", gcc.AccessToken, true, ""},
							{"none", "", false, ""},
						} {
							scheme := cred.scheme
							if scheme == "" {
								scheme = "Bearer"
							}
							send := func(r *http.Request) *httptest.ResponseRecorder {
								r.Header.Set("Authorization", scheme+" "+cred.token)
								return g.serveAsBuilt(t, r)
							}
							name := fmt.Sprintf("%s/%s/anon=%v/scope=%s/%s", shape.name, s, withAnon, strings.ReplaceAll(claim, " ", "+"), cred.name)
							t.Run(name, func(t *testing.T) {
								body, err := json.Marshal(CheckRequest{Checks: []string{s}})
								require.NoError(t, err)
								w := send(httptest.NewRequest(http.MethodPost, "/-/check", bytes.NewReader(body)))
								require.Equal(t, http.StatusOK, w.Code, w.Body.String())
								var resp checkWire
								require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
								passed := slices.Contains(resp.Passed, s)
								want := (cred.holds && granted) || (!cred.holds && withAnon)
								assert.Equal(t, want, passed, "the expected verdict")

								fw := send(httptest.NewRequest(http.MethodPost, liveFnPath, nil))
								require.Contains(t, []int{http.StatusOK, http.StatusUnauthorized, http.StatusForbidden}, fw.Code, fw.Body.String())
								assert.Equal(t, fw.Code == http.StatusOK, passed,
									"/-/check must pass %s exactly when the route answers 200 (route %d)", s, fw.Code)
							})
						}
					}
				}
			}
		}
	})
}
