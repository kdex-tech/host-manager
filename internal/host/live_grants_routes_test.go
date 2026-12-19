package host

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	openapi "github.com/getkin/kin-openapi/openapi3"
	"github.com/go-logr/logr"
	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/dmapper"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/keys"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// The routes that read a caller's grants, served the way production serves
// them (the global WithAuthentication gate, and WithAPITokenIdentity where a
// route opts in), for a host token that carries no grants (#313): each must
// see the grants the host resolves live, the backend Lookup's grant folded in
// by the host claimMappings included.

const (
	liveHost     = "https://live.example"
	liveFnPath   = "/api/v1/vs"
	liveVSGrant  = "vector_stores:vs1:read"
	liveFnGrant  = "functions:" + liveFnPath + ":read"
	liveRoleName = "member"
)

// liveRoutesFixture is a host whose claimMappings fold the backend Lookup's
// vs_entitlements into entitlements, as knowdrive-site's do.
type liveRoutesFixture struct {
	hh       *HostHandler
	cfg      *auth.Config
	ex       *auth.Exchanger
	tm       *apitoken.TokenManager
	jwt, pat string
	fat      *string
	// validator, when set, replaces the function proxy's PAT validator
	// (KDexFunctionHandler.validatorOverride), so a test can count the
	// validations a request costs.
	validator patValidator
}

func newLiveRoutesFixture(t *testing.T) *liveRoutesFixture {
	t.Helper()
	return newLiveRoutesFixtureWith(t, liveRoutesOptions{
		idp: stubInternalIdentityProvider{
			roles:    []string{liveRoleName},
			ents:     []string{liveFnGrant},
			resolved: jwt.MapClaims{"vs_entitlements": []any{liveVSGrant}},
		},
		fnScopes: []string{liveVSGrant},
	})
}

// liveRoutesOptions varies a liveRoutesFixture: its identity provider, any
// host claimMappings beyond the backend fold, the function's scopes and
// claimMappings, and claims the bearer JWT carries beyond its identity.
type liveRoutesOptions struct {
	idp          auth.InternalIdentityProvider
	hostMappings []dmapper.MappingRule
	fnScopes     []string
	// fnSchemes, when set, declares fnScopes as one security alternative
	// per scheme, instead of under oauth2, bearer and the apiKey schemes.
	fnSchemes  []string
	fnMappings []dmapper.MappingRule
	jwtClaims  jwt.MapClaims
	anonymous  []string
	// clients are the host's configured auth clients, so a test can mint a
	// real client_credentials token (Exchanger.LoginClient).
	clients map[string]auth.AuthClient
}

func newLiveRoutesFixtureWith(t *testing.T, o liveRoutesOptions) *liveRoutesFixture {
	t.Helper()
	logf.SetLogger(logr.Discard())
	if o.clients == nil {
		o.clients = map[string]auth.AuthClient{}
	}
	cm, err := cache.NewCacheManager("", "live-routes-test", nil)
	require.NoError(t, err)
	tm, err := apitoken.NewTokenManager(liveHost, apitoken.GenerateDevmodeKeyPair(),
		cm.GetCache("revocation", cache.CacheOptions{}))
	require.NoError(t, err)
	cfg, err := auth.NewConfigBuilder().
		WithAuthClientLoader(func() (map[string]auth.AuthClient, error) {
			return maps.Clone(o.clients), nil
		}).
		WithKeyLoader(func() (*keys.KeyPairs, error) { return keys.GenerateECDSAKeyPair(), nil }).
		WithOIDCClientConfigLoader(func() (*auth.OIDCClientConfig, error) { return nil, nil }).
		WithAPITokenManagerLoader(func() (*apitoken.TokenManager, error) { return tm, nil }).
		WithAudience(liveHost).WithIssuer(liveHost).WithDevMode(true).WithCacheManager(cm).
		Build(&kdexv1alpha1.Auth{ClaimMappings: append([]dmapper.MappingRule{{
			SourceExpression: `(has(self.entitlements) ? self.entitlements : []) + ` +
				`(has(self.vs_entitlements) ? self.vs_entitlements : [])`,
			TargetPropPath: "entitlements",
		}}, o.hostMappings...)})
	require.NoError(t, err)
	cfg.MintTokenEnabled = true
	cfg.MintTokenTTLCap = time.Minute
	cfg.MintTokenUsesCap = 8
	cfg.MintCapCache = cm.GetCache("cap", cache.CacheOptions{Uncycled: true})

	ex, err := auth.NewExchanger(t.Context(), *cfg, cm, o.idp, nil)
	require.NoError(t, err)

	claims := jwt.MapClaims{
		"sub": "alice", auth.ClaimSubjectKind: string(kdexv1alpha1.SubjectKindUser),
		"scope": "openid email roles entitlements",
	}
	maps.Copy(claims, o.jwtClaims)
	token, err := cfg.Signer.SignIdentity(claims, []string{"openid", "email", "roles", "entitlements"})
	require.NoError(t, err)
	require.NotContains(t, liveClaims(t, token), "entitlements", "precondition: the token is slim")
	pat, err := tm.MintStatelessKey(liveHost, "alice", kdexv1alpha1.SubjectKindUser, "read", "", time.Hour)
	require.NoError(t, err)

	fat := new(string)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*fat = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)
	fn := newReadyFunctionWithOAuth2AndAPIKey(t, liveFnPath, o.fnScopes)
	if o.fnSchemes != nil {
		fn = newReadyFunctionWithSchemes(t, liveFnPath, o.fnScopes, o.fnSchemes)
	}
	fn.Spec.ClaimMappings = o.fnMappings
	fn.Status.URL = upstream.URL

	hh := &HostHandler{
		log:           logr.Discard(),
		scheme:        "https",
		cacheManager:  cm,
		authChecker:   auth.NewAuthorizationChecker(o.anonymous, logr.Discard()),
		host:          &kdexv1alpha1.KDexHostSpec{Routing: kdexv1alpha1.Routing{Domains: []string{"live.example"}}},
		functions:     []kdexv1alpha1.KDexFunction{fn},
		authConfig:    cfg,
		authExchanger: ex,
		registeredPaths: map[string]ko.PathInfo{
			liveFnPath + "/{id}": {
				Type: ko.FunctionPathType,
				API: ko.OpenAPI{BasePath: liveFnPath, Paths: map[string]ko.PathItem{
					liveFnPath + "/{id}": {Get: &openapi.Operation{
						Security: &openapi.SecurityRequirements{{"bearer": {"vector_stores:{id}:read"}}},
					}},
				}},
			},
		},
	}
	// Publish the literal's paths the production way, so the catalog's
	// declared set is derived from them.
	publishPaths(hh, hh.registeredPaths)
	return &liveRoutesFixture{hh: hh, cfg: cfg, ex: ex, tm: tm, jwt: token, pat: pat, fat: fat}
}

// liveClaims decodes a minted token's claims without verifying it.
func liveClaims(t *testing.T, token string) jwt.MapClaims {
	t.Helper()
	claims := jwt.MapClaims{}
	_, _, err := jwt.NewParser().ParseUnverified(token, claims)
	require.NoError(t, err)
	return claims
}

// serve sends r, bearing credential, through the gate to the routes.
func (f *liveRoutesFixture) serve(t *testing.T, r *http.Request, credential string) *httptest.ResponseRecorder {
	t.Helper()
	r.Header.Set("Authorization", "Bearer "+credential)
	return f.serveAsBuilt(t, r)
}

// serveAsBuilt sends r through the gate to the routes exactly as the request
// was built: unlike serve, it sets no Authorization header.
func (f *liveRoutesFixture) serveAsBuilt(t *testing.T, r *http.Request) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	paths := map[string]ko.PathInfo{}
	f.hh.stateHandler(mux, paths)
	f.hh.checkHandler(mux, paths)
	f.hh.entitlementCatalogHandler(mux, paths)
	f.hh.capabilitiesHandler(mux, paths)
	f.hh.resourceNamesHandler(mux, paths)
	fn := f.hh.functions[0]
	h := f.hh.reverseProxyHandler(&fn, liveHost)
	if fh, ok := h.(*KDexFunctionHandler); ok {
		fh.validatorOverride = f.validator
	}
	mux.Handle(liveFnPath, h)
	w := httptest.NewRecorder()
	f.cfg.WithAuthentication(f.ex)(mux).ServeHTTP(w, r)
	return w
}

// TestLiveGrants_State: /-/state reports the live grants of a bearer JWT.
// A PAT is not an identity there (it does not opt in, #175).
func TestLiveGrants_State(t *testing.T) {
	f := newLiveRoutesFixture(t)
	w := f.serve(t, httptest.NewRequest(http.MethodGet, "/-/state/", nil), f.jwt)
	require.Equal(t, http.StatusOK, w.Code)
	var state map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &state))
	assert.Contains(t, state["entitlements"], liveVSGrant, "the folded backend grant")
	assert.Contains(t, state["entitlements"], liveFnGrant)
	assert.Contains(t, state["roles"], liveRoleName)
}

// TestLiveGrants_Check: /-/check answers from the live grants, for a bearer
// JWT and a PAT.
func TestLiveGrants_Check(t *testing.T) {
	f := newLiveRoutesFixture(t)
	for name, credential := range map[string]string{"bearer jwt": f.jwt, "pat": f.pat} {
		t.Run(name, func(t *testing.T) {
			body, err := json.Marshal(CheckRequest{Checks: []string{liveVSGrant, "vector_stores:vs2:read"}})
			require.NoError(t, err)
			w := f.serve(t, httptest.NewRequest(http.MethodPost, "/-/check", bytes.NewReader(body)), credential)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			var resp CheckResponse
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			assert.Equal(t, []string{liveVSGrant}, resp.Passed)
		})
	}
}

// TestLiveGrants_EntitlementCatalog: the catalog, clamped to what the
// caller holds, names the store a bearer JWT holds through the live,
// claimMappings-folded grant.
func TestLiveGrants_EntitlementCatalog(t *testing.T) {
	f := newLiveRoutesFixture(t)
	w := f.serve(t, httptest.NewRequest(http.MethodGet, entitlementCatalogPath, nil), f.jwt)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body catalogBody
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body), w.Body.String())
	assert.Equal(t, []string{"vs1"}, flatten(body)["vector_stores/read"].Names)
}

// TestLiveGrants_ResourceNames: the names listing filters by the live
// grants of a bearer JWT.
func TestLiveGrants_ResourceNames(t *testing.T) {
	f := newLiveRoutesFixture(t)
	w := f.serve(t, httptest.NewRequest(http.MethodGet, "/-/entitlements/resources/functions/names?verb=read", nil), f.jwt)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var page resourceNamesPage
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
	require.Len(t, page.Items, 1, w.Body.String())
	assert.Equal(t, liveFnPath, page.Items[0].Name)
}

// TestLiveGrants_CapabilityMint: a capability can be minted from a live
// grant, for a bearer JWT and a PAT, and the capability keeps its
// attenuated entitlements: the host never re-resolves it.
func TestLiveGrants_CapabilityMint(t *testing.T) {
	f := newLiveRoutesFixture(t)
	for name, credential := range map[string]string{"bearer jwt": f.jwt, "pat": f.pat} {
		t.Run(name, func(t *testing.T) {
			body, err := json.Marshal(MintTokenRequest{Entitlements: []string{liveVSGrant}, Uses: 2})
			require.NoError(t, err)
			w := f.serve(t, httptest.NewRequest(http.MethodPost, capabilitiesMintPath, bytes.NewReader(body)), credential)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			var res MintTokenResult
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &res))
			assert.Equal(t, []any{liveVSGrant}, liveClaims(t, res.Token)["entitlements"],
				"a capability carries its attenuated entitlements")

			state := f.serve(t, httptest.NewRequest(http.MethodGet, "/-/state/", nil), res.Token)
			require.Equal(t, http.StatusOK, state.Code)
			var ac map[string]any
			require.NoError(t, json.Unmarshal(state.Body.Bytes(), &ac))
			assert.Equal(t, []any{liveVSGrant}, ac["entitlements"], "a capability acts with its attenuated set only")
			assert.NotContains(t, ac, "roles")
		})
	}
}

// TestLiveGrants_ProxyGateAndFAT (#313 (f)): the proxy gate admits a bearer
// JWT and a PAT on their live grants, and the FAT minted for the function
// carries those grants, the claimMappings-folded one included.
func TestLiveGrants_ProxyGateAndFAT(t *testing.T) {
	f := newLiveRoutesFixture(t)
	for name, credential := range map[string]string{"bearer jwt": f.jwt, "pat": f.pat} {
		t.Run(name, func(t *testing.T) {
			*f.fat = ""
			w := f.serve(t, httptest.NewRequest(http.MethodPost, liveFnPath, nil), credential)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			require.NotEmpty(t, *f.fat, "the function is reached with a FAT")
			claims := liveClaims(t, *f.fat)
			assert.Contains(t, claims["entitlements"], liveVSGrant, "the folded backend grant")
			assert.Contains(t, claims["entitlements"], liveFnGrant)
			assert.Contains(t, claims["roles"], liveRoleName)
		})
	}
}

// TestLiveGrants_Whoami: whoami reports the live grants of a bearer JWT and
// a PAT, and withholds nothing from either.
func TestLiveGrants_Whoami(t *testing.T) {
	f := newLiveRoutesFixture(t)
	for name, credential := range map[string]string{"bearer jwt": f.jwt, "pat": f.pat} {
		t.Run(name, func(t *testing.T) {
			var res WhoamiResult
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				f.hh.writeWhoamiRPC(w, r, json.RawMessage(`1`), f.ex)
			})
			r := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", nil)
			r.Header.Set("Authorization", "Bearer "+credential)
			w := httptest.NewRecorder()
			f.cfg.WithAuthentication(f.ex)(f.cfg.WithAPITokenIdentity(f.ex)(h)).ServeHTTP(w, r)
			var rpc struct {
				Result struct {
					StructuredContent WhoamiResult `json:"structuredContent"`
				} `json:"result"`
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &rpc), w.Body.String())
			res = rpc.Result.StructuredContent
			assert.Contains(t, res.Entitlements, liveVSGrant)
			assert.False(t, res.EntitlementsWithheld, "the credential acts with every grant the account holds")
		})
	}
}
