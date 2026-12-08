package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"kdex.dev/crds/api/v1alpha1"
)

// liveGrants serves a request bearing a host token through ex's own gate and
// returns the auth context it acts with. A host token carries no grants
// (#313), so this, not the token, is what a session may do.
func liveGrants(t *testing.T, ex *Exchanger, token string) AuthContext {
	t.Helper()
	cfg := ex.config
	var seen AuthContext
	h := cfg.WithAuthentication(ex)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = GetAuthContext(r.Context())
	}))
	r := httptest.NewRequest(http.MethodGet, "/-/state", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	h.ServeHTTP(httptest.NewRecorder(), r)
	require.NotNil(t, seen, "the host gate must accept the token")
	return seen
}

// liveRoles is the roles a request bearing a host token acts with.
func liveRoles(t *testing.T, ex *Exchanger, token string) []string {
	t.Helper()
	roles, err := liveGrants(t, ex, token).GetRoles()
	require.NoError(t, err)
	return roles
}

// liveEntitlements is the entitlements a request bearing a host token acts
// with.
func liveEntitlements(t *testing.T, ex *Exchanger, token string) []string {
	t.Helper()
	ents, err := liveGrants(t, ex, token).GetEntitlements()
	require.NoError(t, err)
	return ents
}

// liveGrantsFixture serves cookie, bearer-JWT and PAT requests through the
// real gate (WithAuthentication, then WithAPITokenIdentity), over a
// changingGrantProvider whose membership answer the test changes.
type liveGrantsFixture struct {
	cfg *Config
	ex  *Exchanger
	p   *changingGrantProvider
	tm  *apitoken.TokenManager
	h   http.Handler
}

func newLiveGrantsFixture(t *testing.T) *liveGrantsFixture {
	t.Helper()
	cfg, _ := buildGrantTestConfig(t)
	cm, err := cache.NewCacheManager("", "live-grants-test", nil)
	require.NoError(t, err)
	tm, err := apitoken.NewTokenManager(cfg.Issuer, apitoken.GenerateDevmodeKeyPair(),
		cm.GetCache("revocation", cache.CacheOptions{}))
	require.NoError(t, err)
	cfg.TokenManager = tm
	p := &changingGrantProvider{}
	ex, err := NewExchanger(context.Background(), *cfg, cm, p, nil)
	require.NoError(t, err)
	return &liveGrantsFixture{cfg: cfg, ex: ex, p: p, tm: tm}
}

// serve runs one request through the gate and returns the auth context the
// handler saw (nil when anonymous).
func (f *liveGrantsFixture) serve(t *testing.T, r *http.Request) AuthContext {
	t.Helper()
	var seen AuthContext
	sink := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = GetAuthContext(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})
	w := httptest.NewRecorder()
	f.cfg.WithAuthentication(f.ex)(f.cfg.WithAPITokenIdentity(f.ex)(sink)).ServeHTTP(w, r)
	require.Equal(t, http.StatusNoContent, w.Code)
	return seen
}

// hostJWT signs a host-audience token with the host's key. extra carries
// any claim beyond the identity, such as a legacy token's frozen grants.
func (f *liveGrantsFixture) hostJWT(t *testing.T, extra jwt.MapClaims) string {
	t.Helper()
	claims := jwt.MapClaims{
		"sub": "alice", ClaimSubjectKind: string(v1alpha1.SubjectKindUser),
		"scope": "openid roles entitlements",
	}
	for k, v := range extra {
		claims[k] = v
	}
	tok, err := f.cfg.Signer.Sign(claims)
	require.NoError(t, err)
	return tok
}

// credentials are the three ways a request presents a host identity.
func (f *liveGrantsFixture) credentials(t *testing.T, extra jwt.MapClaims) map[string]func() *http.Request {
	t.Helper()
	token := f.hostJWT(t, extra)
	pat, err := f.tm.MintStatelessKey(f.cfg.Audience, "alice", v1alpha1.SubjectKindUser, "read", "", time.Hour)
	require.NoError(t, err)
	return map[string]func() *http.Request{
		"cookie": func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "/-/state", nil)
			r.AddCookie(&http.Cookie{Name: f.cfg.CookieName, Value: token})
			return r
		},
		"bearer jwt": func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "/-/state", nil)
			r.Header.Set("Authorization", "Bearer "+token)
			return r
		},
		"pat": func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "/-/state", nil)
			r.Header.Set("Authorization", "Bearer "+pat)
			return r
		},
	}
}

// TestLiveGrants_EveryCredentialSeesMembershipBump pins #313: a host token
// carries no grants, so the cookie, a bearer JWT and a PAT all act with the
// grants the host resolves live, and a membership change (a generation
// bump) is seen on each one's next request.
func TestLiveGrants_EveryCredentialSeesMembershipBump(t *testing.T) {
	f := newLiveGrantsFixture(t)
	for name, req := range f.credentials(t, nil) {
		t.Run(name, func(t *testing.T) {
			f.p.roles, f.p.grants = []string{"member"}, []string{"vector_stores:joined:read"}
			f.ex.BumpGrantGeneration(context.Background())
			ac := f.serve(t, req())
			require.NotNil(t, ac)
			assert.Contains(t, ac["roles"], "member")
			assert.Contains(t, ac["entitlements"], "vector_stores:joined:read",
				"the backend Lookup's grant is folded by the host claimMappings")

			f.p.roles, f.p.grants = nil, nil
			f.ex.BumpGrantGeneration(context.Background())
			ac = f.serve(t, req())
			assert.NotContains(t, ac["roles"], "member", "a revocation is seen on the next request")
			assert.NotContains(t, ac["entitlements"], "vector_stores:joined:read")
		})
	}
}

// TestLiveGrants_ResolveFailureIsAnonymous pins #313's fail mode: when the
// live resolve fails, every credential acts with no grants, and a token
// minted before #313 is not trusted for the grants it still carries.
func TestLiveGrants_ResolveFailureIsAnonymous(t *testing.T) {
	outage := errors.New("membership store down")
	for _, tc := range []struct {
		name   string
		break_ func(p *changingGrantProvider)
	}{
		{"membership resolve", func(p *changingGrantProvider) { p.err = outage }},
		{"backend lookup", func(p *changingGrantProvider) { p.lookupErr = outage }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newLiveGrantsFixture(t)
			f.p.roles, f.p.grants = []string{"member"}, []string{"vector_stores:joined:read"}
			tc.break_(f.p)
			legacy := jwt.MapClaims{"roles": []string{"frozen"}, "entitlements": []string{"vector_stores:frozen:read"}}
			for name, req := range f.credentials(t, legacy) {
				t.Run(name, func(t *testing.T) {
					ac := f.serve(t, req())
					require.NotNil(t, ac, "the identity stands; only its grants are withheld")
					assert.Equal(t, "alice", ac["sub"])
					roles, err := ac.GetRoles()
					require.NoError(t, err)
					ents, err := ac.GetEntitlements()
					require.NoError(t, err)
					assert.Empty(t, roles)
					assert.Empty(t, ents)
				})
			}
		})
	}
}

// TestLiveGrants_ScopeStillNarrows: a token minted without the
// `entitlements` scope acts with no entitlements, and one minted without
// `roles` with no roles, though the host resolves both.
func TestLiveGrants_ScopeStillNarrows(t *testing.T) {
	f := newLiveGrantsFixture(t)
	f.p.roles, f.p.grants = []string{"member"}, []string{"vector_stores:joined:read"}

	r := httptest.NewRequest(http.MethodGet, "/-/state", nil)
	r.Header.Set("Authorization", "Bearer "+f.hostJWT(t, jwt.MapClaims{"scope": "openid roles"}))
	ac := f.serve(t, r)
	assert.Contains(t, ac["roles"], "member")
	assert.NotContains(t, ac, "entitlements")

	r = httptest.NewRequest(http.MethodGet, "/-/state", nil)
	r.Header.Set("Authorization", "Bearer "+f.hostJWT(t, jwt.MapClaims{"scope": "openid entitlements"}))
	ac = f.serve(t, r)
	assert.NotContains(t, ac, "roles")
	assert.Contains(t, ac["entitlements"], "vector_stores:joined:read")
}

// TestLiveGrants_ClientCredentialsResolvesAsClient: a host-audience
// client_credentials token carries no grants, so the host resolves its
// client live, as a Client: the binding written for the client grants it,
// a `*` binding narrowed to [User] grants it nothing (#255), and a token
// minted with no scope acts with both families, as its mint defaulted to.
func TestLiveGrants_ClientCredentialsResolvesAsClient(t *testing.T) {
	sp := newKindsScopeProvider(t, nil,
		kindsBinding("people", "*", "user-role", v1alpha1.SubjectKindUser),
		kindsBinding("machines", kindsClientID, "client-role", v1alpha1.SubjectKindClient),
	)
	cfg, ex, _, _ := newKindsSiteExchanger(t, sp)
	ts, err := ex.LoginClient(context.Background(), kindsClientID, "s3cret", "")
	require.NoError(t, err)
	require.NotContains(t, claimsOf(t, ts.AccessToken), "roles", "precondition: the token is slim")

	var seen AuthContext
	h := cfg.WithAuthentication(ex)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = GetAuthContext(r.Context())
	}))
	r := httptest.NewRequest(http.MethodGet, "/-/roles", nil)
	r.Header.Set("Authorization", "Bearer "+ts.AccessToken)
	h.ServeHTTP(httptest.NewRecorder(), r)

	require.NotNil(t, seen)
	roles, err := seen.GetRoles()
	require.NoError(t, err)
	assert.Equal(t, []string{"client-role"}, roles)
	assert.Contains(t, seen, "entitlements", "a scope-less client token acts with both families")
}

// TestLiveGrants_ClientNamedKindlessSessionGetsNothing: a kind-less
// credential whose sub names a client gets no grants on any credential
// path, cached or not (#243, LEGACY(#268)).
func TestLiveGrants_ClientNamedKindlessSessionGetsNothing(t *testing.T) {
	sp := newKindsScopeProvider(t, nil,
		kindsBinding("people", "*", "user-role"),
		kindsBinding("machines", kindsClientID, "client-role"),
	)
	cfg, ex, _, _ := newKindsSiteExchanger(t, sp)
	token, err := cfg.Signer.Sign(jwt.MapClaims{
		"sub": kindsClientID, "scope": "openid roles entitlements",
		"roles": []string{"client-role"}, "iat": time.Now().Add(time.Minute).Unix(),
	})
	require.NoError(t, err)

	for name, set := range map[string]func(r *http.Request){
		"cookie":     func(r *http.Request) { r.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: token}) },
		"bearer jwt": func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) },
	} {
		t.Run(name, func(t *testing.T) {
			var seen AuthContext
			h := cfg.WithAuthentication(ex)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen, _ = GetAuthContext(r.Context())
			}))
			r := httptest.NewRequest(http.MethodGet, "/-/state", nil)
			set(r)
			h.ServeHTTP(httptest.NewRecorder(), r)
			require.NotNil(t, seen)
			roles, err := seen.GetRoles()
			require.NoError(t, err)
			assert.Empty(t, roles)
		})
	}
}

// TestLiveGrants_UnknownKindGetsNothing: a host JWT recording a kind this
// release does not know gets no grants, whatever bindings exist (#313
// fails closed where #255 once kept the token's own claims).
func TestLiveGrants_UnknownKindGetsNothing(t *testing.T) {
	sp := newKindsScopeProvider(t, nil, kindsBinding("everyone", "*", "any-role"))
	cfg, ex, _, _ := newKindsSiteExchanger(t, sp)
	ac := AuthContext{
		"sub": "robot", ClaimSubjectKind: "ServiceAccount", "scope": "openid roles entitlements",
		"roles": []any{"frozen"}, "entitlements": []any{"pages:frozen:read"},
	}
	cfg.refreshSessionGrants(context.Background(), ac, ex)
	roles, err := ac.GetRoles()
	require.NoError(t, err)
	ents, err := ac.GetEntitlements()
	require.NoError(t, err)
	assert.Empty(t, roles)
	assert.Empty(t, ents)
}
