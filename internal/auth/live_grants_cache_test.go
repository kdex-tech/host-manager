package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/dmapper"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"kdex.dev/crds/api/v1alpha1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// The live grant resolve's cache and lookup path (#313 quad: PERF-1..3,
// SEC-1, INTEGRITY-6, DRY-4).

// lookupCountingProvider is a changingGrantProvider that counts its backend
// Lookups, can slow them, and can answer them empty.
type lookupCountingProvider struct {
	changingGrantProvider
	lookups atomic.Int64
	delay   time.Duration
	empty   bool
}

func (p *lookupCountingProvider) ResolveClaimsWithError(subject string) (jwt.MapClaims, error) {
	p.lookups.Add(1)
	if p.delay > 0 {
		time.Sleep(p.delay)
	}
	if p.empty {
		return jwt.MapClaims{}, p.lookupErr
	}
	return p.changingGrantProvider.ResolveClaimsWithError(subject)
}

func (p *lookupCountingProvider) ResolveClaims(subject string) jwt.MapClaims {
	claims, _ := p.ResolveClaimsWithError(subject)
	return claims
}

// ctxCache fails a Get or Set whose ctx is already done, as Valkey does; the
// in-memory cache ignores ctx, which hides a call made under an expired one.
type ctxCache struct{ cache.Cache }

func (c ctxCache) Get(ctx context.Context, key string) (string, bool, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, false, err
	}
	return c.Cache.Get(ctx, key)
}

func (c ctxCache) Set(ctx context.Context, key, value string, opts ...cache.SetOption) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Cache.Set(ctx, key, value, opts...)
}

// stallingCache answers a Get only once its ctx is done, or after 2s.
type stallingCache struct{ cache.Cache }

func (stallingCache) Get(ctx context.Context, _ string) (string, bool, bool, error) {
	select {
	case <-ctx.Done():
		return "", false, false, ctx.Err()
	case <-time.After(2 * time.Second):
		return "", false, false, nil
	}
}

// newLookupExchanger is an exchanger over p whose signer folds the backend
// vs_entitlements, or applies rules instead when any are given.
func newLookupExchanger(t *testing.T, p InternalIdentityProvider, rules ...dmapper.MappingRule) (*Config, *Exchanger) {
	t.Helper()
	cfg, _ := buildGrantTestConfig(t)
	if len(rules) > 0 {
		mapper, err := dmapper.NewMapper(rules)
		require.NoError(t, err)
		signer, err := sign.NewSigner(cfg.Audience, time.Hour, cfg.Issuer, &cfg.ActivePair.Private, "test-kid", mapper)
		require.NoError(t, err)
		cfg.Signer = *signer
	}
	cm, err := cache.NewCacheManager("", "live-grants-cache-test", nil)
	require.NoError(t, err)
	ex, err := NewExchanger(context.Background(), *cfg, cm, p, nil)
	require.NoError(t, err)
	return cfg, ex
}

func aliceToken(t *testing.T, cfg *Config, extra jwt.MapClaims) string {
	t.Helper()
	claims := jwt.MapClaims{
		"sub": "alice", ClaimSubjectKind: string(v1alpha1.SubjectKindUser),
		"scope": "openid roles entitlements",
	}
	for k, v := range extra {
		claims[k] = v
	}
	tok, err := cfg.Signer.Sign(claims)
	require.NoError(t, err)
	return tok
}

// Q1 (PERF-1): a resolve slower than the shared-cache bound still caches its
// result, so sequential requests do not each pay a backend Lookup.
func TestLiveGrantsCache_SlowResolveStillPopulates(t *testing.T) {
	p := &lookupCountingProvider{delay: 2 * grantResolveTimeout}
	p.roles = []string{"member"}
	cfg, ex := newLookupExchanger(t, p)
	ex.grantCache = ctxCache{ex.grantCache}
	token := aliceToken(t, cfg, nil)

	for range 3 {
		assert.Contains(t, liveRoles(t, ex, token), "member")
	}
	assert.Equal(t, int64(1), p.lookups.Load(), "one Lookup; the rest are cache hits")
}

// Q2 (SEC-1): when the generation cannot be read, the request resolves live
// rather than trusting an entry cached before a bump it cannot see.
func TestLiveGrantsCache_GenerationReadFailureResolvesLive(t *testing.T) {
	p := &lookupCountingProvider{}
	p.roles = []string{"member"}
	cfg, ex := newLookupExchanger(t, p)
	token := aliceToken(t, cfg, nil)
	require.Contains(t, liveRoles(t, ex, token), "member", "precondition: cached under the first generation")

	// A revocation bumps the generation, which this replica cannot read.
	p.roles = nil
	ex.BumpGrantGeneration(context.Background())
	ex.grantGenCache = failingGetCache{ex.grantGenCache}
	assert.NotContains(t, liveRoles(t, ex, token), "member", "the revocation holds")
}

// Q6 (INTEGRITY-6): two credentials of one subject whose claims a mapping
// reads differently never share a cached projection.
func TestLiveGrantsCache_KeyCoversMapperVisibleClaims(t *testing.T) {
	p := &lookupCountingProvider{}
	cfg, ex := newLookupExchanger(t, p, dmapper.MappingRule{
		SourceExpression: `self.entitlements + self.vs_entitlements + ` +
			`(has(self.auth_method) && self.auth_method == "oidc" ? ["pages:oidc:read"] : [])`,
		TargetPropPath: "entitlements",
	})

	oidc := aliceToken(t, cfg, jwt.MapClaims{"auth_method": string(AuthMethodOIDC), "idp": IDPOIDC})
	local := aliceToken(t, cfg, jwt.MapClaims{"auth_method": string(AuthMethodLocal)})
	assert.Contains(t, liveEntitlements(t, ex, oidc), "pages:oidc:read")
	assert.NotContains(t, liveEntitlements(t, ex, local), "pages:oidc:read", "not the OIDC session's projection")
}

// Q7 (PERF-2): a failed resolve is remembered briefly, so an outage costs one
// Lookup and one log line per credential per window, not one per request.
func TestLiveGrantsCache_FailureIsNegativelyCachedAndLoggedOnce(t *testing.T) {
	p := &lookupCountingProvider{}
	p.lookupErr = errors.New("lookup backend down")
	cfg, ex := newLookupExchanger(t, p)
	token := aliceToken(t, cfg, nil)

	var logged strings.Builder
	logger := funcr.New(func(_, args string) { logged.WriteString(args + "\n") }, funcr.Options{Verbosity: 0})
	h := cfg.WithAuthentication(ex)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ac, _ := GetAuthContext(r.Context())
		roles, _ := ac.GetRoles()
		assert.Empty(t, roles)
	}))
	for range 3 {
		r := httptest.NewRequest(http.MethodGet, "/-/state", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		h.ServeHTTP(httptest.NewRecorder(), r.WithContext(logf.IntoContext(r.Context(), logger)))
	}
	assert.Equal(t, int64(1), p.lookups.Load(), "one Lookup per window")
	assert.Equal(t, 1, strings.Count(logged.String(), "could not resolve the grants"), logged.String())
}

// Q8 (PERF-3): ResolveSubjectClaims bounds its shared-cache read, and
// caches an empty answer so a subject with no backend claims is not looked
// up on every call.
func TestResolveSubjectClaims_BoundedAndCachesEmpty(t *testing.T) {
	p := &lookupCountingProvider{empty: true}
	_, ex := newLookupExchanger(t, p)

	inner := ex.subjectResolveCache
	ex.subjectResolveCache = stallingCache{inner}
	start := time.Now()
	ex.ResolveSubjectClaims("alice")
	assert.Less(t, time.Since(start), time.Second, "a stalled shared cache does not stall the caller")

	ex.subjectResolveCache = inner
	p.lookups.Store(0)
	ex.ResolveSubjectClaims("bob")
	ex.ResolveSubjectClaims("bob")
	assert.Equal(t, int64(1), p.lookups.Load(), "an empty answer is cached too")
}

// Q9 (DRY-4): a PAT's request does one backend Lookup, whose claims are both
// folded into its grants and merged onto its context.
func TestPATAuthContext_OneBackendLookup(t *testing.T) {
	p := &lookupCountingProvider{}
	p.grants = []string{"vector_stores:joined:read"}
	_, ex := newLookupExchanger(t, p)

	data := &apitoken.TokenData{Subject: "alice", SubjectKind: v1alpha1.SubjectKindUser, JTI: "j1"}
	ac, err := ex.PATAuthContext(context.Background(), data, SiteHostPAT)
	require.NoError(t, err)
	assert.Equal(t, int64(1), p.lookups.Load())
	assert.Contains(t, ac["entitlements"], "vector_stores:joined:read")
	assert.Contains(t, ac, "vs_entitlements", "the backend claims are merged")

	// A cache hit merges the same backend claims, with no Lookup.
	ac, err = ex.PATAuthContext(context.Background(), data, SiteHostPAT)
	require.NoError(t, err)
	assert.Equal(t, int64(1), p.lookups.Load())
	assert.Contains(t, ac, "vs_entitlements")
}

// R-6b: once this replica has seen a bumped generation, losing the
// generation key (a Valkey failover to a replica that missed the bump, a
// flush) is not the never-bumped "" generation. The request resolves live,
// so an entry cached under "" before the first bump never outlives a
// revocation.
func TestLiveGrantsCache_LostGenerationDoesNotReviveSentinelEntries(t *testing.T) {
	p := &lookupCountingProvider{}
	p.roles = []string{"old"}
	cfg, ex := newLookupExchanger(t, p)
	token := aliceToken(t, cfg, nil)
	require.Contains(t, liveRoles(t, ex, token), "old", "precondition: cached under the \"\" generation")

	p.roles = []string{"revoked"}
	ex.BumpGrantGeneration(context.Background())
	require.Contains(t, liveRoles(t, ex, token), "revoked", "precondition: the bump took effect")

	require.NoError(t, ex.grantGenCache.Delete(context.Background(), grantGenKey))
	assert.Contains(t, liveRoles(t, ex, token), "revoked", "a lost generation must not revive pre-bump entries")

	// Until a generation is readable again, nothing is served from, or
	// written to, the grant cache.
	before := p.lookups.Load()
	liveRoles(t, ex, token)
	liveRoles(t, ex, token)
	assert.Equal(t, before+2, p.lookups.Load(), "every request resolves live while the generation is in doubt")
}

// R-6b: a bump after the loss re-seeds the generation, and caching resumes.
func TestLiveGrantsCache_BumpAfterLostGenerationRestoresCaching(t *testing.T) {
	p := &lookupCountingProvider{}
	p.roles = []string{"member"}
	cfg, ex := newLookupExchanger(t, p)
	token := aliceToken(t, cfg, nil)
	ex.BumpGrantGeneration(context.Background())
	liveRoles(t, ex, token)
	require.NoError(t, ex.grantGenCache.Delete(context.Background(), grantGenKey))
	liveRoles(t, ex, token)

	ex.BumpGrantGeneration(context.Background())
	before := p.lookups.Load()
	for range 3 {
		assert.Contains(t, liveRoles(t, ex, token), "member")
	}
	assert.Equal(t, before+1, p.lookups.Load(), "one Lookup; the rest are cache hits")
}

// #319: a KDexRole or KDexRoleBinding edit rebuilds the provider and the
// Exchanger, but the grant cache outlives the swap (it is Uncycled), so the
// new Exchanger serves what the old provider resolved until the controller
// bumps the generation after the swap. From then it re-resolves against the
// new provider.
func TestLiveGrantsCache_BumpAfterProviderSwapReResolves(t *testing.T) {
	cfg, _ := buildGrantTestConfig(t)
	cm, err := cache.NewCacheManager("", "live-grants-cache-swap-test", nil)
	require.NoError(t, err)

	oldProvider := &lookupCountingProvider{}
	oldProvider.roles = []string{"old"}
	oldEx, err := NewExchanger(context.Background(), *cfg, cm, oldProvider, nil)
	require.NoError(t, err)
	token := aliceToken(t, cfg, nil)
	require.Contains(t, liveRoles(t, oldEx, token), "old", "precondition: cached by the old provider")

	newProvider := &lookupCountingProvider{}
	newProvider.roles = []string{"new"}
	newEx, err := NewExchanger(context.Background(), *cfg, cm, newProvider, nil)
	require.NoError(t, err)
	require.Contains(t, liveRoles(t, newEx, token), "old",
		"precondition: without a bump the swap alone serves the cached resolve")
	require.Zero(t, newProvider.lookups.Load())

	newEx.BumpGrantGeneration(context.Background())
	roles := liveRoles(t, newEx, token)
	assert.Contains(t, roles, "new", "the bump makes the cached resolve stale")
	assert.NotContains(t, roles, "old")
	assert.Equal(t, int64(1), newProvider.lookups.Load(), "re-resolved against the new provider")
	assert.Contains(t, liveRoles(t, oldEx, token), "new",
		"a request still on the old Exchanger shares the generation and the re-resolved entry")
}

// #319: a bump whose generation write fails is logged, not swallowed; the
// caller (a reconcile, a proxied membership mutation) carries on, and the
// grant TTL is the backstop.
func TestBumpGrantGeneration_FailedWriteIsLogged(t *testing.T) {
	p := &lookupCountingProvider{}
	_, ex := newLookupExchanger(t, p)
	ex.grantGenCache = failingSetCache{ex.grantGenCache}

	var logged strings.Builder
	logger := funcr.New(func(_, args string) { logged.WriteString(args + "\n") }, funcr.Options{Verbosity: 0})
	ex.BumpGrantGeneration(logf.IntoContext(context.Background(), logger))
	assert.Contains(t, logged.String(), "could not bump the grant generation", logged.String())
	assert.Contains(t, logged.String(), errCacheBackendDown.Error())
}

// #319 follow-up: TryBumpGrantGeneration returns a failed generation write,
// so the reconcile can retry the bump instead of recording it as done. A
// write that lands returns nil and moves the generation; a nil Exchanger, or
// one without a generation cache, has nothing to bump.
func TestTryBumpGrantGeneration_ReturnsFailedWrite(t *testing.T) {
	p := &lookupCountingProvider{}
	_, ex := newLookupExchanger(t, p)
	ctx := context.Background()

	working := ex.grantGenCache
	ex.grantGenCache = failingSetCache{working}
	err := ex.TryBumpGrantGeneration(ctx)
	require.ErrorIs(t, err, errCacheBackendDown)

	ex.grantGenCache = working
	require.NoError(t, ex.TryBumpGrantGeneration(ctx))
	first, ok := ex.grantGeneration(ctx)
	require.True(t, ok)
	require.NotEmpty(t, first, "a write that lands moves the generation")
	require.NoError(t, ex.TryBumpGrantGeneration(ctx))
	second, _ := ex.grantGeneration(ctx)
	assert.NotEqual(t, first, second)

	var nilEx *Exchanger
	assert.NoError(t, nilEx.TryBumpGrantGeneration(ctx))
	assert.NoError(t, (&Exchanger{}).TryBumpGrantGeneration(ctx))
}

// R-6b: a replica that has never seen a generation keeps the first-bump
// semantics: a missing key is the "" generation, and it caches.
func TestLiveGrantsCache_NeverBumpedGenerationStillCaches(t *testing.T) {
	p := &lookupCountingProvider{}
	p.roles = []string{"member"}
	cfg, ex := newLookupExchanger(t, p)
	token := aliceToken(t, cfg, nil)

	for range 3 {
		assert.Contains(t, liveRoles(t, ex, token), "member")
	}
	assert.Equal(t, int64(1), p.lookups.Load(), "one Lookup; the rest are cache hits")
	gen, ok := ex.grantGeneration(context.Background())
	assert.True(t, ok)
	assert.Empty(t, gen)
}
