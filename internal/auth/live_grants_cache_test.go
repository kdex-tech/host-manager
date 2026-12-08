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
