package auth

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"kdex.dev/crds/api/v1alpha1"
)

// SEC2-1: a PAT whose recorded binding key names a client is refused. The
// host PAT middleware logs that refusal by its fixed reason and site, never
// by the error text, which names the key (an email in production, #215),
// and never by the PAT's sub.
func TestHostPATIdentity_RefusalLogNamesNoKey(t *testing.T) {
	cm, err := cache.NewCacheManager("", "pat-refusal-log", nil)
	require.NoError(t, err)
	f := newRecordFixture(t, cm, nil)
	require.NoError(t, f.ex.bindingKeyCache.Set(context.Background(), rbcOpaqueSub, rbcClientID))
	pat, err := f.tm.MintStatelessKey(recAudience, rbcOpaqueSub, v1alpha1.SubjectKindUser, "laptop", "", time.Hour)
	require.NoError(t, err)

	ctx, logged := capturedLog(1)
	var seen AuthContext
	h := f.cfg.WithAPITokenIdentity(f.ex)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen, _ = GetAuthContext(r.Context())
	}))
	r := httptest.NewRequest(http.MethodGet, "/-/check", nil).WithContext(ctx)
	r.Header.Set("Authorization", "Bearer "+pat)
	h.ServeHTTP(httptest.NewRecorder(), r)

	assert.Nil(t, seen, "a refused PAT stays anonymous")
	assert.Contains(t, logged.String(), ErrSubjectNamesClient.Error())
	assert.Contains(t, logged.String(), SiteHostPAT)
	assert.NotContains(t, logged.String(), "rename the user or the client", "the error text names the key")
	assert.NotContains(t, logged.String(), `\"`+rbcClientID+`\"`, "the binding key")
	assert.NotContains(t, logged.String(), rbcOpaqueSub, "the sub")
}

// SEC2-1: the logging both PAT paths share (the host middleware and the
// proxy bridge) names the reason, never the error's text.
func TestLogPATContextError(t *testing.T) {
	ctx, logged := capturedLog(1)
	err := fmt.Errorf("%w: %q; rename the user or the client", ErrSubjectNamesClient, "alice@corp.example")

	LogPATContextError(ctx, err, SiteProxyPAT, "function", "fn-a")
	assert.Contains(t, logged.String(), ErrSubjectNamesClient.Error())
	assert.Contains(t, logged.String(), SiteProxyPAT)
	assert.Contains(t, logged.String(), "fn-a")
	assert.NotContains(t, logged.String(), "alice@corp.example")

	ctx, logged = capturedLog(1)
	LogPATContextError(ctx, ErrCredentialKindRefused, SiteProxyPAT)
	assert.Empty(t, logged.String(), "a vetoed PAT is logged by the veto")
}

// SEC2-2 / INTEGRITY2-7: a host token without a sub keeps no grants it
// carries; the early return clears them and marks them withheld, like every
// other exit of refreshSessionGrants.
func TestRefreshSessionGrants_SubjectlessTokenKeepsNoGrants(t *testing.T) {
	p := &changingGrantProvider{roles: []string{"member"}}
	cfg, ex := newLookupExchanger(t, p)

	for name, ac := range map[string]AuthContext{
		"no sub":    {ClaimSubjectKind: "User", "roles": []any{"admin"}, "entitlements": []any{"x:y:write"}},
		"empty sub": {"sub": "", ClaimSubjectKind: "User", "roles": []any{"admin"}, "entitlements": []any{"x:y:write"}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg.refreshSessionGrants(context.Background(), ac, ex)
			assert.Equal(t, []string{}, ac["roles"])
			assert.Equal(t, []string{}, ac["entitlements"])
			assert.True(t, sign.GrantsWithheld(ac))
		})
	}
}

// SEC2-3: callers coalesced on one live resolve each get their own copy of
// the backend Lookup claims, so one request mutating what it merged can
// never change what another sees.
func TestResolveLiveGrants_CoalescedCallersGetTheirOwnBackendClaims(t *testing.T) {
	p := &lookupCountingProvider{delay: 200 * time.Millisecond}
	p.grants = []string{"vs_a:read"}
	_, ex := newLookupExchanger(t, p)
	ex.grantCache = nil // coalescing only, no shared cache

	const callers = 4
	got := make([]jwt.MapClaims, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() {
			ac := AuthContext{"sub": "alice", ClaimSubjectKind: "User"}
			bs := BindingSubject{Key: "alice", Kind: v1alpha1.SubjectKindUser, Site: SiteHostPAT}
			backend, ok := ex.resolveLiveGrants(context.Background(), ac, bs, allGrants, ex.config.Signer.Project)
			assert.True(t, ok)
			got[i] = backend
		})
	}
	wg.Wait()
	require.Equal(t, int64(1), p.lookups.Load(), "precondition: the callers shared one resolve")

	got[0]["vs_entitlements"].([]string)[0] = "mutated"
	got[0]["added"] = true
	for _, backend := range got[1:] {
		assert.Equal(t, []string{"vs_a:read"}, backend["vs_entitlements"])
		assert.NotContains(t, backend, "added")
	}
}

// nestedLookupProvider answers its Lookup with nested claim values, as a
// backend returning structured claims does.
type nestedLookupProvider struct{ lookupCountingProvider }

func (p *nestedLookupProvider) ResolveClaimsWithError(subject string) (jwt.MapClaims, error) {
	claims, err := p.lookupCountingProvider.ResolveClaimsWithError(subject)
	claims["profile"] = map[string]any{"team": "blue", "tags": []any{"a", map[string]any{"k": "v"}}}
	claims["groups"] = []any{map[string]any{"name": "g1"}}
	return claims, err
}

func (p *nestedLookupProvider) ResolveClaims(subject string) jwt.MapClaims {
	claims, _ := p.ResolveClaimsWithError(subject)
	return claims
}

// R-3: the copy each coalesced caller gets is deep, so writing into a nested
// map or list of one caller's backend claims never shows in another's.
func TestResolveLiveGrants_CoalescedCallersGetDeepCopies(t *testing.T) {
	p := &nestedLookupProvider{lookupCountingProvider{delay: 200 * time.Millisecond}}
	_, ex := newLookupExchanger(t, p)
	ex.grantCache = nil // coalescing only, no shared cache

	const callers = 4
	got := make([]jwt.MapClaims, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() {
			ac := AuthContext{"sub": "alice", ClaimSubjectKind: "User"}
			bs := BindingSubject{Key: "alice", Kind: v1alpha1.SubjectKindUser, Site: SiteHostPAT}
			backend, ok := ex.resolveLiveGrants(context.Background(), ac, bs, allGrants, ex.config.Signer.Project)
			assert.True(t, ok)
			got[i] = backend
		})
	}
	wg.Wait()
	require.Equal(t, int64(1), p.lookups.Load(), "precondition: the callers shared one resolve")

	profile := got[0]["profile"].(map[string]any)
	profile["team"] = "red"
	profile["tags"].([]any)[1].(map[string]any)["k"] = "mutated"
	got[0]["groups"].([]any)[0].(map[string]any)["name"] = "mutated"
	for _, backend := range got[1:] {
		assert.Equal(t, map[string]any{"team": "blue", "tags": []any{"a", map[string]any{"k": "v"}}}, backend["profile"])
		assert.Equal(t, []any{map[string]any{"name": "g1"}}, backend["groups"])
	}
}

func TestCloneClaims_DeepCopiesJSONShapedValues(t *testing.T) {
	in := jwt.MapClaims{
		"s":      "x",
		"n":      float64(1),
		"list":   []string{"a"},
		"nested": jwt.MapClaims{"inner": map[string]any{"l": []any{"v"}}},
	}
	out := cloneClaims(in)
	out["list"].([]string)[0] = "b"
	out["nested"].(jwt.MapClaims)["inner"].(map[string]any)["l"].([]any)[0] = "w"
	assert.Equal(t, []string{"a"}, in["list"])
	assert.Equal(t, []any{"v"}, in["nested"].(jwt.MapClaims)["inner"].(map[string]any)["l"])
	assert.Nil(t, cloneClaims(nil))
}
