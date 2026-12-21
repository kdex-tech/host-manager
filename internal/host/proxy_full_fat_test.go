package host

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/keys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// A FAT the proxy mints for a full (non-attenuated) credential carries the
// subject's full projected entitlements, never a subset narrowed to the
// function it is for. This invariant is why token exchange re-resolves the
// subject's grants rather than intersecting them with the subject_token's
// (#334 item 1): for a full-credential FAT the two sets are the same, and
// every credential that is narrower than its subject (a capability, a
// transfer link, a scope-narrowed token, a resource-bound API token) gets an
// attenuated FAT, which exchange refuses outright (#332). Should a change
// ever narrow a full-credential FAT, this test fails: its entitlements stop
// matching the set the exchange re-resolves (and the set the caller's
// context held), and exchange would then have to intersect, or the narrowing
// would be undone one exchange later.

// fullFATGrants are alice's bindings: several roles, so a FAT narrowed to
// any one of them, or to the function's own grant, carries fewer.
func fullFATGrants(t *testing.T) auth.InternalIdentityProvider {
	t.Helper()
	user := []kdexv1alpha1.SubjectKind{kdexv1alpha1.SubjectKindUser}
	return roleProviderFor(t,
		roleGrant{name: "readers", subject: "alice", role: "reader", kinds: user},
		roleGrant{name: "writers", subject: "alice", role: "writer", kinds: user,
			rules: []kdexv1alpha1.PolicyRule{{Resources: []string{"vector_stores"}, ResourceNames: []string{"vs1"}, Verbs: []string{"read", "write"}}}},
		roleGrant{name: "callers", subject: "alice", role: "caller", kinds: user,
			rules: []kdexv1alpha1.PolicyRule{{Resources: []string{"functions"}, ResourceNames: []string{"/v1/other"}, Verbs: []string{"read"}}}},
	)
}

func TestProxyFAT_AFullCredentialCarriesTheFullProjectedEntitlements(t *testing.T) {
	f := newFullFATFixture(t)

	t.Run("API token: the FAT's set is the set exchange re-resolves", func(t *testing.T) {
		pat, err := f.tm.MintStatelessKey(apitokenBridgeHostAudience, "alice", kdexv1alpha1.SubjectKindUser, "laptop", "", time.Hour)
		require.NoError(t, err)
		fat := f.call(t, nil, func(r *http.Request) { r.Header.Set("X-API-TOKEN", pat) })
		claims := decodeFAT(t, fat)
		require.NotContains(t, claims, auth.ClaimAttenuated, "a full credential's FAT is not attenuated")
		fatEnts := stringsOf(claims["entitlements"])
		require.GreaterOrEqual(t, len(fatEnts), 3, "every role's grants, not one: %v", fatEnts)

		ts, err := f.ex.ExchangeSubjectToken(strings.TrimPrefix(fat, "Bearer "), permitAllTarget("https://fn-b.example"))
		require.NoError(t, err)
		exchanged := stringsOf(decodeFAT(t, "Bearer "+ts.AccessToken)["entitlements"])
		assert.ElementsMatch(t, exchanged, fatEnts,
			"a full-credential FAT carries the subject's full projected set, so exchange need not intersect with it")
	})

	t.Run("JWT session: the FAT carries every entitlement the context held", func(t *testing.T) {
		held := []any{"reader:read", "vector_stores:vs1:read", "vector_stores:vs1:write", "functions:/v1/other:read"}
		fat := f.call(t, auth.AuthContext{
			"sub": "alice", auth.ClaimSubjectKind: "User", "entitlements": held,
		}, nil)
		claims := decodeFAT(t, fat)
		require.NotContains(t, claims, auth.ClaimAttenuated)
		assert.ElementsMatch(t, stringsOf(held), stringsOf(claims["entitlements"]))
	})
}

// newFullFATFixture is newAttenuationFixture's proxy and exchanger (one key,
// so the exchanger accepts the proxy's FATs) over fullFATGrants, behind a
// function with no claimMappings of its own.
func newFullFATFixture(t *testing.T) *attenuationFixture {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	exCfg := kindsClientConfig()
	exCfg.ActivePair = &keys.KeyPair{ActiveKey: true, KeyId: "test-kid", Private: crypto.Signer(priv)}
	exCfg.Issuer = "https://api-host.example.com"
	exCfg.Audience = apitokenBridgeHostAudience
	exCfg.TokenTTL = time.Hour

	idp := fullFATGrants(t)
	handler, tm, fatHeader, _ := apitokenBridgeFixtureFor(t, apiKeySecuredFunction("/v1/api", true), idp, exCfg, nil)
	ex, err := auth.NewExchanger(t.Context(), exCfg, nil, idp, nil)
	require.NoError(t, err)
	return &attenuationFixture{handler: handler, tm: tm, fatHeader: fatHeader, ex: ex}
}

// stringsOf is a claim's []any (or []string) as strings.
func stringsOf(v any) []string {
	switch s := v.(type) {
	case []string:
		return s
	case []any:
		out := make([]string, 0, len(s))
		for _, e := range s {
			if str, ok := e.(string); ok {
				out = append(out, str)
			}
		}
		return out
	}
	return nil
}
