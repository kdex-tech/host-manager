package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/dmapper"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"kdex.dev/crds/api/v1alpha1"
)

// The live resolve binds a host JWT's grants on the token's own binding
// claim only when the IdP asserted it: an OIDC-minted session (auth_method
// and idp "oidc", which the mint decides and no token or rule can forge) on
// a host whose claimMappings do not write the claim. Any other token binds
// on the key its user's last login recorded (#312), else its sub, whatever
// client it was issued to. See kdex-tech/host-manager#313 (R2, INTEGRITY-2).

// gateRoles serves token through cfg's gate and returns the roles the
// request acts with.
func gateRoles(t *testing.T, cfg *Config, ex *Exchanger, token string) []string {
	t.Helper()
	var seen AuthContext
	h := cfg.WithAuthentication(ex)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen, _ = GetAuthContext(r.Context())
	}))
	r := httptest.NewRequest(http.MethodGet, "/-/state", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	h.ServeHTTP(httptest.NewRecorder(), r)
	require.NotNil(t, seen, "the gate accepts the token")
	roles, err := seen.GetRoles()
	require.NoError(t, err)
	return roles
}

// A local (or LDAP) login's subject Secret may supply a verified email, but
// the login binds on its sub: the live resolve keeps its sub-bound roles
// rather than rebinding on the email the Secret supplied.
func TestLiveBindingKey_LocalLoginWithVerifiedEmailKeepsSubRoles(t *testing.T) {
	cm, err := cache.NewCacheManager("", "live-binding-local", nil)
	require.NoError(t, err)
	f := newRecordFixture(t, cm, nil)
	ex, err := NewExchanger(context.Background(), *f.cfg, cm, newRoleBindingScopeProvider(t, rbcOpaqueSub), nil)
	require.NoError(t, err)

	token, err := f.cfg.Signer.SignIdentity(jwt.MapClaims{
		"sub": rbcOpaqueSub, ClaimSubjectKind: string(v1alpha1.SubjectKindUser),
		"auth_method": string(AuthMethodLocal), "scope": "openid email roles",
		"email": rbcEmail, "email_verified": true,
	}, []string{"openid", "email", "roles"})
	require.NoError(t, err)
	require.Equal(t, rbcEmail, claimsOf(t, token)["email"], "precondition: the token carries the Secret's email")

	assert.Contains(t, gateRoles(t, f.cfg, ex, token), "acme-admin", "bound on the sub, as the login was")
}

// A token that only claims to be an OIDC session (no idp, which the mint
// derives) is not one: it binds on its recorded key, never on its email.
func TestLiveBindingKey_OnlyAnOIDCMintedSessionBindsOnItsClaim(t *testing.T) {
	cm, err := cache.NewCacheManager("", "live-binding-oidc-only", nil)
	require.NoError(t, err)
	f := newRecordFixture(t, cm, nil)
	for name, claims := range map[string]jwt.MapClaims{
		"an OIDC session":        {"auth_method": string(AuthMethodOIDC), "idp": "oidc"},
		"an auth-code token":     {"auth_method": string(AuthMethodOAuth2), ClaimClientID: rbcClientID},
		"a token with no method": {},
		"an oidc method, no idp": {"auth_method": string(AuthMethodOIDC)},
	} {
		t.Run(name, func(t *testing.T) {
			base := jwt.MapClaims{
				"sub": rbcOpaqueSub, ClaimSubjectKind: string(v1alpha1.SubjectKindUser),
				"scope": "openid email roles", "email": rbcEmail, "email_verified": true,
			}
			for k, v := range claims {
				base[k] = v
			}
			token, err := f.cfg.Signer.SignIdentity(base, []string{"openid", "email", "roles"})
			require.NoError(t, err)
			roles := gateRoles(t, f.cfg, f.ex, token)
			if name == "an OIDC session" {
				assert.Contains(t, roles, "acme-admin", "the IdP asserted the email")
			} else {
				assert.NotContains(t, roles, "acme-admin", "nothing is recorded, so it binds on the sub")
			}
		})
	}
}

// On a host whose claimMappings write the binding claim, an OIDC session
// binds on the raw IdP email its login recorded, never the mapper's output.
func TestLiveBindingKey_MappedHostOIDCSessionBindsOnTheRawEmail(t *testing.T) {
	for _, tc := range []struct {
		name, raw, mapped string
		want              bool
	}{
		{"raw matches, mapped does not", rbcEmail, "alice@elsewhere.example", true},
		{"mapped matches, raw does not", "alice@elsewhere.example", "mallory@acme.io", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cm, err := cache.NewCacheManager("", "live-binding-mapped", nil)
			require.NoError(t, err)
			f := newRecordFixture(t, cm, []dmapper.MappingRule{{
				SourceExpression: `"` + tc.mapped + `"`,
				TargetPropPath:   "email",
			}})
			ctx := context.Background()
			oidcTokens, err := f.ex.ExchangeCode(ctx, "rbc:"+rbcOpaqueSub+"|"+tc.raw+"|true")
			require.NoError(t, err)
			ts, err := f.ex.ExchangeToken(ctx, oidcTokens)
			require.NoError(t, err)
			require.Equal(t, tc.mapped, claimsOf(t, ts.AccessToken)["email"], "precondition: the session carries the mapper's email")

			roles := gateRoles(t, f.cfg, f.ex, ts.AccessToken)
			if tc.want {
				assert.Contains(t, roles, "acme-admin")
			} else {
				assert.NotContains(t, roles, "acme-admin")
			}
		})
	}
}
