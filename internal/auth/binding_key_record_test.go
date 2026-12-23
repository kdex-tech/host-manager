package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/dmapper"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/keys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"kdex.dev/crds/api/v1alpha1"
)

// A PAT carries no IdP claims, so before #312 both PAT paths and whoami
// resolved role bindings on the opaque `sub`: a user whose KDexRoleBinding
// names their email (here a /regex/ over the domain) held the role in their
// browser session and lost it on every PAT. The sites that resolve a user's
// binding key from IdP claims now record it, server-side, per sub; the
// claim-less sites read it back. See kdex-tech/host-manager#312.

const (
	// recBinding is the KDexRoleBinding subject: a regex over the domain,
	// so a match proves the email reached the matcher, not the sub.
	recBinding  = `/@acme\.io$/`
	recResource = "https://mcp.acme.io/api/v1/mcp"
	recAudience = "foo"
)

// recordFixture is a host binding roles on a verified email, behind the mock
// IdP, with an API token manager and refresh tokens, over cm.
type recordFixture struct {
	cfg *Config
	ex  *Exchanger
	tm  *apitoken.TokenManager
}

func newRecordFixture(t *testing.T, cm cache.CacheManager, claimMappings []dmapper.MappingRule) recordFixture {
	t.Helper()

	ih := &IH{}
	server := MockRunningServer(ih)
	t.Cleanup(server.Close)

	tm, err := apitoken.NewTokenManager("test-issuer", apitoken.GenerateDevmodeKeyPair(),
		cm.GetCache("revocation", cache.CacheOptions{}))
	require.NoError(t, err)

	cfg, err := NewConfigBuilder().WithAuthClientLoader(
		func() (map[string]AuthClient, error) {
			return map[string]AuthClient{
				rbcClientID: {ClientID: rbcClientID, ClientSecret: "s3cret", RedirectURIs: []string{rbcRedirectURI}},
			}, nil
		},
	).WithKeyLoader(
		func() (*keys.KeyPairs, error) { return keys.GenerateECDSAKeyPair(), nil },
	).WithOIDCClientConfigLoader(
		func() (*OIDCClientConfig, error) {
			return &OIDCClientConfig{ClientID: "foo", ClientSecret: "bar"}, nil
		},
	).WithAPITokenManagerLoader(
		func() (*apitoken.TokenManager, error) { return tm, nil },
	).WithAudience(recAudience).WithIssuer(server.URL).WithDevMode(true).WithCacheManager(cm).Build(
		&v1alpha1.Auth{
			ClaimMappings: claimMappings,
			OIDCProvider: &v1alpha1.OIDCProvider{
				OIDCProviderURL:  server.URL,
				RoleBindingClaim: "email",
			},
		},
	)
	require.NoError(t, err)
	ih.Handler = MockOIDCProvider(*cfg)

	ex, err := NewExchanger(context.Background(), *cfg, cm, newRoleBindingScopeProvider(t, recBinding), nil)
	require.NoError(t, err)
	return recordFixture{cfg: cfg, ex: ex, tm: tm}
}

// login is a real OIDC login for rbcOpaqueSub with rbcEmail, verified or not.
func (f recordFixture) login(t *testing.T, verified bool) {
	t.Helper()
	ctx := context.Background()
	v := "false"
	if verified {
		v = "true"
	}
	oidcTokens, err := f.ex.ExchangeCode(ctx, "rbc:"+rbcOpaqueSub+"|"+rbcEmail+"|"+v)
	require.NoError(t, err)
	_, err = f.ex.ExchangeToken(ctx, oidcTokens)
	require.NoError(t, err)
}

// userPAT is the API key /-/apitokens/mint issues a user for itself: a
// stateless key on the host audience recording the kind User.
func (f recordFixture) userPAT(t *testing.T, sub string) *apitoken.TokenData {
	t.Helper()
	pat, err := f.tm.MintStatelessKey(recAudience, sub, v1alpha1.SubjectKindUser, "laptop", "", time.Hour)
	require.NoError(t, err)
	data, err := f.tm.ValidateToken(context.Background(), pat, recAudience)
	require.NoError(t, err)
	return data
}

// resourcePAT is the MCP resource PAT the token endpoint mints for an
// authorization_code grant naming an oauth2-protected resource.
func (f recordFixture) resourcePAT(t *testing.T, sub string) *apitoken.TokenData {
	t.Helper()
	pat, _, err := f.ex.MintResourcePAT(t.Context(), recResource, sub, rbcClientID, "openid", time.Hour)
	require.NoError(t, err)
	data, err := f.tm.ValidateToken(context.Background(), pat, recResource)
	require.NoError(t, err)
	return data
}

// patRoles is the roles ex's PAT context for data holds at site.
func patRoles(t *testing.T, ex *Exchanger, data *apitoken.TokenData, site string) []string {
	t.Helper()
	ac, err := ex.PATAuthContext(context.Background(), data, site)
	require.NoError(t, err)
	assert.Equal(t, data.Subject, ac["sub"], "identity stays the PAT's sub")
	roles, err := ac.GetRoles()
	require.NoError(t, err)
	return roles
}

var patSites = []string{SiteHostPAT, SiteProxyPAT}

// After an OIDC login whose verified email matches a /regex/ binding, both
// kinds of PAT for that user resolve the email-keyed role on both PAT paths,
// and the host PAT middleware puts it on the request's context.
func TestBindingKeyRecord_PATsResolveTheLoginKey(t *testing.T) {
	cm, err := cache.NewCacheManager("", "binding-key-record-pats", nil)
	require.NoError(t, err)
	f := newRecordFixture(t, cm, nil)
	f.login(t, true)

	for name, data := range map[string]*apitoken.TokenData{
		"an MCP resource PAT":      f.resourcePAT(t, rbcOpaqueSub),
		"a /-/apitokens/mint user": f.userPAT(t, rbcOpaqueSub),
	} {
		for _, site := range patSites {
			t.Run(name+" at "+site, func(t *testing.T) {
				assert.Contains(t, patRoles(t, f.ex, data, site), "acme-admin")
			})
		}
	}

	t.Run("the host PAT middleware", func(t *testing.T) {
		pat, err := f.tm.MintStatelessKey(recAudience, rbcOpaqueSub, v1alpha1.SubjectKindUser, "cli", "", time.Hour)
		require.NoError(t, err)
		var seen AuthContext
		h := f.cfg.WithAPITokenIdentity(f.ex)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			seen, _ = GetAuthContext(r.Context())
		}))
		req := httptest.NewRequest(http.MethodGet, "/-/check", nil)
		req.Header.Set("Authorization", "Bearer "+pat)
		h.ServeHTTP(httptest.NewRecorder(), req)
		require.NotNil(t, seen)
		roles, err := seen.GetRoles()
		require.NoError(t, err)
		assert.Contains(t, roles, "acme-admin")
		assert.Equal(t, rbcOpaqueSub, seen["sub"])
	})
}

// With nothing recorded for the sub, a PAT binds on the sub, as before #312.
func TestBindingKeyRecord_NoRecordBindsOnSub(t *testing.T) {
	cm, err := cache.NewCacheManager("", "binding-key-record-none", nil)
	require.NoError(t, err)
	f := newRecordFixture(t, cm, nil)

	for _, site := range patSites {
		assert.NotContains(t, patRoles(t, f.ex, f.userPAT(t, rbcOpaqueSub), site), "acme-admin", site)
	}
}

// A later login whose email is not verified resolves the key to the sub, and
// that overwrites the record: the PAT falls back to the sub with it.
func TestBindingKeyRecord_ALoginOnSubClearsTheRecord(t *testing.T) {
	cm, err := cache.NewCacheManager("", "binding-key-record-clear", nil)
	require.NoError(t, err)
	f := newRecordFixture(t, cm, nil)

	f.login(t, true)
	require.Contains(t, patRoles(t, f.ex, f.userPAT(t, rbcOpaqueSub), SiteHostPAT), "acme-admin", "precondition")

	f.login(t, false)
	assert.NotContains(t, patRoles(t, f.ex, f.userPAT(t, rbcOpaqueSub), SiteHostPAT), "acme-admin")
}

// A host whose ClaimMappings writes the binding claim records the OIDC
// login's raw key (the session reads it back live, #313 R2), but a PAT does
// not read it (#311): the PAT binds on its sub.
func TestBindingKeyRecord_MappedBindingClaimPATsBindOnSub(t *testing.T) {
	cm, err := cache.NewCacheManager("", "binding-key-record-mapped", nil)
	require.NoError(t, err)
	f := newRecordFixture(t, cm, []dmapper.MappingRule{{
		SourceExpression: `has(self.email) ? self.email : ""`,
		TargetPropPath:   "email",
	}})
	f.login(t, true)
	got, _, _, err := f.ex.bindingKeyCache.Get(context.Background(), rbcOpaqueSub)
	require.NoError(t, err)
	assert.Equal(t, rbcEmail, got, "the OIDC login records the raw id_token's key")

	for _, site := range patSites {
		assert.NotContains(t, patRoles(t, f.ex, f.userPAT(t, rbcOpaqueSub), site), "acme-admin", site)
	}
}

// The record lives in the shared store: a key one replica records is read by
// another replica of the same host, and by no other host. Each replica is
// its own Exchanger over its own CacheManager, as in production; miniredis
// stands in for Valkey.
func TestBindingKeyRecord_SharedAcrossReplicas(t *testing.T) {
	s := miniredis.RunT(t)
	newCM := func(host string) cache.CacheManager {
		cm, err := cache.NewCacheManager(s.Addr(), host, nil)
		require.NoError(t, err)
		return cm
	}
	a := newRecordFixture(t, newCM("acme-host"), nil)
	b, err := NewExchanger(context.Background(), *a.cfg, newCM("acme-host"), newRoleBindingScopeProvider(t, recBinding), nil)
	require.NoError(t, err)
	other, err := NewExchanger(context.Background(), *a.cfg, newCM("other-host"), newRoleBindingScopeProvider(t, recBinding), nil)
	require.NoError(t, err)

	a.login(t, true)
	pat := a.userPAT(t, rbcOpaqueSub)

	assert.Contains(t, patRoles(t, b, pat, SiteProxyPAT), "acme-admin", "replica B reads what replica A recorded")
	assert.NotContains(t, patRoles(t, other, pat, SiteProxyPAT), "acme-admin", "another host does not")

	// The record is namespaced per host and per binding rule, keyed on the
	// sub, holds the key alone, and lives for the host's maxSessionAge.
	class := bindingKeyClass("email", true)
	require.Equal(t, class, a.ex.bindingKeyCache.Class())
	key := "{acme-host:" + class + ":" + cache.SurvivingGeneration + "}:" + rbcOpaqueSub
	got, err := s.Get(key)
	require.NoError(t, err)
	assert.Equal(t, rbcEmail, got)
	assert.Equal(t, a.cfg.MaxSessionAge, s.TTL(key))
}

// An authorization-code redemption records the key its identity claims
// resolve, and so does each refresh of that lineage.
func TestBindingKeyRecord_AuthCodeAndRefreshRecord(t *testing.T) {
	ctx := context.Background()
	ex := newAuthCodeRBCExchanger(t, "binding-key-record-authcode", time.Hour)
	pat := &apitoken.TokenData{Subject: rbcOpaqueSub, SubjectKind: v1alpha1.SubjectKindUser}

	require.NotContains(t, patRoles(t, ex, pat, SiteProxyPAT), "acme-admin", "precondition: nothing recorded yet")

	ts, err := ex.RedeemAuthorizationCode(ctx, rbcAuthCode(t, ex, jwt.MapClaims{
		"email": rbcEmail, "email_verified": true,
	}), rbcClientID, rbcRedirectURI, "")
	require.NoError(t, err)
	assert.Contains(t, patRoles(t, ex, pat, SiteProxyPAT), "acme-admin", "the redemption recorded the key")

	// Tombstone the record; the refresh writes it again.
	require.NoError(t, ex.bindingKeyCache.Set(ctx, rbcOpaqueSub, ""))
	ex.bindingKeyMemo.forget(rbcOpaqueSub)
	require.NotContains(t, patRoles(t, ex, pat, SiteProxyPAT), "acme-admin")
	_, err = ex.RedeemRefreshToken(ctx, ts.RefreshToken, rbcClientID)
	require.NoError(t, err)
	assert.Contains(t, patRoles(t, ex, pat, SiteProxyPAT), "acme-admin", "the refresh recorded the key")
}

// An auth-code session whose binding claim a ClaimMappings rule writes binds
// on `sub` (#311), and records nothing, not even a tombstone: the key its
// login recorded from the raw id_token stands for the OIDC session (#313
// R2). A PAT on such a host does not read the record.
func TestBindingKeyRecord_AuthCodeMappedClaimRecordsNothing(t *testing.T) {
	ctx := context.Background()
	ex := newAuthCodeRBCExchanger(t, "binding-key-record-authcode-mapped", time.Hour, mappingWrites("email"))
	pat := &apitoken.TokenData{Subject: rbcOpaqueSub, SubjectKind: v1alpha1.SubjectKindUser}

	// What the user's OIDC login recorded.
	require.NoError(t, ex.bindingKeyCache.Set(ctx, rbcOpaqueSub, rbcEmail))
	ts, err := ex.RedeemAuthorizationCode(ctx, rbcAuthCode(t, ex, jwt.MapClaims{
		"email": rbcEmail, "email_verified": true,
	}), rbcClientID, rbcRedirectURI, "")
	require.NoError(t, err)
	_, err = ex.RedeemRefreshToken(ctx, ts.RefreshToken, rbcClientID)
	require.NoError(t, err)
	got, _, _, err := ex.bindingKeyCache.Get(ctx, rbcOpaqueSub)
	require.NoError(t, err)
	assert.Equal(t, rbcEmail, got, "neither the redemption nor its refresh overwrites the login's key")

	assert.NotContains(t, patRoles(t, ex, pat, SiteProxyPAT), "acme-admin", "a PAT does not read the record")
}

// A host binding on `sub` has no record at all.
func TestBindingKeyRecord_BindingOnSubHasNoRecord(t *testing.T) {
	for _, claim := range []string{"", "sub"} {
		ex := newAuthCodeRBCExchanger(t, "binding-key-record-sub", time.Hour, bindOn(claim))
		assert.Nil(t, ex.bindingKeyCache, "claim %q", claim)
		bs, err := ex.RecordedBindingSubject(rbcOpaqueSub, v1alpha1.SubjectKindUser, SiteWhoami)
		require.NoError(t, err)
		assert.Equal(t, rbcOpaqueSub, bs.Key)
	}
}

// Changing the binding rule strands the records written under the old one.
func TestBindingKeyRecord_ClassNamesTheRule(t *testing.T) {
	assert.NotEqual(t, bindingKeyClass("email", true), bindingKeyClass("email", false))
	assert.NotEqual(t, bindingKeyClass("email", true), bindingKeyClass("upn", true))
}

// failingBindingKeyCache fails every read and write.
type failingBindingKeyCache struct{ cache.Cache }

func (failingBindingKeyCache) Get(context.Context, string) (string, bool, bool, error) {
	return "", false, false, errCacheBackendDown
}

func (failingBindingKeyCache) Set(context.Context, string, string, ...cache.SetOption) error {
	return errCacheBackendDown
}

// A store that fails binds the PAT on its sub, and says so at V(0) under the
// site, once per backoff window (TestBindingKeyMemo_BackoffAfterAnError),
// naming neither the key nor the sub. A failed write does not fail the
// login.
func TestBindingKeyRecord_StoreErrorBindsOnSub(t *testing.T) {
	logs := captureRoleBindingLog(t, 0)
	cm, err := cache.NewCacheManager("", "binding-key-record-error", nil)
	require.NoError(t, err)
	f := newRecordFixture(t, cm, nil)
	f.ex.bindingKeyCache = failingBindingKeyCache{f.ex.bindingKeyCache}

	f.login(t, true)
	assert.Contains(t, logs.String(), "failed to record a role-binding key")
	// The failed write still memoized what the login resolved on this
	// replica (V-2); drop it to reach the read path.
	f.ex.bindingKeyMemo.forget(rbcOpaqueSub)

	for _, site := range patSites {
		assert.NotContains(t, patRoles(t, f.ex, f.userPAT(t, rbcOpaqueSub), site), "acme-admin", site)
	}
	assert.Contains(t, logs.String(), `"site"="`+patSites[0]+`"`)
	assert.Equal(t, 1, strings.Count(logs.String(), "failed to read the recorded role-binding key"),
		"the second read is backed off")
	assert.NotContains(t, logs.String(), rbcEmail)
	assert.NotContains(t, logs.String(), rbcOpaqueSub)
}

// A Client-kind PAT binds on its own id whatever is recorded under it.
func TestBindingKeyRecord_ClientPATUnaffected(t *testing.T) {
	cm, err := cache.NewCacheManager("", "binding-key-record-client", nil)
	require.NoError(t, err)
	f := newRecordFixture(t, cm, nil)
	// Nothing writes a record for a client; one planted there must still
	// not be read.
	require.NoError(t, f.ex.bindingKeyCache.Set(context.Background(), rbcClientID, rbcEmail))

	ac, err := f.ex.PATAuthContext(context.Background(), &apitoken.TokenData{Subject: rbcClientID, SubjectKind: v1alpha1.SubjectKindClient}, SiteHostPAT)
	require.NoError(t, err)
	roles, err := ac.GetRoles()
	require.NoError(t, err)
	assert.NotContains(t, roles, "acme-admin")
	assert.Equal(t, string(v1alpha1.SubjectKindClient), ac[ClaimSubjectKind])
}

// A recorded key that names a client is refused, as the login that would
// resolve it now is (#243).
func TestBindingKeyRecord_ClientNamedKeyRefused(t *testing.T) {
	cm, err := cache.NewCacheManager("", "binding-key-record-client-named", nil)
	require.NoError(t, err)
	f := newRecordFixture(t, cm, nil)
	require.NoError(t, f.ex.bindingKeyCache.Set(context.Background(), rbcOpaqueSub, rbcClientID))

	_, err = f.ex.PATAuthContext(context.Background(), f.userPAT(t, rbcOpaqueSub), SiteHostPAT)
	require.ErrorIs(t, err, ErrSubjectNamesClient)
}

// The lookup changes the binding key only: a subject revocation still
// refuses the PAT.
func TestBindingKeyRecord_RevocationStillApplies(t *testing.T) {
	cm, err := cache.NewCacheManager("", "binding-key-record-revoked", nil)
	require.NoError(t, err)
	f := newRecordFixture(t, cm, nil)
	f.login(t, true)
	data := f.userPAT(t, rbcOpaqueSub)
	require.Contains(t, patRoles(t, f.ex, data, SiteHostPAT), "acme-admin", "precondition")

	data.SubjectKind = v1alpha1.SubjectKindClient // the veto refuses a Client that is not configured
	_, err = f.ex.PATAuthContext(context.Background(), data, SiteHostPAT)
	require.ErrorIs(t, err, ErrCredentialKindRefused)
}
