/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/dmapper"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/keys"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"kdex.dev/crds/api/v1alpha1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

const (
	rbcFocalHost = "acme-host"
	rbcNamespace = "acme-ns"
)

// newRoleBindingScopeProvider builds a REAL scopeProvider (roles.go, not the
// mockScopeProvider used elsewhere in this package) backed by a fake
// controller-runtime client carrying one KDexRole/KDexRoleBinding pair. This
// task threads the OIDC login's binding key into
// FindInternalRolesAndEntitlements, so the fixture must exercise the actual
// KDexRoleBinding.Spec.Subject match, not a stub that ignores its argument.
// Modeled on TestNewRoleProvider's cb() helper (roles_test.go).
func newRoleBindingScopeProvider(t *testing.T, boundSubject string) InternalIdentityProvider {
	t.Helper()

	c := newRBCClient(t,
		&v1alpha1.KDexRole{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "acme-admin",
				Namespace: rbcNamespace,
			},
			Spec: v1alpha1.KDexRoleSpec{
				HostRef: v1.LocalObjectReference{Name: rbcFocalHost},
				Rules: []v1alpha1.PolicyRule{
					{Resources: []string{"page"}, Verbs: []string{"read"}},
				},
			},
		},
		&v1alpha1.KDexRoleBinding{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "acme-admin-binding",
				Namespace: rbcNamespace,
			},
			Spec: v1alpha1.KDexRoleBindingSpec{
				HostRef: v1.LocalObjectReference{Name: rbcFocalHost},
				Subject: boundSubject,
				Roles:   []string{"acme-admin"},
			},
		},
	)

	sp, err := NewRoleProvider(context.Background(), c, rbcFocalHost, rbcNamespace, nil)
	require.NoError(t, err)
	return sp
}

// newRBCClient is the fake controller-runtime client a real scopeProvider
// lists KDexRoles and KDexRoleBindings from, indexed on spec.hostRef.name as
// the manager's cache is.
func newRBCClient(t *testing.T, objs ...client.Object) client.Client {
	t.Helper()

	s := runtime.NewScheme()
	require.NoError(t, v1.AddToScheme(s))
	require.NoError(t, v1alpha1.AddToScheme(s))

	return fake.NewClientBuilder().WithScheme(s).WithIndex(
		&v1alpha1.KDexRoleBinding{},
		"spec.hostRef.name", func(rawObj client.Object) []string {
			rb := rawObj.(*v1alpha1.KDexRoleBinding)
			if rb.Spec.HostRef.Name == "" {
				return nil
			}
			return []string{rb.Spec.HostRef.Name}
		},
	).WithIndex(
		&v1alpha1.KDexRole{},
		"spec.hostRef.name", func(rawObj client.Object) []string {
			role := rawObj.(*v1alpha1.KDexRole)
			if role.Spec.HostRef.Name == "" {
				return nil
			}
			return []string{role.Spec.HostRef.Name}
		},
	).WithObjects(objs...).Build()
}

// accessTokenRoles decodes the (unverified) `roles` claim of a minted access
// token, mirroring tokenEntitlements's decode of `entitlements` above.
func accessTokenRoles(t *testing.T, token string) []string {
	t.Helper()
	claims := jwt.MapClaims{}
	_, _, err := jwt.NewParser(jwt.WithoutClaimsValidation()).ParseUnverified(token, claims)
	require.NoError(t, err)
	out := []string{}
	switch v := claims["roles"].(type) {
	case []any:
		for _, r := range v {
			if s, ok := r.(string); ok {
				out = append(out, s)
			}
		}
	case []string:
		out = append(out, v...)
	}
	return out
}

// accessTokenSubject decodes the (unverified) `sub` claim of a minted access
// token.
func accessTokenSubject(t *testing.T, token string) string {
	t.Helper()
	claims := jwt.MapClaims{}
	_, _, err := jwt.NewParser(jwt.WithoutClaimsValidation()).ParseUnverified(token, claims)
	require.NoError(t, err)
	sub, _ := claims.GetSubject()
	return sub
}

// TestExchangeTokenEmailRoleBinding pins the RoleBindingClaim feature on the
// OIDC login path: with RoleBindingClaim: "email" configured, a login whose
// verified id_token carries an opaque `sub` and a distinct `email` must
// resolve roles/entitlements against the EMAIL (the only claim any
// KDexRoleBinding in this fixture names), while identity -- the signed
// token's `sub` -- remains the opaque IdP subject untouched.
//
// Before Task 5's change, ExchangeToken called
// FindInternalRolesAndEntitlements(sub) directly: a KDexRoleBinding keyed on
// the email could never match, and this test fails with no "acme-admin" role
// on the minted token.
func TestExchangeTokenEmailRoleBinding(t *testing.T) {
	const (
		opaqueSub = "104187opaque"
		email     = "alice@acme.io"
	)

	ctx := context.Background()
	ih := &IH{}
	server := MockRunningServer(ih)
	defer server.Close()

	cacheManager, err := cache.NewCacheManager("", "rbc-login-test", new(1*time.Hour))
	require.NoError(t, err)

	cfg, err := NewConfigBuilder().WithAuthClientLoader(
		func() (map[string]AuthClient, error) { return map[string]AuthClient{}, nil },
	).WithKeyLoader(
		func() (*keys.KeyPairs, error) { return keys.GenerateECDSAKeyPair(), nil },
	).WithOIDCClientConfigLoader(
		func() (*OIDCClientConfig, error) {
			return &OIDCClientConfig{ClientID: "foo", ClientSecret: "bar"}, nil
		},
	).WithAudience("foo").WithIssuer(server.URL).WithDevMode(true).WithCacheManager(
		cacheManager,
	).Build(
		&v1alpha1.Auth{
			OIDCProvider: &v1alpha1.OIDCProvider{
				OIDCProviderURL: server.URL,
				// The feature under test: bind roles on `email`, not `sub`.
				// RequireEmailVerified is left nil, which config.go resolves to
				// the secure default (true) -- exercised here because the
				// synthetic id_token below asserts email_verified=true.
				RoleBindingClaim: "email",
			},
		},
	)
	require.NoError(t, err)
	assert.Equal(t, "email", cfg.OIDC.RoleBindingClaim)
	assert.True(t, cfg.OIDC.RequireEmailVerified)

	ih.Handler = MockOIDCProvider(*cfg)

	sp := newRoleBindingScopeProvider(t, email)
	ex, err := NewExchanger(ctx, *cfg, cacheManager, sp, nil)
	require.NoError(t, err)

	// See TokenHandler (exchange_test.go): an "rbc:<sub>|<email>|<verified>"
	// code is the synthetic escape hatch for minting an id_token whose sub and
	// email differ, which every other fixture in this package cannot express.
	oidcTokens, err := ex.ExchangeCode(ctx, "rbc:"+opaqueSub+"|"+email+"|true")
	require.NoError(t, err)

	ts, err := ex.ExchangeToken(ctx, oidcTokens)
	require.NoError(t, err)

	// Role from the email-keyed binding is present.
	assert.Contains(t, accessTokenRoles(t, ts.AccessToken), "acme-admin",
		"the email-keyed KDexRoleBinding must resolve a role for this login")
	// Identity is still the opaque sub, NOT the email.
	assert.Equal(t, opaqueSub, accessTokenSubject(t, ts.AccessToken),
		"identity must remain the opaque IdP sub -- only role resolution keys on email")
	assert.Equal(t, opaqueSub, ts.Subject, "TokenSet.Subject must also remain the opaque sub")
}

// TestExchangeTokenEmailRoleBinding_UnverifiedEmailFallsBackToSub is the
// negative half of the feature: RequireEmailVerified defaults to true, so an
// id_token whose email_verified is false must NOT bind roles via email --
// resolution falls back to `sub`, which the fixture's KDexRoleBinding does not
// name, so no role is resolved.
func TestExchangeTokenEmailRoleBinding_UnverifiedEmailFallsBackToSub(t *testing.T) {
	const (
		opaqueSub = "104187opaque"
		email     = "alice@acme.io"
	)

	ctx := context.Background()
	ih := &IH{}
	server := MockRunningServer(ih)
	defer server.Close()

	cacheManager, err := cache.NewCacheManager("", "rbc-unverified-test", new(1*time.Hour))
	require.NoError(t, err)

	cfg, err := NewConfigBuilder().WithAuthClientLoader(
		func() (map[string]AuthClient, error) { return map[string]AuthClient{}, nil },
	).WithKeyLoader(
		func() (*keys.KeyPairs, error) { return keys.GenerateECDSAKeyPair(), nil },
	).WithOIDCClientConfigLoader(
		func() (*OIDCClientConfig, error) {
			return &OIDCClientConfig{ClientID: "foo", ClientSecret: "bar"}, nil
		},
	).WithAudience("foo").WithIssuer(server.URL).WithDevMode(true).WithCacheManager(
		cacheManager,
	).Build(
		&v1alpha1.Auth{
			OIDCProvider: &v1alpha1.OIDCProvider{
				OIDCProviderURL:  server.URL,
				RoleBindingClaim: "email",
			},
		},
	)
	require.NoError(t, err)

	ih.Handler = MockOIDCProvider(*cfg)

	sp := newRoleBindingScopeProvider(t, email)
	ex, err := NewExchanger(ctx, *cfg, cacheManager, sp, nil)
	require.NoError(t, err)

	oidcTokens, err := ex.ExchangeCode(ctx, "rbc:"+opaqueSub+"|"+email+"|false")
	require.NoError(t, err)

	ts, err := ex.ExchangeToken(ctx, oidcTokens)
	require.NoError(t, err)

	assert.NotContains(t, accessTokenRoles(t, ts.AccessToken), "acme-admin",
		"an unverified email must not bind roles; resolution falls back to sub, "+
			"which the fixture's KDexRoleBinding does not name")
	assert.Equal(t, opaqueSub, accessTokenSubject(t, ts.AccessToken))
}

// TestAuthCodeEmailRoleBinding pins Task 7: the authorization-code mint must
// resolve the role-binding key from the IdP-claims snapshot carried inside the
// auth code (AuthorizationCodeClaims.IDPClaims), the same way the OIDC login
// (ExchangeToken) and refresh (mintTokensFromSubject) paths already do.
//
// This is a genuine round trip: CreateAuthorizationCode encrypts the claims
// (including IDPClaims) into a JWE, and RedeemAuthorizationCode decrypts it
// and calls mintTokensFromCode -- exercising the `idpc` JSON tag along the
// way. Before Task 7, mintTokensFromCode resolved roles/entitlements on
// claims.Subject (the opaque sub), so the email-keyed KDexRoleBinding here
// could never match and the test fails with no "acme-admin" role on the
// minted token.
func TestAuthCodeEmailRoleBinding(t *testing.T) {
	ctx := context.Background()
	ex := newAuthCodeRBCExchanger(t, "auth-code-rbc-test", 0)

	// IDPClaims mirrors what the /-/authorize handler snapshots from the
	// session's authContext (idpClaimSnapshot(jwt.MapClaims(authCtx))): the
	// non-reserved claims asserted at login, including email/email_verified.
	ts, err := ex.RedeemAuthorizationCode(ctx, rbcAuthCode(t, ex, jwt.MapClaims{
		"email":          rbcEmail,
		"email_verified": true,
	}), rbcClientID, rbcRedirectURI, "")
	require.NoError(t, err)

	assert.Contains(t, accessTokenRoles(t, ts.AccessToken), "acme-admin",
		"the email-keyed KDexRoleBinding must resolve a role for this auth-code redemption")
	assert.Equal(t, rbcOpaqueSub, accessTokenSubject(t, ts.AccessToken),
		"identity must remain the opaque IdP sub -- only role resolution keys on email")
	assert.Equal(t, rbcOpaqueSub, ts.Subject, "TokenSet.Subject must also remain the opaque sub")
}

const (
	rbcOpaqueSub   = "104187opaque"
	rbcEmail       = "alice@acme.io"
	rbcClientID    = "app"
	rbcRedirectURI = "https://app.example.com/cb"
)

// newAuthCodeRBCExchanger is the authorization-code fixture: a real signer
// (so mintTokensFromCode completes, mirroring newReplayTestExchanger in
// exchange_authcode_replay_test.go), the rbcClientID client, roles bound on
// a verified `email` exactly as applyOIDC configures from
// KDexHost.Spec.Auth.OIDCProvider, and a real scopeProvider whose only
// KDexRoleBinding names rbcEmail. A non-zero refreshTTL enables refresh
// tokens. Each opt adjusts the Config before the Exchanger is built.
func newAuthCodeRBCExchanger(t *testing.T, cacheName string, refreshTTL time.Duration, opts ...func(*Config)) *Exchanger {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cs := crypto.Signer(priv)
	signer, err := sign.NewSigner("test-aud", time.Hour, "test-iss", &cs, "test-kid", nil)
	require.NoError(t, err)

	cfg := Config{
		Issuer:     "test-iss",
		Audience:   "test-aud",
		Signer:     *signer,
		ActivePair: &keys.KeyPair{ActiveKey: true, KeyId: "test-kid", Private: cs},
		Clients: map[string]AuthClient{
			rbcClientID: {
				ClientID:     rbcClientID,
				RedirectURIs: []string{rbcRedirectURI},
			},
		},
		RefreshTokenTTL: refreshTTL,
	}
	cfg.OIDC.BlockKey = "0123456789abcdef0123456789abcdef"
	cfg.OIDC.RoleBindingClaim = "email"
	cfg.OIDC.RequireEmailVerified = true
	for _, opt := range opts {
		opt(&cfg)
	}

	cm, err := cache.NewCacheManager("", cacheName, nil)
	require.NoError(t, err)

	ex, err := NewExchanger(context.Background(), cfg, cm, newRoleBindingScopeProvider(t, rbcEmail), nil)
	require.NoError(t, err)
	return ex
}

// rbcAuthCode mints an authorization code for rbcOpaqueSub carrying
// idpClaims. "roles" must be requested: SignScoped strips the `roles` claim
// unless the granted scope includes it (sign.go), independent of
// role-binding resolution.
func rbcAuthCode(t *testing.T, ex *Exchanger, idpClaims jwt.MapClaims) string {
	t.Helper()
	code, err := ex.CreateAuthorizationCode(context.Background(), AuthorizationCodeClaims{
		AuthMethod:  AuthMethodOAuth2,
		ClientID:    rbcClientID,
		RedirectURI: rbcRedirectURI,
		Subject:     rbcOpaqueSub,
		Exp:         time.Now().Add(time.Minute).Unix(),
		Scope:       "openid roles entitlements",
		IDPClaims:   idpClaims,
	})
	require.NoError(t, err)
	require.NotEmpty(t, code)
	return code
}

// rotateAndAssert runs check on ts for steps[0], then for each later step
// rotates the refresh token once and runs check on the rotated set, so a
// test pins a property across a whole refresh lineage.
func rotateAndAssert(t *testing.T, ex *Exchanger, ts TokenSet, steps []string, check func(t *testing.T, step string, ts TokenSet)) {
	t.Helper()
	for i, step := range steps {
		if i > 0 {
			require.NotEmpty(t, ts.RefreshToken, "the %s needs a refresh token to rotate", step)
			var err error
			ts, err = ex.RedeemRefreshToken(context.Background(), ts.RefreshToken, rbcClientID)
			require.NoError(t, err, step)
		}
		check(t, step, ts)
	}
}

// TestAuthCodeEmailRoleBinding_SurvivesRefreshRotations is the #311
// regression: an MCP / OAuth2 authorization-code session must keep its
// email-keyed role across refresh rotations, not only at redemption. The
// auth-code mint stored its refresh record without IDPClaims, so every
// rotation re-minted through mintTokensFromSubject with nil idpClaims,
// resolveBindingKey fell back to the opaque `sub`, and the role vanished at
// the first refresh. Two rotations: the first proves the redemption's
// record carries the claims, the second that a rotation's record does too.
func TestAuthCodeEmailRoleBinding_SurvivesRefreshRotations(t *testing.T) {
	ctx := context.Background()
	ex := newAuthCodeRBCExchanger(t, "auth-code-rbc-refresh-test", time.Hour)

	ts, err := ex.RedeemAuthorizationCode(ctx, rbcAuthCode(t, ex, jwt.MapClaims{
		"email":          rbcEmail,
		"email_verified": true,
	}), rbcClientID, rbcRedirectURI, "")
	require.NoError(t, err)

	for i, step := range []string{"redemption", "first refresh", "second refresh"} {
		if i > 0 {
			require.NotEmpty(t, ts.RefreshToken, "the %s needs a refresh token to rotate", step)
			ts, err = ex.RedeemRefreshToken(ctx, ts.RefreshToken, rbcClientID)
			require.NoError(t, err, step)
		}
		assert.Contains(t, accessTokenRoles(t, ts.AccessToken), "acme-admin",
			"the email-keyed KDexRoleBinding must resolve a role on the %s", step)
		assert.Equal(t, rbcOpaqueSub, accessTokenSubject(t, ts.AccessToken),
			"identity must remain the opaque IdP sub on the %s", step)
		assert.Equal(t, rbcOpaqueSub, ts.Subject, "TokenSet.Subject on the %s", step)
	}
}

// TestAuthCodeRefresh_DoesNotReplaySessionGrants pins what an authorization
// code's IDPClaims may carry forward. The snapshot is taken from the SESSION
// token (oauth2.go AuthorizeHandler), so besides the IdP's identity claims it
// holds this host's own derived output: the roles and entitlements resolved
// at login, and any claim a ClaimMappings rule emitted. Replayed, those would
// outlive a revoked KDexRoleBinding for the whole refresh lineage (the replay
// unions roles, and mergeBackendClaims never overwrites a replayed claim with
// the fresh backend value). Only the identity claims and the role-binding
// claim are carried; everything host-derived is re-derived at every mint.
func TestAuthCodeRefresh_DoesNotReplaySessionGrants(t *testing.T) {
	ctx := context.Background()
	ex := newAuthCodeRBCExchanger(t, "auth-code-rbc-stale-test", time.Hour)

	ts, err := ex.RedeemAuthorizationCode(ctx, rbcAuthCode(t, ex, jwt.MapClaims{
		"email":          rbcEmail,
		"email_verified": true,
		"roles":          []any{"stale-role"},
		"entitlements":   []any{"pages:stale:read"},
	}), rbcClientID, rbcRedirectURI, "")
	require.NoError(t, err)

	for i, step := range []string{"redemption", "first refresh", "second refresh"} {
		if i > 0 {
			ts, err = ex.RedeemRefreshToken(ctx, ts.RefreshToken, rbcClientID)
			require.NoError(t, err, step)
		}
		roles := accessTokenRoles(t, ts.AccessToken)
		assert.Contains(t, roles, "acme-admin", step)
		assert.NotContains(t, roles, "stale-role",
			"a role from the session snapshot must not be replayed on the %s", step)
		assert.NotContains(t, tokenEntitlements(t, ts.AccessToken), "pages:stale:read",
			"an entitlement from the session snapshot must not be replayed on the %s", step)
	}
}

// TestAuthorizeAndRedeem_EmailRoleBinding_SurvivesSessionProjection is the
// Task 8 regression: TestAuthCodeEmailRoleBinding above proves mintTokensFromCode
// resolves roles correctly GIVEN a populated AuthorizationCodeClaims.IDPClaims,
// but it hand-builds that IDPClaims map with email_verified already present --
// it never exercises how IDPClaims is actually produced in production.
//
// In production (oauth2.go AuthorizeHandler), IDPClaims is a snapshot of the
// SESSION token's claims (idpClaimSnapshot(jwt.MapClaims(authCtx))), and that
// session token was itself minted by a real login via SignScoped, which runs
// sign.Signer.Project. Project's custom-claim whitelist historically allow-
// listed "email" but not "email_verified", so the session token -- and thus
// the auth code's IDPClaims snapshot taken from it -- NEVER carried
// email_verified. Under the default secure config (RequireEmailVerified unset
// => true), resolveBindingKey then always fell back to `sub`, silently
// under-granting the email-keyed role on every authorization-code redemption
// (OAuth2/MCP/PKCE clients), even though the OIDC-login and refresh paths
// (which resolve the binding key from the RAW, pre-projection id_token claims)
// granted it correctly.
//
// This test drives the REAL production path end-to-end instead of hand-
// building IDPClaims:
//  1. ExchangeToken performs a real OIDC login (via the "rbc:" mock-IdP escape
//     hatch) and mints the SESSION access token exactly as production does
//     (SignScoped -> sign.Project/confineByScope).
//  2. That session token is decoded, exactly as the auth middleware would, to
//     build the request's AuthContext.
//  3. The REAL AuthorizeHandler (not a hand-built AuthorizationCodeClaims)
//     snapshots that AuthContext into the auth code's IDPClaims.
//  4. RedeemAuthorizationCode mints the final access token.
//
// Before the sign.go fix (email_verified added to Project's whitelist and to
// confineByScope's email-scope family), this test FAILS: the redeemed token
// carries no "acme-admin" role because email_verified never survived the
// session token's projection into the auth code's IDPClaims snapshot.
func TestAuthorizeAndRedeem_EmailRoleBinding_SurvivesSessionProjection(t *testing.T) {
	ctx := context.Background()
	// RequireEmailVerified is left nil/unset, which config.go resolves to the
	// secure DEFAULT (true) -- the exact config under which the defect
	// silently under-granted the role.
	f := newOIDCRBCFixture(t, "rbc-authorize-roundtrip-test", nil)
	require.Equal(t, "email", f.cfg.OIDC.RoleBindingClaim)
	require.True(t, f.cfg.OIDC.RequireEmailVerified, "precondition: exercising the DEFAULT secure config")

	// Step 1: a REAL OIDC login mints the session access token exactly as
	// production does -- ExchangeToken -> SignScoped -> sign.Project /
	// confineByScope. Role resolution inside ExchangeToken itself reads the
	// RAW (pre-projection) id_token claims, so this step alone would already
	// grant the role; the defect is downstream, in what the MINTED token
	// carries forward.
	sessionTS := f.login(t)

	// Steps 2-3: the session token, decoded as the auth middleware would,
	// drives the REAL /-/authorize handler -- no hand-built
	// AuthorizationCodeClaims anywhere in this test. "roles" must be
	// requested: SignScoped strips the `roles` claim unless the granted scope
	// includes it, independent of role-binding resolution.
	code := f.authorize(t, sessionTS.AccessToken, "openid roles")

	// Step 4: redeem the code exactly as the token endpoint does, then
	// refresh once: the refresh record the redemption stored must carry the
	// binding claim too (#311).
	ts, err := f.ex.RedeemAuthorizationCode(ctx, code, rbcClientID, rbcRedirectURI, "")
	require.NoError(t, err)

	for i, step := range []string{"redemption", "refresh"} {
		if i > 0 {
			require.NotEmpty(t, ts.RefreshToken, "the redemption must issue a refresh token")
			ts, err = f.ex.RedeemRefreshToken(ctx, ts.RefreshToken, rbcClientID)
			require.NoError(t, err, step)
		}
		assert.Contains(t, accessTokenRoles(t, ts.AccessToken), "acme-admin",
			"the email-keyed KDexRoleBinding must resolve a role on the auth-code %s under "+
				"the DEFAULT secure config (RequireEmailVerified unset => true); this requires "+
				"email_verified to survive the session token's projection so the auth code's "+
				"IDPClaims snapshot carries it", step)
		assert.Equal(t, rbcOpaqueSub, accessTokenSubject(t, ts.AccessToken),
			"identity must remain the opaque IdP sub on the %s -- only role resolution keys on email", step)
		assert.Equal(t, rbcOpaqueSub, ts.Subject, "TokenSet.Subject must also remain the opaque sub on the %s", step)
	}
}

// TestMintPaths_ClaimMappingsSeeIdPClaims is #311's "also in scope": the
// three mints of one person's tokens -- the OIDC login, the
// authorization-code redemption an MCP client makes from that session, and
// that code's refresh -- must hand a host's ClaimMappings the same IdP
// claims. The auth-code mint folded in only the resolved roles and backend
// claims, so a rule reading `email` saw nothing on an MCP token.
//
// It also pins that the replay adds no claim to what is EMITTED: for the same
// scopes, the auth-code tokens carry exactly the OIDC-login token's claim
// keys, except `idp` (decided from the auth method; an auth-code token is an
// OAuth2 grant) and `client_id` (the client it was issued to, #295). The
// signer's projection and scope confinement, not the replay, decide what a
// token carries.
func TestMintPaths_ClaimMappingsSeeIdPClaims(t *testing.T) {
	ctx := context.Background()
	f := newOIDCRBCFixture(t, "rbc-claim-parity-test", []dmapper.MappingRule{{
		SourceExpression: `has(self.email) ? self.email : "absent"`,
		TargetPropPath:   "mapped_email",
	}})

	login := f.login(t)
	code := f.authorize(t, login.AccessToken, strings.Join(defaultSessionScopes, " "))
	redeemed, err := f.ex.RedeemAuthorizationCode(ctx, code, rbcClientID, rbcRedirectURI, "")
	require.NoError(t, err)
	require.NotEmpty(t, redeemed.RefreshToken)
	refreshed, err := f.ex.RedeemRefreshToken(ctx, redeemed.RefreshToken, rbcClientID)
	require.NoError(t, err)

	loginClaims := unverifiedClaims(t, login.AccessToken)
	for _, tc := range []struct {
		name  string
		token string
	}{
		{"oidc login", login.AccessToken},
		{"auth-code redemption", redeemed.AccessToken},
		{"auth-code refresh", refreshed.AccessToken},
	} {
		claims := unverifiedClaims(t, tc.token)
		assert.Equal(t, rbcEmail, claims["mapped_email"],
			"a ClaimMappings rule reading `email` must see it on the %s", tc.name)
		assert.Equal(t, rbcOpaqueSub, claims["sub"], tc.name)
		assert.Contains(t, accessTokenRoles(t, tc.token), "acme-admin", tc.name)
		if tc.name == "oidc login" {
			continue
		}
		want := claimKeys(loginClaims)
		delete(want, "idp")
		want[ClaimClientID] = struct{}{}
		assert.Equal(t, want, claimKeys(claims),
			"the %s must emit the OIDC login's claim keys for the same scopes (bar idp, client_id)", tc.name)
	}
}

// oidcRBCFixture is a host whose OIDC login binds roles on a verified
// `email` (RequireEmailVerified at its default), with the rbcClientID OAuth
// client and refresh tokens at the config default, behind the mock IdP.
type oidcRBCFixture struct {
	cfg *Config
	ex  *Exchanger
}

func newOIDCRBCFixture(t *testing.T, cacheName string, claimMappings []dmapper.MappingRule) oidcRBCFixture {
	t.Helper()

	ih := &IH{}
	server := MockRunningServer(ih)
	t.Cleanup(server.Close)

	cacheManager, err := cache.NewCacheManager("", cacheName, new(1*time.Hour))
	require.NoError(t, err)

	cfg, err := NewConfigBuilder().WithAuthClientLoader(
		func() (map[string]AuthClient, error) {
			return map[string]AuthClient{
				rbcClientID: {ClientID: rbcClientID, RedirectURIs: []string{rbcRedirectURI}},
			}, nil
		},
	).WithKeyLoader(
		func() (*keys.KeyPairs, error) { return keys.GenerateECDSAKeyPair(), nil },
	).WithOIDCClientConfigLoader(
		func() (*OIDCClientConfig, error) {
			return &OIDCClientConfig{ClientID: "foo", ClientSecret: "bar"}, nil
		},
	).WithAudience("foo").WithIssuer(server.URL).WithDevMode(true).WithCacheManager(
		cacheManager,
	).Build(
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

	ex, err := NewExchanger(context.Background(), *cfg, cacheManager, newRoleBindingScopeProvider(t, rbcEmail), nil)
	require.NoError(t, err)
	return oidcRBCFixture{cfg: cfg, ex: ex}
}

// login performs a real OIDC login for rbcOpaqueSub with a verified rbcEmail
// (the mock IdP's "rbc:" code) and returns the session token set.
func (f oidcRBCFixture) login(t *testing.T) TokenSet {
	t.Helper()
	ctx := context.Background()
	oidcTokens, err := f.ex.ExchangeCode(ctx, "rbc:"+rbcOpaqueSub+"|"+rbcEmail+"|true")
	require.NoError(t, err)
	ts, err := f.ex.ExchangeToken(ctx, oidcTokens)
	require.NoError(t, err)
	return ts
}

// authorize drives the REAL /-/authorize handler for rbcClientID with the
// session token decoded into the request's AuthContext, as the auth
// middleware would, and returns the authorization code it issued.
func (f oidcRBCFixture) authorize(t *testing.T, sessionToken, scope string) string {
	t.Helper()
	o := &OAuth2{AuthConfig: f.cfg, AuthExchanger: f.ex}

	u, _ := url.Parse("/-/oauth/authorize")
	q := u.Query()
	q.Set("client_id", rbcClientID)
	q.Set("response_type", "code")
	q.Set("redirect_uri", rbcRedirectURI)
	q.Set("scope", scope)
	u.RawQuery = q.Encode()

	req := httptest.NewRequest("GET", u.String(), nil)
	req = req.WithContext(SetAuthContext(req.Context(), AuthContext(unverifiedClaims(t, sessionToken))))

	w := httptest.NewRecorder()
	o.AuthorizeHandler(w, req)

	resp := w.Result()
	require.Equal(t, http.StatusFound, resp.StatusCode)
	loc, err := resp.Location()
	require.NoError(t, err)
	code := loc.Query().Get("code")
	require.NotEmpty(t, code, "a real authorization code should have been minted")
	return code
}

// unverifiedClaims decodes a minted token's claims without verifying it.
func unverifiedClaims(t *testing.T, token string) jwt.MapClaims {
	t.Helper()
	claims := jwt.MapClaims{}
	_, _, err := jwt.NewParser(jwt.WithoutClaimsValidation()).ParseUnverified(token, claims)
	require.NoError(t, err)
	return claims
}

// claimKeys is the set of claim names a token carries. The per-token
// identifiers (iat/exp/jti) are on every token, so they are kept: a missing
// one is as much a difference as an extra claim.
func claimKeys(claims jwt.MapClaims) map[string]struct{} {
	set := make(map[string]struct{}, len(claims))
	for k := range claims {
		set[k] = struct{}{}
	}
	return set
}
