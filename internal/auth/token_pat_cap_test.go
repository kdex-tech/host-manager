package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/keys"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// kdex-tech/host-manager#261 (T2b review I1): a subject at its revocation
// cap is refused at the token endpoint BEFORE its grant is spent. The
// refresh token, or the authorization code, survives the 429.

const capTestResource = "https://dev.knowdrive.ai/api/v1/mcp"
const capTestSubject = "alice@example.com"

type capTokenEndpoint struct {
	ex   *Exchanger
	tm   *apitoken.TokenManager
	post func(form url.Values) *httptest.ResponseRecorder
}

// newCapTokenEndpoint is a token endpoint with the refresh-token and
// auth-code stores enabled (so a code is single-use), two clients, and the
// resource capTestResource oauth2-protected.
func newCapTokenEndpoint(t *testing.T) *capTokenEndpoint {
	t.Helper()
	return newCapTokenEndpointOn(t, nil)
}

// newCapTokenEndpointOn is newCapTokenEndpoint with its revocation store
// wrapped by wrap (none when nil).
func newCapTokenEndpointOn(t *testing.T, wrap func(cache.Cache) cache.Cache) *capTokenEndpoint {
	t.Helper()
	keyPairs := keys.GenerateECDSAKeyPair()
	signer, err := sign.NewSigner("aud", time.Hour, "iss", &keyPairs.ActiveKey().Private, keyPairs.ActiveKey().KeyId, nil)
	require.NoError(t, err)
	cm, err := cache.NewCacheManager("", "test-host", nil)
	require.NoError(t, err)
	revocations := cm.GetCache("revocation", cache.CacheOptions{})
	if wrap != nil {
		revocations = wrap(revocations)
	}
	tm, err := apitoken.NewTokenManager("test-issuer", apitoken.GenerateDevmodeKeyPair(), revocations)
	require.NoError(t, err)

	client := func(id string) AuthClient {
		return AuthClient{ClientID: id, ClientSecret: id + "-secret", RedirectURIs: []string{"http://localhost/cb"}}
	}
	cfg := Config{
		ActivePair:      keyPairs.ActiveKey(),
		KeyPairs:        keyPairs,
		Clients:         map[string]AuthClient{"valid-client": client("valid-client"), "other-client": client("other-client")},
		Signer:          *signer,
		TokenTTL:        time.Hour,
		RefreshTokenTTL: time.Hour,
		TokenManager:    tm,
	}
	sp := &mockScopeProvider{
		resolveIdentity: func(subject string, password string) (jwt.MapClaims, error) {
			return nil, fmt.Errorf("mock auth failed")
		},
		resolveRolesAndEntitlements: func(subject string) ([]string, []string, error) {
			return []string{"role1"}, []string{"entitlement1"}, nil
		},
	}
	ex, err := NewExchanger(context.Background(), cfg, cm, sp, nil)
	require.NoError(t, err)
	require.True(t, ex.IsRefreshTokenEnabled())
	require.NotNil(t, ex.authCodeCache, "a code must be single-use for this test")

	o := &OAuth2{
		AuthExchanger:     ex,
		ResourceAudiences: map[string]bool{capTestResource: true},
		AccessTokenTTL:    time.Hour,
	}
	return &capTokenEndpoint{ex: ex, tm: tm, post: func(form url.Values) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/-/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		o.OAuth2TokenHandler(w, req)
		return w
	}}
}

func (e *capTokenEndpoint) fillCap(t *testing.T) {
	t.Helper()
	for i := range apitoken.RevocationCap {
		require.NoError(t, e.tm.RevokeByMetadata(t.Context(), capTestResource, capTestSubject, fmt.Sprintf("key-%d", i), 0))
	}
}

func (e *capTokenEndpoint) refreshToken(t *testing.T, clientID string) string {
	t.Helper()
	id, err := e.ex.createRefreshToken(t.Context(), RefreshTokenClaims{
		AuthMethod: "local",
		ClientID:   clientID,
		Scope:      "openid profile",
		Subject:    capTestSubject,
	})
	require.NoError(t, err)
	return id
}

func (e *capTokenEndpoint) code(t *testing.T) string {
	t.Helper()
	code, err := e.ex.CreateAuthorizationCode(t.Context(), AuthorizationCodeClaims{
		Subject:     capTestSubject,
		ClientID:    "valid-client",
		Scope:       "openid profile",
		RedirectURI: "http://localhost/cb",
		AuthMethod:  "local",
		Exp:         time.Now().Add(time.Minute).Unix(),
	})
	require.NoError(t, err)
	return code
}

func refreshForm(token, resource string) url.Values {
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {"valid-client"},
		"client_secret": {"valid-client-secret"},
		"refresh_token": {token},
	}
	if resource != "" {
		form.Set("resource", resource)
	}
	return form
}

func codeForm(code, resource string) url.Values {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"valid-client"},
		"client_secret": {"valid-client-secret"},
		"code":          {code},
		"redirect_uri":  {"http://localhost/cb"},
	}
	if resource != "" {
		form.Set("resource", resource)
	}
	return form
}

func oauthBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var resp map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp), w.Body.String())
	return resp
}

func requireRevocationLimit(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusTooManyRequests, w.Code, w.Body.String())
	assert.Equal(t, "revocation_limit", oauthBody(t, w)["error"])
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
}

// The refresh token survives a cap refusal: the same token, redeemed again,
// is a live grant and rotates.
func TestTokenEndpointCap_RefreshTokenSurvivesTheRefusal(t *testing.T) {
	e := newCapTokenEndpoint(t)
	e.fillCap(t)
	token := e.refreshToken(t, "valid-client")

	requireRevocationLimit(t, e.post(refreshForm(token, capTestResource)))
	requireRevocationLimit(t, e.post(refreshForm(token, capTestResource)))

	// Without the resource no PAT is minted, so the cap does not apply:
	// the grant the refusals left alone redeems and rotates.
	w := e.post(refreshForm(token, ""))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.NotEmpty(t, oauthBody(t, w)["refresh_token"])
}

// After a revoke-all frees the cap, the same refresh token is still on
// record: it is refused for the revoke-all itself (#257: it authenticated
// before it), not as a token that is gone.
func TestTokenEndpointCap_RefreshTokenIsStillOnRecordAfterARevokeAll(t *testing.T) {
	e := newCapTokenEndpoint(t)
	e.fillCap(t)
	token := e.refreshToken(t, "valid-client")

	requireRevocationLimit(t, e.post(refreshForm(token, capTestResource)))

	// Past the per-key entries' skew margin (#250), so the revoke-all
	// compacts them all and the cap is free.
	time.Sleep(2050 * time.Millisecond)
	require.NoError(t, e.tm.RevokeSubject(t.Context(), capTestSubject, 0))
	e.tm.WaitForCompactions()
	require.NoError(t, e.tm.RefuseMint(t.Context(), capTestResource, capTestSubject, ResourcePATAction), "the revoke-all freed the cap")

	w := e.post(refreshForm(token, capTestResource))
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	body := oauthBody(t, w)
	assert.Equal(t, "invalid_grant", body["error"])
	assert.Contains(t, body["error_description"], "session revoked",
		"the refresh token survived the 429; a spent one answers not found")
}

// A fresh grant for the same subject mints once the cap is free: the
// pre-check reads the same count the mint does.
func TestTokenEndpointCap_AFreedCapMintsAgain(t *testing.T) {
	e := newCapTokenEndpoint(t)
	e.fillCap(t)
	requireRevocationLimit(t, e.post(refreshForm(e.refreshToken(t, "valid-client"), capTestResource)))

	time.Sleep(2050 * time.Millisecond)
	require.NoError(t, e.tm.RevokeSubject(t.Context(), capTestSubject, 0))
	e.tm.WaitForCompactions()
	time.Sleep(1100 * time.Millisecond) // a later authentication than the revoke-all, in whole seconds

	w := e.post(refreshForm(e.refreshToken(t, "valid-client"), capTestResource))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	data, err := e.tm.ValidateToken(t.Context(), oauthBody(t, w)["access_token"].(string), capTestResource)
	require.NoError(t, err)
	assert.Equal(t, capTestSubject, data.Subject)
}

// The authorization code is read without being redeemed, so it survives a
// cap refusal too.
func TestTokenEndpointCap_AuthorizationCodeSurvivesTheRefusal(t *testing.T) {
	e := newCapTokenEndpoint(t)
	e.fillCap(t)
	code := e.code(t)

	requireRevocationLimit(t, e.post(codeForm(code, capTestResource)))

	w := e.post(codeForm(code, ""))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.NotEmpty(t, oauthBody(t, w)["access_token"])

	// And it is still single-use.
	w = e.post(codeForm(code, ""))
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	assert.Equal(t, "invalid_grant", oauthBody(t, w)["error"])
}

// requireRevocationSettling is the 503 of a resource-PAT mint inside the
// key's revocation skew margin (#250).
func requireRevocationSettling(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
	assert.Equal(t, "revocation_settling", oauthBody(t, w)["error"])
	assert.Contains(t, []string{"1", "2"}, w.Header().Get("Retry-After"))
	assert.Equal(t, "no-store", w.Header().Get("Cache-Control"))
}

// revokeResourcePAT revokes the subject's resource-PAT key (revoke-any, so
// the cap is untouched): a re-mint is settling for the skew margin.
func (e *capTokenEndpoint) revokeResourcePAT(t *testing.T) {
	t.Helper()
	require.NoError(t, e.tm.RevokeByMetadata(t.Context(), capTestResource, capTestSubject, ResourcePATAction, 0, apitoken.RevokeAny()))
}

// The settling 503 (#250) is refused before the grant is spent too: the
// same refresh token mints the resource PAT once the margin has passed.
func TestTokenEndpointSettling_RefreshTokenSurvivesTheRefusal(t *testing.T) {
	e := newCapTokenEndpoint(t)
	token := e.refreshToken(t, "valid-client")
	e.revokeResourcePAT(t)

	requireRevocationSettling(t, e.post(refreshForm(token, capTestResource)))

	time.Sleep(2100 * time.Millisecond)
	w := e.post(refreshForm(token, capTestResource))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	body := oauthBody(t, w)
	assert.NotEmpty(t, body["refresh_token"])
	_, err := e.tm.ValidateToken(t.Context(), body["access_token"].(string), capTestResource)
	require.NoError(t, err, "the PAT minted after the margin is not revoked")
}

// Same for an authorization code: it is read, not redeemed, so it mints
// once the margin has passed.
func TestTokenEndpointSettling_AuthorizationCodeSurvivesTheRefusal(t *testing.T) {
	e := newCapTokenEndpoint(t)
	code := e.code(t)
	e.revokeResourcePAT(t)

	requireRevocationSettling(t, e.post(codeForm(code, capTestResource)))

	time.Sleep(2100 * time.Millisecond)
	w := e.post(codeForm(code, capTestResource))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	_, err := e.tm.ValidateToken(t.Context(), oauthBody(t, w)["access_token"].(string), capTestResource)
	require.NoError(t, err)
}

// The pre-check answers only for a grant this client holds: a refresh token
// issued to another client gets the redemption's own refusal, so a 429 says
// nothing about a subject whose grant the caller does not own.
func TestTokenEndpointCap_AnotherClientsGrantIsNotPreChecked(t *testing.T) {
	e := newCapTokenEndpoint(t)
	e.fillCap(t)

	w := e.post(refreshForm(e.refreshToken(t, "other-client"), capTestResource))
	require.Equal(t, http.StatusBadRequest, w.Code, w.Body.String())
	assert.Equal(t, "invalid_grant", oauthBody(t, w)["error"])
}

// RefuseMint is the predicate mintKey applies, both halves: refused at the
// cap (not below it), and refused, as settling, for a key inside its
// revocation's skew margin.
func TestRefuseMint_IsTheMintPredicate(t *testing.T) {
	e := newCapTokenEndpoint(t)
	ctx := t.Context()
	for i := range apitoken.RevocationCap - 1 {
		require.NoError(t, e.tm.RevokeByMetadata(ctx, capTestResource, capTestSubject, fmt.Sprintf("key-%d", i), 0))
	}
	require.NoError(t, e.tm.RefuseMint(ctx, capTestResource, capTestSubject, ResourcePATAction))
	require.NoError(t, e.tm.RevokeByMetadata(ctx, capTestResource, capTestSubject, "last", 0))
	assert.ErrorIs(t, e.tm.RefuseMint(ctx, capTestResource, capTestSubject, ResourcePATAction), apitoken.ErrRevocationLimit)

	require.NoError(t, e.tm.RevokeByMetadata(ctx, capTestResource, "bob", ResourcePATAction, 0))
	var settling *apitoken.RevocationSettlingError
	require.ErrorAs(t, e.tm.RefuseMint(ctx, capTestResource, "bob", ResourcePATAction), &settling)
	assert.NoError(t, e.tm.RefuseMint(ctx, capTestResource, "bob", "another-key"), "only the revoked key is settling")
}
