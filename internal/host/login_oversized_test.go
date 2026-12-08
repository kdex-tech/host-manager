package host

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/keys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// oversizedIdentity vouches for any login with an identity claim too large
// for a session cookie, as an over-sharing identity source would.
type oversizedIdentity struct{}

func (oversizedIdentity) FindInternal(subject, _ string) (jwt.MapClaims, error) {
	return jwt.MapClaims{"sub": subject, "name": strings.Repeat("n", 5000)}, nil
}

func (oversizedIdentity) FindInternalRolesAndEntitlements(auth.BindingSubject, *auth.BindingNames) ([]string, []string, error) {
	return nil, nil, nil
}

// TestLoginPost_OversizedSessionIsALoginError pins #313's loud failure on
// the local login: a session token too large for a cookie answers 500, not
// a 303 the browser would follow without the cookie and loop on.
func TestLoginPost_OversizedSessionIsALoginError(t *testing.T) {
	hh := newTestHostHandlerWithDomain(t, "app.example")
	cm, err := cache.NewCacheManager("", "oversized-login-test", nil)
	require.NoError(t, err)
	cfg, err := auth.NewConfigBuilder().
		WithAuthClientLoader(func() (map[string]auth.AuthClient, error) { return map[string]auth.AuthClient{}, nil }).
		WithKeyLoader(func() (*keys.KeyPairs, error) { return keys.GenerateECDSAKeyPair(), nil }).
		WithOIDCClientConfigLoader(func() (*auth.OIDCClientConfig, error) { return nil, nil }).
		WithAudience("https://app.example").WithIssuer("https://app.example").WithDevMode(true).WithCacheManager(cm).
		Build(&kdexv1alpha1.Auth{})
	require.NoError(t, err)
	ex, err := auth.NewExchanger(t.Context(), *cfg, cm, oversizedIdentity{}, nil)
	require.NoError(t, err)
	hh.authConfig, hh.authExchanger = cfg, ex

	req := httptest.NewRequest(http.MethodPost, "/-/login", strings.NewReader("username=alice&password=pw&return=/docs"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	hh.LoginPost(rr, req)

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	assert.Equal(t, "Login failed: the session is too large for a browser cookie\n", rr.Body.String())
	assert.Empty(t, rr.Result().Cookies(), "no cookie the browser would drop")
	assert.Empty(t, rr.Header().Get("Location"))
}
