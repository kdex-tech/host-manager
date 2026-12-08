package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSetSessionCookies pins #313's loud failure: a session or refresh
// cookie whose name and value exceed what a browser keeps is never written,
// so the browser cannot silently drop it and loop on a 303. Neither cookie
// is written when either would be too large.
func TestSetSessionCookies(t *testing.T) {
	t.Run("within the limit both are written", func(t *testing.T) {
		w := httptest.NewRecorder()
		require.NoError(t, SetSessionCookies(context.Background(), w, "auth_token", "access", "refresh", true))
		cookies := w.Result().Cookies()
		require.Len(t, cookies, 2)
		assert.Equal(t, "auth_token", cookies[0].Name)
		assert.Equal(t, "access", cookies[0].Value)
		assert.True(t, cookies[0].HttpOnly)
		assert.True(t, cookies[0].Secure)
		assert.Equal(t, http.SameSiteLaxMode, cookies[0].SameSite)
		assert.Equal(t, "/", cookies[0].Path)
		assert.Equal(t, "auth_token_refresh", cookies[1].Name)
	})

	t.Run("no refresh token writes the session cookie alone", func(t *testing.T) {
		w := httptest.NewRecorder()
		require.NoError(t, SetSessionCookies(context.Background(), w, "auth_token", "access", "", false))
		require.Len(t, w.Result().Cookies(), 1)
	})

	for name, tc := range map[string]struct{ access, refresh string }{
		"an oversized session cookie": {strings.Repeat("a", maxSessionCookieBytes), "refresh"},
		"an oversized refresh cookie": {"access", strings.Repeat("r", maxSessionCookieBytes)},
	} {
		t.Run(name+" writes nothing", func(t *testing.T) {
			w := httptest.NewRecorder()
			err := SetSessionCookies(context.Background(), w, "auth_token", tc.access, tc.refresh, true)
			require.ErrorIs(t, err, ErrSessionCookieTooLarge)
			assert.Empty(t, w.Result().Cookies())
		})
	}

	t.Run("the limit counts the name", func(t *testing.T) {
		w := httptest.NewRecorder()
		value := strings.Repeat("a", maxSessionCookieBytes-len("auth_token"))
		require.NoError(t, SetSessionCookies(context.Background(), w, "auth_token", value, "", false))
		err := SetSessionCookies(context.Background(), httptest.NewRecorder(), "auth_token", value+"a", "", false)
		require.ErrorIs(t, err, ErrSessionCookieTooLarge)
	})
}

// oversizedRefresh seeds a refresh record whose next mint carries an
// identity claim too large for a cookie, as an IdP with oversized claims
// would produce.
func oversizedRefresh(t *testing.T, ex *Exchanger, tokenID string) {
	t.Helper()
	seedRefreshToken(t, ex, tokenID, RefreshTokenClaims{
		Subject: "alice", AuthMethod: AuthMethodLocal, Scope: "openid profile",
		IDPClaims: jwt.MapClaims{"name": strings.Repeat("n", maxSessionCookieBytes)},
		ExpiresAt: time.Now().Add(time.Hour).Unix(), OriginalIssuedAt: time.Now().Unix(),
	})
}

// On the near-expiry auto-extend path an oversized refreshed token is not
// written: the current, still-valid token stays the cookie and the
// request's identity.
func TestWithAuthentication_AutoExtend_OversizedTokenKeepsTheCurrentOne(t *testing.T) {
	cfg, ex, priv := newAutoExtendTestSetup(t)
	oversizedRefresh(t, ex, "big-near-expiry")
	current := signAccessToken(t, priv, jwt.MapClaims{
		"sub": "alice", "iss": cfg.Issuer, "aud": cfg.Audience, ClaimSubjectKind: "User",
		"iat": time.Now().Add(-55 * time.Minute).Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
	})

	var seen AuthContext
	h := cfg.WithAuthentication(ex)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = GetAuthContext(r.Context())
	}))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: current})
	r.AddCookie(&http.Cookie{Name: cfg.CookieName + "_refresh", Value: "big-near-expiry"})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	for _, c := range w.Result().Cookies() {
		assert.Equal(t, cfg.CookieName+"_refresh", c.Name, "only the consumed refresh cookie is touched")
		assert.Empty(t, c.Value, "an oversized token must not be written")
	}
	require.NotNil(t, seen, "the current token stays the identity")
	assert.Equal(t, "alice", seen["sub"])
	assert.NotContains(t, seen, "name", "the request does not switch to the token it could not store")
}

// On the expired-token auto-extend path there is no valid token to keep:
// an oversized refreshed token is not written, the request continues
// anonymously, and the stale cookies are cleared.
func TestWithAuthentication_AutoExtend_OversizedTokenAfterExpiry(t *testing.T) {
	cfg, ex, priv := newAutoExtendTestSetup(t)
	oversizedRefresh(t, ex, "big-expired")

	var seen AuthContext
	h := cfg.WithAuthentication(ex)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen, _ = GetAuthContext(r.Context())
	}))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.AddCookie(&http.Cookie{Name: cfg.CookieName, Value: mintExpiredAccessToken(t, priv)})
	r.AddCookie(&http.Cookie{Name: cfg.CookieName + "_refresh", Value: "big-expired"})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)

	assert.Nil(t, seen, "no identity without a token the browser can keep")
	for _, c := range w.Result().Cookies() {
		assert.Empty(t, c.Value, "only clears are written, never the oversized token")
	}
}

// The OIDC callback fails loudly too: a session token too large for a
// cookie (here from an oversized IdP subject) answers 500, not the 303 the
// browser would follow without the cookie.
func TestOAuthGet_OversizedSessionIsALoginError(t *testing.T) {
	f := newOIDCFixture(t)
	o := f.oauth2()
	idp, cookie := startLogin(t, o, "return=%2Fdocs")
	st, err := f.ex.openLoginState(cookie.Value)
	require.NoError(t, err)

	w := callback(o, url.Values{
		"code":  {loginCode(strings.Repeat("s", maxSessionCookieBytes), st.Nonce, st.Verifier)},
		"state": {idp.Query().Get("state")},
	}.Encode(), cookie)

	assert.Equal(t, http.StatusInternalServerError, w.Code)
	assert.Equal(t, sessionCookieTooLargeMessage+"\n", w.Body.String())
	assert.Empty(t, w.Header().Get("Location"))
	assert.Nil(t, sessionCookie(o, w), "no session cookie the browser would drop")
}
