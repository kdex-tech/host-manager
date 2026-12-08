package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/keys"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// capturedLog is a logger at verbosity v, and what it wrote.
func capturedLog(v int) (context.Context, *strings.Builder) {
	var logged strings.Builder
	logger := funcr.New(func(_, args string) { logged.WriteString(args + "\n") }, funcr.Options{Verbosity: v})
	return logf.IntoContext(context.Background(), logger), &logged
}

// Q5 (INTEGRITY-5): a refused binding is logged by its fixed reason, never
// by the error text, which names the binding key (here the sub, which names
// a client; a key may be an email, #215).
func TestRefreshSessionGrants_RefusalLogNamesNoKey(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cs := crypto.Signer(priv)
	signer, err := sign.NewSigner("test-aud", time.Hour, "test-iss", &cs, "test-kid", nil)
	require.NoError(t, err)
	cfg := &Config{
		Issuer: "test-iss", Audience: "test-aud", CookieName: "auth_token",
		ActivePair: &keys.KeyPair{ActiveKey: true, KeyId: "test-kid", Private: cs},
		Signer:     *signer,
		Clients:    map[string]AuthClient{clientNamed: {ClientID: clientNamed}},
	}
	cm, err := cache.NewCacheManager("", "grant-refusal-log", nil)
	require.NoError(t, err)
	ex, err := NewExchanger(context.Background(), *cfg, cm, newRoleBindingScopeProvider(t, clientNamed), nil)
	require.NoError(t, err)

	ctx, logged := capturedLog(1)
	ac := AuthContext{"sub": clientNamed, ClaimSubjectKind: "User", "scope": "openid roles entitlements"}
	cfg.refreshSessionGrants(ctx, ac, ex)

	assert.Contains(t, logged.String(), ErrSubjectNamesClient.Error())
	assert.NotContains(t, logged.String(), clientNamed)
}

// Q5: a failed resolve is logged by its stage, never by the failure's text,
// which may carry a backend's URL or answer.
func TestResolveLiveGrants_FailureLogNamesTheStageOnly(t *testing.T) {
	p := &lookupCountingProvider{}
	p.lookupErr = errors.New("POST https://lookup.example/private: 503 for alice@corp.example")
	cfg, ex := newLookupExchanger(t, p)

	ctx, logged := capturedLog(1)
	ac := AuthContext{"sub": "alice", ClaimSubjectKind: "User", "scope": "openid roles entitlements"}
	cfg.refreshSessionGrants(ctx, ac, ex)

	assert.Contains(t, logged.String(), `"stage"="backend lookup"`)
	assert.NotContains(t, logged.String(), "lookup.example")
	assert.NotContains(t, logged.String(), "alice@corp.example")
}

// browserCookies applies a response's Set-Cookie headers to the cookies a
// browser held, as it would: a cleared cookie is dropped, a set one replaced.
func browserCookies(held []*http.Cookie, w *httptest.ResponseRecorder) []*http.Cookie {
	jar := map[string]*http.Cookie{}
	for _, c := range held {
		jar[c.Name] = c
	}
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(jar, c.Name)
		} else {
			jar[c.Name] = c
		}
	}
	out := make([]*http.Cookie, 0, len(jar))
	for _, c := range jar {
		out = append(out, c)
	}
	return out
}

// Q4 (INTEGRITY-3, SEC-4): a near-expiry refresh whose token is too large
// for a cookie consumed the refresh token. The refresh cookie is cleared, so
// later requests do not re-redeem the consumed token, and the refusal is
// logged once, not once per request.
func TestWithAuthentication_AutoExtend_OversizedRefusalClearsTheRefreshCookie(t *testing.T) {
	cfg, ex, priv := newAutoExtendTestSetup(t)
	oversizedRefresh(t, ex, "big-near-expiry-2")
	current := signAccessToken(t, priv, jwt.MapClaims{
		"sub": "alice", "iss": cfg.Issuer, "aud": cfg.Audience, ClaimSubjectKind: "User",
		"iat": time.Now().Add(-55 * time.Minute).Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
	})

	ctx, logged := capturedLog(0)
	h := cfg.WithAuthentication(ex)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ac, ok := GetAuthContext(r.Context())
		require.True(t, ok, "the current token stays the identity")
		assert.Equal(t, "alice", ac["sub"])
	}))
	held := []*http.Cookie{
		{Name: cfg.CookieName, Value: current},
		{Name: cfg.CookieName + "_refresh", Value: "big-near-expiry-2"},
	}
	for i := range 3 {
		r := httptest.NewRequest(http.MethodGet, "/", nil).WithContext(ctx)
		for _, c := range held {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if i == 0 {
			var cleared bool
			for _, c := range w.Result().Cookies() {
				assert.Empty(t, c.Value, "the oversized token is never written")
				cleared = cleared || (c.Name == cfg.CookieName+"_refresh" && c.MaxAge < 0)
			}
			assert.True(t, cleared, "the consumed refresh cookie is cleared")
		}
		held = browserCookies(held, w)
	}
	errorLines := strings.Count(logged.String(), "refusing to write a session cookie") +
		strings.Count(logged.String(), "Failed to refresh token")
	assert.Equal(t, 1, errorLines, logged.String())
}
