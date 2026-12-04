package host

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/keys"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/require"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// emailBindingProvider grants its entitlement to a User whose binding key
// matches a /regex/ over the domain, as a KDexRoleBinding naming one would.
type emailBindingProvider struct{ stubInternalIdentityProvider }

var acmeEmails = regexp.MustCompile(`@acme\.io$`)

func (emailBindingProvider) FindInternalRolesAndEntitlements(bs auth.BindingSubject, _ *auth.BindingNames) ([]string, []string, error) {
	if bs.Kind == kdexv1alpha1.SubjectKindUser && acmeEmails.MatchString(bs.Key) {
		return []string{"acme-admin"}, []string{"pages:/admin:read"}, nil
	}
	return nil, nil, nil
}

// whoami reports the roles a user's binding key grants, not only the sub's:
// the key the user's last login or authorization-code redemption recorded
// (#312). Before, whoami resolved on the opaque sub and reported nothing.
func TestReverseProxy_WhoamiResolvesTheRecordedBindingKey(t *testing.T) {
	logf.SetLogger(logr.Discard())
	const (
		sub         = "104187opaque"
		email       = "alice@acme.io"
		clientID    = "app"
		redirectURI = "https://app.example.com/cb"
	)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cs := crypto.Signer(priv)
	signer, err := sign.NewSigner("test-aud", time.Hour, "test-iss", &cs, "test-kid", nil)
	require.NoError(t, err)
	exCfg := auth.Config{
		Issuer: "test-iss", Audience: "test-aud", Signer: *signer,
		ActivePair: &keys.KeyPair{ActiveKey: true, KeyId: "test-kid", Private: cs},
		Clients:    map[string]auth.AuthClient{clientID: {ClientID: clientID, RedirectURIs: []string{redirectURI}}},
	}
	exCfg.OIDC.BlockKey = "0123456789abcdef0123456789abcdef"
	exCfg.OIDC.RoleBindingClaim = "email"
	exCfg.OIDC.RequireEmailVerified = true

	cm, err := cache.NewCacheManager("", "whoami-binding-key-test", nil)
	require.NoError(t, err)
	ex, err := auth.NewExchanger(t.Context(), exCfg, cm, emailBindingProvider{}, nil)
	require.NoError(t, err)

	fn := newServiceBackedMCPFunction(t, upstream.URL)
	hh := &HostHandler{
		log: logr.Discard(), scheme: "https", cacheManager: cm,
		authChecker:   &entitlementGateChecker{},
		host:          &kdexv1alpha1.KDexHostSpec{Routing: kdexv1alpha1.Routing{Domains: []string{mintProxyDomain}}},
		functions:     []kdexv1alpha1.KDexFunction{*fn},
		authConfig:    testAuthConfigForMint(t),
		authExchanger: ex,
	}
	whoami := func(t *testing.T) WhoamiResult {
		t.Helper()
		body := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"whoami"}}`
		req := httptest.NewRequest(http.MethodPost, mintProxyBasePath, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		// A PAT's context: the sub and its kind, no email. The gate admits
		// an authenticated caller, one carrying an entitlement.
		req = req.WithContext(auth.SetAuthContext(req.Context(), auth.AuthContext{
			"sub": sub, auth.ClaimSubjectKind: string(kdexv1alpha1.SubjectKindUser),
			"entitlements": []any{"pages:/:read"},
		}))
		rec := httptest.NewRecorder()
		hh.reverseProxyHandler(fn, mintProxyIssuer).ServeHTTP(rec, req)
		require.Equal(t, http.StatusOK, rec.Code)
		var resp struct {
			Result struct {
				StructuredContent WhoamiResult `json:"structuredContent"`
			} `json:"result"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
		return resp.Result.StructuredContent
	}

	require.NotContains(t, whoami(t).Entitlements, "pages:/admin:read", "nothing recorded: binds on sub")

	code, err := ex.CreateAuthorizationCode(t.Context(), auth.AuthorizationCodeClaims{
		AuthMethod: auth.AuthMethodOAuth2, ClientID: clientID, RedirectURI: redirectURI, Subject: sub,
		Exp: time.Now().Add(time.Minute).Unix(), Scope: "openid roles entitlements",
		IDPClaims: jwt.MapClaims{"email": email, "email_verified": true},
	})
	require.NoError(t, err)
	_, err = ex.RedeemAuthorizationCode(t.Context(), code, clientID, redirectURI, "")
	require.NoError(t, err)

	require.Contains(t, whoami(t).Entitlements, "pages:/admin:read", "whoami binds on the recorded email")
}
