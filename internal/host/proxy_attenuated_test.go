package host

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kdex-tech/dmapper"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	"github.com/kdex-tech/host-manager/internal/keys"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// A FAT minted for an attenuated credential says so (auth.ClaimAttenuated),
// so token exchange refuses it rather than re-inflate it to the subject's
// full grants; a function claimMappings rule can neither clear nor forge
// the mark. A FAT minted for a full credential (a JWT session, an API token,
// scoped or not) is not marked and stays exchangeable. #332.

// attenuationFixture is a proxy whose FATs an Exchanger with the same key
// can exchange, behind a function whose rules try to clear the mark.
type attenuationFixture struct {
	handler   http.Handler
	tm        *apitoken.TokenManager
	fatHeader *string
	ex        *auth.Exchanger
}

func newAttenuationFixture(t *testing.T, rule string) *attenuationFixture {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	exCfg := kindsClientConfig()
	exCfg.ActivePair = &keys.KeyPair{ActiveKey: true, KeyId: "test-kid", Private: crypto.Signer(priv)}
	exCfg.Issuer = "https://api-host.example.com"
	exCfg.Audience = apitokenBridgeHostAudience
	exCfg.TokenTTL = time.Hour

	idp := kindsRoleProvider(t)
	fn := apiKeySecuredFunction("/v1/api", true)
	fn.Spec.ClaimMappings = []dmapper.MappingRule{{SourceExpression: rule, TargetPropPath: auth.ClaimAttenuated}}
	handler, tm, fatHeader, _ := apitokenBridgeFixtureFor(t, fn, idp, exCfg, nil)
	ex, err := auth.NewExchanger(t.Context(), exCfg, nil, idp, nil)
	require.NoError(t, err)
	return &attenuationFixture{handler: handler, tm: tm, fatHeader: fatHeader, ex: ex}
}

// call serves one request (under ac when non-nil) and returns the FAT.
func (f *attenuationFixture) call(t *testing.T, ac auth.AuthContext, prep func(*http.Request)) string {
	t.Helper()
	*f.fatHeader = ""
	req := httptest.NewRequest(http.MethodGet, "/v1/api", nil)
	if ac != nil {
		req = req.WithContext(auth.SetAuthContext(t.Context(), ac))
	}
	if prep != nil {
		prep(req)
	}
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.NotEmpty(t, *f.fatHeader)
	return *f.fatHeader
}

func (f *attenuationFixture) exchange(fat string) error {
	_, err := f.ex.ExchangeSubjectToken(strings.TrimPrefix(fat, "Bearer "), permitAllTarget("https://fn-b.example"))
	return err
}

func TestProxyFAT_CapabilityIsMarkedAndNotExchangeable(t *testing.T) {
	f := newAttenuationFixture(t, "false") // a rule trying to clear the mark
	fat := f.call(t, auth.AuthContext{
		"sub": "alice", auth.CapUsesClaim: true, auth.ClaimSubjectKind: "User",
		"entitlements": []any{"functions:read"},
	}, nil)
	assert.Equal(t, true, decodeFAT(t, fat)[auth.ClaimAttenuated], "a rule cannot clear the mark")
	err := f.exchange(fat)
	require.Error(t, err)
	assert.NotErrorIs(t, err, auth.ErrServerError)
}

func TestProxyFAT_FullCredentialsAreNotMarkedAndStayExchangeable(t *testing.T) {
	f := newAttenuationFixture(t, "true") // a rule trying to forge the mark

	t.Run("JWT session", func(t *testing.T) {
		fat := f.call(t, auth.AuthContext{
			"sub": "alice", auth.ClaimSubjectKind: "User", "entitlements": []any{"functions:read"},
		}, nil)
		assert.NotContains(t, decodeFAT(t, fat), auth.ClaimAttenuated, "a rule cannot forge the mark")
		require.NoError(t, f.exchange(fat))
	})

	for name, scope := range map[string]string{"plain API token": "", "scoped API token": "s"} {
		t.Run(name, func(t *testing.T) {
			pat, err := f.tm.MintStatelessKey(apitokenBridgeHostAudience, "alice", kdexv1alpha1.SubjectKindUser, "laptop-"+scope, scope, time.Hour)
			require.NoError(t, err)
			fat := f.call(t, nil, func(r *http.Request) { r.Header.Set("X-API-TOKEN", pat) })
			assert.NotContains(t, decodeFAT(t, fat), auth.ClaimAttenuated)
			require.NoError(t, f.exchange(fat), "an API token always acts with both families")
		})
	}
}

// A /-/transfer/ link is a capability: the FAT minted for its redemption is
// marked, though its context carries no kdx_cap.
func TestProxyFAT_TransferLinkIsMarked(t *testing.T) {
	hh := newTestHostHandlerForProxy(t, testURLAuthConfig(t))
	mux := http.NewServeMux()
	var saw auth.AuthContext
	mux.HandleFunc("GET /api/v1/files/", func(w http.ResponseWriter, r *http.Request) {
		saw, _ = auth.GetAuthContext(r.Context())
		w.WriteHeader(http.StatusOK)
	})
	hh.Mux = mux
	hh.transferHandler(mux, map[string]ko.PathInfo{})

	res, err := hh.mintCapabilityToken(t.Context(), "alice", kdexv1alpha1.SubjectKindUser, []string{capKindEntitlement},
		MintTokenRequest{
			Entitlements: []string{capKindEntitlement},
			Delivery:     deliveryURL,
			Target:       &TransferTarget{Method: http.MethodGet, Path: "/api/v1/files/abc/content"},
		}, "https://dev.example")
	require.NoError(t, err)
	path := res.URL[strings.Index(res.URL, "/-/transfer/"):]
	redeem := httptest.NewRecorder()
	mux.ServeHTTP(redeem, httptest.NewRequest(http.MethodGet, path, nil))
	require.Equal(t, http.StatusOK, redeem.Code, redeem.Body.String())
	require.True(t, saw.IsAttenuated(), "the redemption's context is attenuated")

	f := newAttenuationFixture(t, "false")
	assert.Equal(t, true, decodeFAT(t, f.call(t, saw, nil))[auth.ClaimAttenuated])
}

// An API token bound to one function's resource (the MCP / RFC 8707 flow)
// reaches only that function; the FAT minted for it is marked, so it cannot
// be exchanged for another function.
func TestProxyFAT_ResourceBoundAPITokenIsMarked(t *testing.T) {
	h := newE2EHarness(t)
	accessToken := h.mintPATForSubject(t, e2eSubject)
	req := httptest.NewRequest("POST", e2eBasePath, strings.NewReader("{}"))
	req.Host = e2eDomain
	req.Header.Set("Authorization", "Bearer "+accessToken)
	rec := httptest.NewRecorder()
	h.gate.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, true, decodeFAT(t, *h.backendFAT)[auth.ClaimAttenuated])
}
