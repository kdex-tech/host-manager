package host

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/runtime"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// #331: `bearer` is the scheme for every host-issued credential, so a PAT
// presented as `Authorization: Bearer <pat>` is bridged into an identity on
// ANY secured function, not only on one declaring apiKey* or oauth2. The
// X-API-TOKEN cookie and header and the api_token query stay opt-in through
// an apiKey* scheme. These tests run the production composition: the real
// WithAuthentication middleware, the real authorization checker, the real
// TokenManager (with a revocation store) and live grant resolution.

// bearerOnlyPATFixture is a host whose function declares its scope under the
// bearer scheme alone, unless schemes says otherwise.
func bearerOnlyPATFixture(t *testing.T, schemes ...string) *liveRoutesFixture {
	t.Helper()
	if len(schemes) == 0 {
		schemes = []string{"bearer"}
	}
	return newLiveRoutesFixtureWith(t, liveRoutesOptions{
		idp: stubInternalIdentityProvider{
			roles:    []string{liveRoleName},
			ents:     []string{liveFnGrant},
			resolved: jwt.MapClaims{"vs_entitlements": []any{liveVSGrant}},
		},
		fnScopes:  []string{liveVSGrant},
		fnSchemes: schemes,
	})
}

// countValidations makes the function route count the PASETO validations
// the bridge attempts, from now until the test ends.
func (f *liveRoutesFixture) countValidations(t *testing.T) *countingPATValidator {
	t.Helper()
	counter := &countingPATValidator{next: f.tm}
	f.validator = counter
	t.Cleanup(func() { f.validator = nil })
	return counter
}

// countingPATValidator counts the PASETO validations the bridge attempts.
type countingPATValidator struct {
	next  patValidator
	calls atomic.Int32
}

func (c *countingPATValidator) ValidateTokenForAudiences(ctx context.Context, signed string, auds []string) (*apitoken.TokenData, error) {
	c.calls.Add(1)
	return c.next.ValidateTokenForAudiences(ctx, signed, auds)
}

// TestProxyPAT_NonPATCallersPayNoPASETO (#103): bridging on every secured
// function must not tax the callers that carry no PAT. A bearer JWT, a
// session cookie or no credential at all reaches a bearer-only function
// without a single PASETO validation; the PAT caller is the control, proving
// the counter sees the bridge.
func TestProxyPAT_NonPATCallersPayNoPASETO(t *testing.T) {
	f := bearerOnlyPATFixture(t)
	for name, tc := range map[string]struct {
		build func() *http.Request
		code  int
		want  int32
	}{
		"bearer jwt": {func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
			r.Header.Set("Authorization", "Bearer "+f.jwt)
			return r
		}, http.StatusOK, 0},
		"session cookie": {func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
			r.AddCookie(&http.Cookie{Name: f.cfg.CookieName, Value: f.jwt})
			return r
		}, http.StatusOK, 0},
		"no credential": {func() *http.Request {
			return httptest.NewRequest(http.MethodPost, liveFnPath, nil)
		}, http.StatusUnauthorized, 0},
		"pat (control)": {func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
			r.Header.Set("Authorization", "Bearer "+f.pat)
			return r
		}, http.StatusOK, 1},
	} {
		t.Run(name, func(t *testing.T) {
			counter := f.countValidations(t)
			w := f.serveAsBuilt(t, tc.build())
			require.Equal(t, tc.code, w.Code, w.Body.String())
			assert.Equal(t, tc.want, counter.calls.Load(), "PASETO validations attempted")
		})
	}
}

// assertAnonymous: the request reached the gate with no identity, so the
// function was not reached and no FAT was minted.
func assertAnonymous(t *testing.T, f *liveRoutesFixture, w *httptest.ResponseRecorder) {
	t.Helper()
	assert.Equal(t, http.StatusUnauthorized, w.Code, "an anonymous caller is challenged: %s", w.Body.String())
	assert.Empty(t, *f.fat, "the function is not reached, so no FAT is minted")
}

// TestProxyPAT_BearerOnlyFunctionBridgesABearerPAT: a host-audience PAT on
// Authorization: Bearer reaches a bearer-only function, and the function
// sees a FAT carrying the PAT subject's live grants (the claimMappings-folded
// backend grant included), never the PAT itself.
func TestProxyPAT_BearerOnlyFunctionBridgesABearerPAT(t *testing.T) {
	f := bearerOnlyPATFixture(t)
	r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
	r.Header.Set("Authorization", "Bearer "+f.pat)
	w := f.serveAsBuilt(t, r)

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.NotEmpty(t, *f.fat, "the function is reached with a FAT")
	assert.NotEqual(t, f.pat, *f.fat, "the raw PAT is never forwarded")
	claims := liveClaims(t, *f.fat)
	assert.Equal(t, "alice", claims["sub"], "the FAT names the PAT subject")
	assert.Contains(t, claims["entitlements"], liveVSGrant, "the folded backend grant")
	assert.Contains(t, claims["entitlements"], liveFnGrant)
	assert.Contains(t, claims["roles"], liveRoleName)
}

// TestProxyPAT_BearerOnlyFunctionIgnoresAPIKeyLocations: with no apiKey*
// scheme declared, the same PAT in the X-API-TOKEN cookie or header or the
// api_token query is not read: the caller stays anonymous.
func TestProxyPAT_BearerOnlyFunctionIgnoresAPIKeyLocations(t *testing.T) {
	f := bearerOnlyPATFixture(t)
	for name, build := range map[string]func() *http.Request{
		"header": func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
			r.Header.Set(apiTokenName, f.pat)
			return r
		},
		"query": func() *http.Request {
			return httptest.NewRequest(http.MethodPost, liveFnPath+"?"+apiTokenQueryParam+"="+url.QueryEscape(f.pat), nil)
		},
		"cookie": func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
			r.AddCookie(&http.Cookie{Name: apiTokenName, Value: f.pat})
			return r
		},
	} {
		t.Run(name, func(t *testing.T) {
			*f.fat = ""
			assertAnonymous(t, f, f.serveAsBuilt(t, build()))
		})
	}
}

// TestProxyPAT_APIKeySchemeOptsInTheOtherLocations: declaring the apiKey*
// schemes beside bearer bridges the PAT from the X-API-TOKEN cookie and
// header and the api_token query, as well as from Authorization: Bearer.
func TestProxyPAT_APIKeySchemeOptsInTheOtherLocations(t *testing.T) {
	f := bearerOnlyPATFixture(t, "bearer", "apiKeyCookie", "apiKeyHeader", "apiKeyQuery")
	for name, build := range map[string]func() *http.Request{
		"bearer": func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
			r.Header.Set("Authorization", "Bearer "+f.pat)
			return r
		},
		"header": func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
			r.Header.Set(apiTokenName, f.pat)
			return r
		},
		"query": func() *http.Request {
			return httptest.NewRequest(http.MethodPost, liveFnPath+"?"+apiTokenQueryParam+"="+url.QueryEscape(f.pat), nil)
		},
		"cookie": func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
			r.AddCookie(&http.Cookie{Name: apiTokenName, Value: f.pat})
			return r
		},
	} {
		t.Run(name, func(t *testing.T) {
			*f.fat = ""
			w := f.serveAsBuilt(t, build())
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			require.NotEmpty(t, *f.fat, "the function is reached with a FAT")
			assert.Equal(t, "alice", liveClaims(t, *f.fat)["sub"])
		})
	}
}

// TestProxyPAT_BearerOnlyFunctionAcceptsOnlyTheHostAudience: a bearer-only
// function is not an RFC 8707 resource, so it accepts only the host audience.
// A PAT bound to another function's resource is refused, and so is one bound
// to this function's own path: no issuer mints a resource audience for a
// function that is not oauth2-protected, and accepting one would make the
// audience a claim the function never published.
func TestProxyPAT_BearerOnlyFunctionAcceptsOnlyTheHostAudience(t *testing.T) {
	f := bearerOnlyPATFixture(t)
	for name, aud := range map[string]string{
		"another resource":         liveHost + "/api/v1/other",
		"this function's own path": liveHost + liveFnPath,
	} {
		t.Run(name, func(t *testing.T) {
			*f.fat = ""
			pat, err := f.tm.MintStatelessKey(aud, "alice", kdexv1alpha1.SubjectKindUser, "read", "", time.Hour)
			require.NoError(t, err)
			r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
			r.Header.Set("Authorization", "Bearer "+pat)
			assertAnonymous(t, f, f.serveAsBuilt(t, r))
		})
	}
}

// TestProxyPAT_OAuth2AndBearerFunctionAcceptsBothAudiences: a function
// declaring oauth2 beside bearer accepts its RFC 8707 resource audience (as
// before) and, through bearer, the host audience; a PAT bound to another
// resource still fails both.
func TestProxyPAT_OAuth2AndBearerFunctionAcceptsBothAudiences(t *testing.T) {
	f := bearerOnlyPATFixture(t, "oauth2", "bearer")
	for name, tc := range map[string]struct {
		aud  string
		pass bool
	}{
		"host audience":    {liveHost, true},
		"its resource":     {liveHost + liveFnPath, true},
		"another resource": {liveHost + "/api/v1/other", false},
	} {
		t.Run(name, func(t *testing.T) {
			*f.fat = ""
			pat, err := f.tm.MintStatelessKey(tc.aud, "alice", kdexv1alpha1.SubjectKindUser, "read", "", time.Hour)
			require.NoError(t, err)
			r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
			r.Header.Set("Authorization", "Bearer "+pat)
			w := f.serveAsBuilt(t, r)
			if !tc.pass {
				assertAnonymous(t, f, w)
				return
			}
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.Equal(t, "alice", liveClaims(t, *f.fat)["sub"])
		})
	}
}

// TestProxyPAT_OAuth2OnlyFunctionStillRefusesTheHostAudience: oauth2
// behaviour is unchanged. A function declaring oauth2 alone accepts its
// resource audience only.
func TestProxyPAT_OAuth2OnlyFunctionStillRefusesTheHostAudience(t *testing.T) {
	f := bearerOnlyPATFixture(t, "oauth2")
	r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
	r.Header.Set("Authorization", "Bearer "+f.pat)
	assertAnonymous(t, f, f.serveAsBuilt(t, r))
}

// TestProxyPAT_BearerOnlyFunctionJWTWins: a JWT on Authorization: Bearer and
// a PAT for another subject in the X-API-TOKEN header: the JWT identity wins
// and the PAT is not read.
func TestProxyPAT_BearerOnlyFunctionJWTWins(t *testing.T) {
	for _, schemes := range [][]string{{"bearer"}, {"bearer", "apiKeyHeader"}} {
		t.Run(schemes[len(schemes)-1], func(t *testing.T) {
			f := bearerOnlyPATFixture(t, schemes...)
			pat, err := f.tm.MintStatelessKey(liveHost, "mallory", kdexv1alpha1.SubjectKindUser, "read", "", time.Hour)
			require.NoError(t, err)
			r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
			r.Header.Set("Authorization", "Bearer "+f.jwt)
			r.Header.Set(apiTokenName, pat)
			w := f.serveAsBuilt(t, r)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.Equal(t, "alice", liveClaims(t, *f.fat)["sub"], "the JWT identity wins")
		})
	}
}

// TestProxyPAT_BearerOnlyFunctionExpiredOrRevokedPATIsAnonymous: an expired
// or revoked PAT on Authorization: Bearer leaves the request anonymous, and
// the gate decides.
func TestProxyPAT_BearerOnlyFunctionExpiredOrRevokedPATIsAnonymous(t *testing.T) {
	f := bearerOnlyPATFixture(t)
	expired, err := f.tm.MintStatelessKey(liveHost, "alice", kdexv1alpha1.SubjectKindUser, "expired-key", "", -time.Minute)
	require.NoError(t, err)
	revoked, err := f.tm.MintStatelessKey(liveHost, "alice", kdexv1alpha1.SubjectKindUser, "revoked-key", "", time.Hour)
	require.NoError(t, err)
	require.NoError(t, f.tm.RevokeToken(t.Context(), revoked))

	for name, pat := range map[string]string{"expired": expired, "revoked": revoked, "garbage": "v4.public.not-a-real-token"} {
		t.Run(name, func(t *testing.T) {
			*f.fat = ""
			r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
			r.Header.Set("Authorization", "Bearer "+pat)
			assertAnonymous(t, f, f.serveAsBuilt(t, r))
		})
	}

	t.Run("an unrevoked key still passes", func(t *testing.T) {
		*f.fat = ""
		r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
		r.Header.Set("Authorization", "Bearer "+f.pat)
		require.Equal(t, http.StatusOK, f.serveAsBuilt(t, r).Code)
	})
}

// TestProxyPAT_BearerSchemeIsCaseInsensitive (#331 quad 2): the auth scheme
// is case-insensitive (RFC 7235 §2.1), and the route and /-/check read it
// with the one parser (auth.BearerToken), so they agree on every spelling:
// the PAT is bridged at the route and is an identity at /-/check.
func TestProxyPAT_BearerSchemeIsCaseInsensitive(t *testing.T) {
	f := bearerOnlyPATFixture(t)
	for _, scheme := range []string{"Bearer", "bearer", "BEARER"} {
		t.Run(scheme, func(t *testing.T) {
			*f.fat = ""
			r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
			r.Header.Set("Authorization", scheme+" "+f.pat)
			w := f.serveAsBuilt(t, r)
			require.Equal(t, http.StatusOK, w.Code, "the route bridges the PAT: %s", w.Body.String())
			assert.Equal(t, "alice", liveClaims(t, *f.fat)["sub"])

			body, err := json.Marshal(CheckRequest{Checks: []string{liveVSGrant}})
			require.NoError(t, err)
			r = httptest.NewRequest(http.MethodPost, "/-/check", bytes.NewReader(body))
			r.Header.Set("Authorization", scheme+" "+f.pat)
			w = f.serveAsBuilt(t, r)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			var resp CheckResponse
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			assert.Equal(t, []string{liveVSGrant}, resp.Passed, "/-/check reads the same identity")
		})
	}
}

// TestProxyPAT_NoSecurityFunctionBridgesWhereTheGateRuns (#331 quad 2): an
// operation with no security block is still gated on the function-level
// grant (functions:<basePath>), so the bridge runs there too. The same user's
// JWT and host PAT get the same answer: both pass holding the grant, and both
// are refused without it.
func TestProxyPAT_NoSecurityFunctionBridgesWhereTheGateRuns(t *testing.T) {
	t.Run("holding the function grant", func(t *testing.T) {
		f := bearerOnlyPATFixture(t)
		f.withOperations(t, map[string]string{http.MethodPost: ""})
		assert.Equal(t, http.StatusOK, f.sendAs(t, http.MethodPost, f.jwt), "the JWT")
		assert.Equal(t, http.StatusOK, f.sendAs(t, http.MethodPost, f.pat), "the host PAT")
	})
	t.Run("without the function grant", func(t *testing.T) {
		f := newLiveRoutesFixtureWith(t, liveRoutesOptions{
			idp:       stubInternalIdentityProvider{roles: []string{liveRoleName}, ents: []string{"pages::read"}},
			fnScopes:  []string{liveVSGrant},
			fnSchemes: []string{"bearer"},
		})
		f.withOperations(t, map[string]string{http.MethodPost: ""})
		jwtCode := f.sendAs(t, http.MethodPost, f.jwt)
		require.NotEqual(t, http.StatusOK, jwtCode, "precondition: the JWT is refused")
		assert.Equal(t, jwtCode, f.sendAs(t, http.MethodPost, f.pat), "the PAT is refused as the JWT is")
	})
}

// TestProxyPAT_OneValidationPerPAT (#331 quad 2): a function admitting two
// audiences (oauth2 + bearer: its resource and the host) validates a PAT
// once, against both, with a single signature verify, whichever audience
// the PAT carries.
func TestProxyPAT_OneValidationPerPAT(t *testing.T) {
	f := bearerOnlyPATFixture(t, "oauth2", "bearer")
	for name, pat := range map[string]string{
		"host audience":     f.pat,
		"resource audience": f.patFor(t, liveHost+liveFnPath),
	} {
		t.Run(name, func(t *testing.T) {
			counter := f.countValidations(t)
			r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
			r.Header.Set("Authorization", "Bearer "+pat)
			w := f.serveAsBuilt(t, r)
			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.Equal(t, int32(1), counter.calls.Load(), "PASETO validations attempted")
		})
	}
}

// withOperations replaces the fixture function's operations on liveFnPath:
// ops maps POST or PUT to the operation's security array as JSON, or to ""
// for an operation with no security block.
func (f *liveRoutesFixture) withOperations(t *testing.T, ops map[string]string) {
	t.Helper()
	item := kdexv1alpha1.PathItem{}
	for method, security := range ops {
		op := `{"responses":{"200":{"description":"ok"}}}`
		if security != "" {
			op = `{"security":` + security + `,"responses":{"200":{"description":"ok"}}}`
		}
		raw := &runtime.RawExtension{Raw: []byte(op)}
		switch method {
		case http.MethodPost:
			item.Post = raw
		case http.MethodPut:
			item.Put = raw
		default:
			t.Fatalf("withOperations: unsupported method %s", method)
		}
	}
	f.hh.functions[0].Spec.API.Paths = map[string]kdexv1alpha1.PathItem{liveFnPath: item}
}

// patFor mints a PAT for alice bound to aud.
func (f *liveRoutesFixture) patFor(t *testing.T, aud string) string {
	t.Helper()
	pat, err := f.tm.MintStatelessKey(aud, "alice", kdexv1alpha1.SubjectKindUser, "read", "", time.Hour)
	require.NoError(t, err)
	return pat
}

// sendAs sends method to the function with credential on Authorization:
// Bearer and returns the status.
func (f *liveRoutesFixture) sendAs(t *testing.T, method, credential string) int {
	t.Helper()
	return f.serve(t, httptest.NewRequest(method, liveFnPath, nil), credential).Code
}

// TestProxyPAT_HostAudiencePATDoesNotOutreachTheJWT (#331 quad 2): the
// bridge's oauth2 mirror, which lets a PAT satisfy an alternative declared
// only under oauth2, is set only for a PAT bound to the function's RFC 8707
// resource, or on a function declaring an apiKey* scheme (pre-#331
// behaviour, which knowdb-mcp relies on). A host-audience PAT on a function
// declaring oauth2 and bearer, and no apiKey*, satisfies the bearer
// alternatives only, exactly as the same user's JWT does.
func TestProxyPAT_HostAudiencePATDoesNotOutreachTheJWT(t *testing.T) {
	const (
		oauth2Alt = `{"oauth2":["` + liveVSGrant + `"]}`
		bearerAlt = `{"bearer":["vector_stores:other:read"]}`
		apiKeyAlt = `{"apiKeyHeader":["vector_stores:other:read"]}`
	)
	resource := liveHost + liveFnPath

	t.Run("oauth2 or bearer, no apiKey", func(t *testing.T) {
		f := bearerOnlyPATFixture(t)
		f.withOperations(t, map[string]string{http.MethodPost: "[" + oauth2Alt + "," + bearerAlt + "]"})
		assert.Equal(t, http.StatusForbidden, f.sendAs(t, http.MethodPost, f.jwt), "the JWT holds no oauth2 bucket")
		assert.Equal(t, http.StatusForbidden, f.sendAs(t, http.MethodPost, f.pat), "a host PAT gets what the JWT gets")
		assert.Equal(t, http.StatusOK, f.sendAs(t, http.MethodPost, f.patFor(t, resource)), "a resource-bound PAT satisfies oauth2")
	})

	t.Run("oauth2 or bearer or apiKey", func(t *testing.T) {
		f := bearerOnlyPATFixture(t)
		f.withOperations(t, map[string]string{http.MethodPost: "[" + oauth2Alt + "," + bearerAlt + "," + apiKeyAlt + "]"})
		assert.Equal(t, http.StatusForbidden, f.sendAs(t, http.MethodPost, f.jwt))
		assert.Equal(t, http.StatusOK, f.sendAs(t, http.MethodPost, f.pat), "apiKey* keeps the mirror for a host PAT (v0.40.3)")
		assert.Equal(t, http.StatusOK, f.sendAs(t, http.MethodPost, f.patFor(t, resource)))
	})

	t.Run("bearer on one operation, oauth2 on another", func(t *testing.T) {
		f := bearerOnlyPATFixture(t)
		f.withOperations(t, map[string]string{
			http.MethodPost: `[{"bearer":["` + liveVSGrant + `"]}]`,
			http.MethodPut:  "[" + oauth2Alt + "]",
		})
		for name, tc := range map[string]struct {
			credential string
			post, put  int
		}{
			"jwt":                {f.jwt, http.StatusOK, http.StatusForbidden},
			"host pat":           {f.pat, http.StatusOK, http.StatusForbidden},
			"resource-bound pat": {f.patFor(t, resource), http.StatusOK, http.StatusOK},
		} {
			t.Run(name, func(t *testing.T) {
				assert.Equal(t, tc.post, f.sendAs(t, http.MethodPost, tc.credential), "POST (bearer)")
				assert.Equal(t, tc.put, f.sendAs(t, http.MethodPut, tc.credential), "PUT (oauth2 only)")
			})
		}
	})
}

// TestProxyPAT_BadAPIKeyLocationDoesNotShadowABearerPAT (#331 quad 2): on a
// function declaring an apiKey* scheme the bridge tries every PAT the request
// carries, the apiKey locations first and then Authorization: Bearer, and
// stops at the first that validates. A stale or invalid X-API-TOKEN no longer
// leaves a caller with a valid bearer PAT anonymous, and each candidate costs
// at most one validation.
func TestProxyPAT_BadAPIKeyLocationDoesNotShadowABearerPAT(t *testing.T) {
	f := bearerOnlyPATFixture(t, "bearer", "apiKeyCookie", "apiKeyHeader", "apiKeyQuery")
	// A distinct key name: revocation covers every key of one name.
	revoked, err := f.tm.MintStatelessKey(liveHost, "alice", kdexv1alpha1.SubjectKindUser, "revoked-key", "", time.Hour)
	require.NoError(t, err)
	require.NoError(t, f.tm.RevokeToken(t.Context(), revoked))
	mallory, err := f.tm.MintStatelessKey(liveHost, "mallory", kdexv1alpha1.SubjectKindUser, "read", "", time.Hour)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		build func() *http.Request
		sub   string
		calls int32
	}{
		"invalid header, valid bearer": {func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
			r.Header.Set(apiTokenName, "v4.public.not-a-real-token")
			r.Header.Set("Authorization", "Bearer "+f.pat)
			return r
		}, "alice", 2},
		"revoked cookie, valid bearer": {func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
			r.AddCookie(&http.Cookie{Name: apiTokenName, Value: revoked})
			r.Header.Set("Authorization", "Bearer "+f.pat)
			return r
		}, "alice", 2},
		"invalid cookie and header, valid query": {func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, liveFnPath+"?"+apiTokenQueryParam+"="+url.QueryEscape(f.pat), nil)
			r.AddCookie(&http.Cookie{Name: apiTokenName, Value: revoked})
			r.Header.Set(apiTokenName, "v4.public.not-a-real-token")
			return r
		}, "alice", 3},
		"valid header wins, bearer not tried": {func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
			r.Header.Set(apiTokenName, f.pat)
			r.Header.Set("Authorization", "Bearer "+mallory)
			return r
		}, "alice", 1},
		"the same PAT in two places is tried once": {func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, liveFnPath, nil)
			r.Header.Set(apiTokenName, revoked)
			r.Header.Set("Authorization", "Bearer "+revoked)
			return r
		}, "", 1},
	} {
		t.Run(name, func(t *testing.T) {
			*f.fat = ""
			counter := f.countValidations(t)
			w := f.serveAsBuilt(t, tc.build())
			if tc.sub == "" {
				assertAnonymous(t, f, w)
			} else {
				require.Equal(t, http.StatusOK, w.Code, w.Body.String())
				assert.Equal(t, tc.sub, liveClaims(t, *f.fat)["sub"])
			}
			assert.Equal(t, tc.calls, counter.calls.Load(), "PASETO validations attempted")
		})
	}
}

// TestProxyPAT_EmptyHostAudienceAdmitsNoHostPAT (#331 quad 2): with no host
// audience configured, a function that is not oauth2-protected admits no
// audience at all, so no PAT is validated there: never one bound to a
// resource, as the old inspect-only "" audience allowed. An oauth2-protected
// function still admits its resource audience alone.
func TestProxyPAT_EmptyHostAudienceAdmitsNoHostPAT(t *testing.T) {
	t.Run("bearer only", func(t *testing.T) {
		f := bearerOnlyPATFixture(t)
		f.cfg.Audience = ""
		for name, pat := range map[string]string{
			"host audience":            f.pat,
			"another resource":         f.patFor(t, liveHost+"/api/v1/other"),
			"this function's own path": f.patFor(t, liveHost+liveFnPath),
		} {
			t.Run(name, func(t *testing.T) {
				*f.fat = ""
				counter := f.countValidations(t)
				assertAnonymous(t, f, f.serve(t, httptest.NewRequest(http.MethodPost, liveFnPath, nil), pat))
				assert.Zero(t, counter.calls.Load(), "no admitted audience, so nothing to validate")
			})
		}
	})
	t.Run("oauth2 and bearer", func(t *testing.T) {
		f := bearerOnlyPATFixture(t, "oauth2", "bearer")
		f.cfg.Audience = ""
		*f.fat = ""
		assertAnonymous(t, f, f.serve(t, httptest.NewRequest(http.MethodPost, liveFnPath, nil), f.pat))
		assert.Equal(t, http.StatusOK, f.sendAs(t, http.MethodPost, f.patFor(t, liveHost+liveFnPath)), "its resource audience")
	})
}

// TestSecuritySchemes_BearerAdmitsAJWTOrAPAT (#331 quad 2): the bearer
// scheme admits both token types, so its bearerFormat hint must not tell a
// client generator to expect a JWT alone.
func TestSecuritySchemes_BearerAdmitsAJWTOrAPAT(t *testing.T) {
	f := newLiveRoutesFixture(t)
	ref := (*f.hh.SecuritySchemes())[auth.SchemeBearer]
	require.NotNil(t, ref)
	require.NotNil(t, ref.Value)
	assert.Equal(t, "bearer", ref.Value.Scheme)
	assert.Equal(t, "JWT or PASETO", ref.Value.BearerFormat)
}
