package host

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/go-logr/logr/funcr"
	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	"github.com/kdex-tech/host-manager/internal/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// Every successful PAT mint leaves one V(1) audit line, keyed as the mint's
// refusals are ("subject" the caller, "target" the PAT's sub), so one grep
// finds a subject's mints and refusals together. It names the caller's kind
// and how it authenticated, and carries nothing that is token material
// (#334).

// mintLogLine returns the single "mint succeeded" line in logs.
func mintLogLine(t *testing.T, logs *syncLog) string {
	t.Helper()
	var found []string
	for line := range strings.SplitSeq(logs.String(), "\n") {
		if strings.Contains(line, `"msg"="mint succeeded"`) {
			found = append(found, line)
		}
	}
	require.Len(t, found, 1, "want exactly one mint audit line; logs:\n%s", logs.String())
	return found[0]
}

func newMintLog() *syncLog {
	logs := &syncLog{}
	logs.l = funcr.New(logs.write, funcr.Options{Verbosity: 1})
	return logs
}

// assertNoTokenMaterial: the minted token, and each of its dot-separated
// parts (payload, footer -- the signature rides in the payload part), is
// absent from the line.
func assertNoTokenMaterial(t *testing.T, line string, rr *httptest.ResponseRecorder) {
	t.Helper()
	var resp MintResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	require.NotEmpty(t, resp.Token)
	assert.NotContains(t, line, resp.Token)
	for part := range strings.SplitSeq(resp.Token, ".") {
		if len(part) >= 16 {
			assert.NotContains(t, line, part)
		}
	}
}

func TestMint_LogsEachSuccessfulMint(t *testing.T) {
	h := newVetoHost(t)
	userJWT, err := h.cfg.Signer.SignIdentity(jwt.MapClaims{
		"sub": vetoUser, auth.ClaimSubjectKind: string(kdexv1alpha1.SubjectKindUser),
		"email": "bob@example.com", "name": "Bob Example",
	}, []string{"openid", "email", "profile", "roles", "entitlements"})
	require.NoError(t, err)

	mint := func(t *testing.T, sub, scp string, present func(*http.Request)) (*httptest.ResponseRecorder, *syncLog) {
		t.Helper()
		logs := newMintLog()
		body, _ := json.Marshal(MintRequest{Audience: vetoIssuer, Sub: sub, Action: "key-1", Scope: scp, TTL: "1h"})
		req := httptest.NewRequest(http.MethodPost, "/-/apitokens/mint", bytes.NewBuffer(body))
		req = req.WithContext(logf.IntoContext(req.Context(), logs.l))
		present(req)
		rr := h.serve(req)
		require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())
		return rr, logs
	}

	for name, tc := range map[string]struct {
		sub, scp, kind, method string
		present                func(*http.Request)
	}{
		"a session cookie": {vetoUser, "read", "User", "session_cookie", func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: h.cfg.CookieName, Value: userJWT})
		}},
		"a host JWT bearer": {vetoUser, "", "User", "host_jwt", func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+userJWT)
		}},
		"client_credentials": {vetoClient, "ops", "Client", "client_credentials", func(r *http.Request) {
			r.Header.Set("Authorization", "Bearer "+h.clientJWT())
		}},
	} {
		t.Run(name, func(t *testing.T) {
			rr, logs := mint(t, tc.sub, tc.scp, tc.present)
			line := mintLogLine(t, logs)

			assert.Contains(t, line, `"level"=1`, "the audit line is V(1)")
			assert.Contains(t, line, `"subject"="`+tc.sub+`"`)
			assert.Contains(t, line, `"target"="`+tc.sub+`"`)
			assert.Contains(t, line, `"subjectKind"="`+tc.kind+`"`)
			assert.Contains(t, line, `"method"="`+tc.method+`"`)
			assert.Contains(t, line, `"scope"="`+tc.scp+`"`)
			assert.Contains(t, line, `"jti"="`+apitoken.GenerateJTI(vetoIssuer, tc.sub, "key-1")+`"`)
			assert.Contains(t, line, `"expires"="`+tokenExpiry(t, h, rr)+`"`, "the token's own exp")
			assertNoTokenMaterial(t, line, rr)
			assert.NotContains(t, line, "bob@example.com")
			assert.NotContains(t, line, "Bob Example")
		})
	}
}

// tokenExpiry is the exp the minted token in rr carries, as the audit line
// writes it.
func tokenExpiry(t *testing.T, h *vetoHost, rr *httptest.ResponseRecorder) string {
	t.Helper()
	var resp MintResponse
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &resp))
	data, err := h.tm.ValidateToken(context.Background(), resp.Token, "")
	require.NoError(t, err)
	return time.Unix(data.Expiration, 0).UTC().Format(time.RFC3339)
}

// The caller writes scope freely (up to the 64 KiB body), and audience up to
// the longest audience the host issues (a resource's issuer + basePath): the
// audit line quotes at most mintLogFieldLimit bytes of each, cut on a rune
// boundary, so a mint cannot amplify the log. act is capped below the limit
// (#261), so it is quoted whole. The jti is over the whole values.
func TestMint_LogTruncatesFreeFormFields(t *testing.T) {
	h := newVetoHost(t)
	userJWT, err := h.cfg.Signer.SignIdentity(jwt.MapClaims{
		"sub": vetoUser, auth.ClaimSubjectKind: string(kdexv1alpha1.SubjectKindUser),
	}, []string{"openid", "roles", "entitlements"})
	require.NoError(t, err)

	basePath := "/" + strings.Repeat("a", 1000)
	h.hh.mu.Lock()
	h.hh.functions = append(h.hh.functions, newReadyFunctionWithOAuth2(t, basePath, []string{"functions:x:read"}))
	h.hh.mu.Unlock()
	aud := vetoIssuer + basePath
	act := strings.Repeat("a", apitokenMaxActBytes)
	scp := "x" + strings.Repeat("€", 1000)
	logs := newMintLog()
	body, _ := json.Marshal(MintRequest{Audience: aud, Sub: vetoUser, Action: act, Scope: scp, TTL: "1h"})
	req := httptest.NewRequest(http.MethodPost, "/-/apitokens/mint", bytes.NewBuffer(body))
	req = req.WithContext(logf.IntoContext(req.Context(), logs.l))
	req.AddCookie(&http.Cookie{Name: h.cfg.CookieName, Value: userJWT})
	rr := h.serve(req)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

	line := mintLogLine(t, logs)
	for key, full := range map[string]string{"audience": aud, "scope": scp} {
		cut := utils.TruncateUTF8(full, mintLogFieldLimit)
		require.Less(t, len(cut), len(full))
		assert.Contains(t, line, `"`+key+`"="`+cut+`"`, key)
		assert.NotContains(t, line, full, key)
	}
	assert.Contains(t, line, `"action"="`+act+`"`)
	assert.Contains(t, line, `"jti"="`+apitoken.GenerateJTI(aud, vetoUser, act)+`"`)
}

// With V(1) off (the default), the audit line's fields -- a hash, a time
// format, the kind and method lookups -- are never built.
func TestLogMintSucceeded_BuildsNothingWhenV1IsOff(t *testing.T) {
	built := false
	write := func(l logr.Logger) { built = true; l.Info("mint succeeded") }

	logs := &syncLog{}
	logs.l = funcr.New(logs.write, funcr.Options{Verbosity: 0})
	logMintSucceeded(logs.l, write)
	assert.False(t, built, "V(1) off: the fields are never built")
	assert.Empty(t, logs.String())

	on := newMintLog()
	logMintSucceeded(on.l, write)
	assert.True(t, built, "V(1) on: the line is written")
	assert.Contains(t, on.String(), "mint succeeded")
}

func TestMint_LogsAProvisionedMint(t *testing.T) {
	hh := provisioningHost(t, sandbox(orchestrator))
	logs := newMintLog()

	body, _ := json.Marshal(MintRequest{Audience: crossSubjectAud, Sub: "sandbox-1", Action: "key-1", TTL: "1h"})
	req := httptest.NewRequest(http.MethodPost, "/-/apitokens/mint", bytes.NewBuffer(body))
	ctx := auth.SetAuthContext(req.Context(), auth.AuthContext(realClientCaller(t, hh)))
	req = req.WithContext(logf.IntoContext(ctx, logs.l))
	rr := httptest.NewRecorder()
	hh.apitokenMintHandler(rr, req)
	require.Equal(t, http.StatusOK, rr.Code, rr.Body.String())

	line := mintLogLine(t, logs)
	assert.Contains(t, line, `"subject"="`+orchestrator+`"`)
	assert.Contains(t, line, `"target"="sandbox-1"`)
	assert.Contains(t, line, `"subjectKind"="Client"`)
	assert.Contains(t, line, `"targetKind"="User"`)
	assert.Contains(t, line, `"method"="provisioned_subject"`)
	assertNoTokenMaterial(t, line, rr)
}
