/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package host

import (
	"crypto"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// A KDexFunction's spec.tokenExchange limits which functions may exchange
// their FATs for a token to it (#334 item 6). Function B is the target here.

// The allowlist harness's extra functions: a Ready peer C, a function that
// is not Ready, and two Service-backed siblings sharing one audience.
var (
	texAllowC = kdexv1alpha1.KDexFunction{
		ObjectMeta: metav1.ObjectMeta{Name: "fn-c"},
		Spec:       kdexv1alpha1.KDexFunctionSpec{API: kdexv1alpha1.API{BasePath: "/v1/c"}},
		Status: kdexv1alpha1.KDexFunctionStatus{
			State: kdexv1alpha1.KDexFunctionStateReady,
			URL:   "https://fn-c.ns.svc.cluster.local",
		},
	}
	texAllowPending = kdexv1alpha1.KDexFunction{
		ObjectMeta: metav1.ObjectMeta{Name: "fn-pending"},
		Spec:       kdexv1alpha1.KDexFunctionSpec{API: kdexv1alpha1.API{BasePath: "/v1/pending"}},
		Status: kdexv1alpha1.KDexFunctionStatus{
			State: kdexv1alpha1.KDexFunctionStateFunctionDeployed,
			URL:   "https://fn-pending.ns.svc.cluster.local",
		},
	}
)

// texAllowSibling is a Service-backed function on the knowdb backend; every
// such function's FAT audience is the backend's origin.
func texAllowSibling(name, basePath string) kdexv1alpha1.KDexFunction {
	return kdexv1alpha1.KDexFunction{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec: kdexv1alpha1.KDexFunctionSpec{
			API: kdexv1alpha1.API{BasePath: basePath},
			Backend: &kdexv1alpha1.FunctionBackend{
				Type:    kdexv1alpha1.FunctionBackendTypeService,
				Service: &kdexv1alpha1.ServiceBackend{Name: "knowdb", Port: intstr.FromInt(3000), Path: basePath},
			},
		},
		Status: kdexv1alpha1.KDexFunctionStatus{
			State: kdexv1alpha1.KDexFunctionStateReady,
			URL:   "http://knowdb.ns.svc.cluster.local:3000" + basePath,
		},
	}
}

// texAllowIDP grants every subject and client function B's grant.
type texAllowIDP struct{ texStubIdentityProvider }

func (texAllowIDP) FindInternalRolesAndEntitlements(bs auth.BindingSubject, _ *auth.BindingNames) ([]string, []string, error) {
	if bs.Key == "mallory" {
		return nil, nil, nil
	}
	return []string{"r"}, []string{"functions:/v1/internal:read"}, nil
}

const texAllowBClient = "b-caller"

// newTokenExchangeAllowlistMux is the e2e harness with function B's
// tokenExchange set to te, plus the allowlist functions and a client
// allowed to name B.
func newTokenExchangeAllowlistMux(t *testing.T, te *kdexv1alpha1.KDexFunctionTokenExchange) (http.Handler, crypto.Signer) {
	t.Helper()
	mux, _, _, _, key := newTokenExchangeE2EMuxWith(t, texE2EOptions{
		functions: []kdexv1alpha1.KDexFunction{
			texAllowC, texAllowPending,
			texAllowSibling("kb-files", "/v1/files"), texAllowSibling("kb-stores", "/v1/stores"),
		},
		clients: map[string]auth.AuthClient{texAllowBClient: {
			ClientID:          texAllowBClient,
			ClientSecret:      texE2EClientSecret,
			AllowedGrantTypes: []string{auth.GRANT_TYPE_CLIENT_CREDENTIALS},
			AllowedResources:  []string{"/v1/internal"},
		}},
		idp:            texAllowIDP{},
		tokenExchangeB: te,
	})
	return mux, key
}

// texAllowExchange exchanges a FAT for sub addressed to fromAud into B.
func texAllowExchange(t *testing.T, mux http.Handler, key crypto.Signer, fromAud, sub string) *httptest.ResponseRecorder {
	t.Helper()
	signer, err := sign.NewSigner(fromAud, time.Hour, texE2EIssuer, &key, texE2EKeyID, nil)
	require.NoError(t, err)
	fat, err := signer.Sign(jwt.MapClaims{"sub": sub})
	require.NoError(t, err)
	return texAllowPost(mux, url.Values{
		"grant_type":    {auth.GRANT_TYPE_TOKEN_EXCHANGE},
		"subject_token": {fat},
		"resource":      {"/v1/internal"},
	}, "")
}

func texAllowPost(mux http.Handler, form url.Values, basicUser string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/-/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basicUser != "" {
		req.SetBasicAuth(basicUser, texE2EClientSecret)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

const (
	texAudA       = "https://fn-a.ns.svc.cluster.local"
	texAudC       = "https://fn-c.ns.svc.cluster.local"
	texAudPending = "https://fn-pending.ns.svc.cluster.local"
	texAudKnowdb  = "http://knowdb.ns.svc.cluster.local:3000"
)

func TestTokenExchangeFrom(t *testing.T) {
	cases := []struct {
		name    string
		te      *kdexv1alpha1.KDexFunctionTokenExchange
		fromAud string
		want    int
	}{
		{"unset admits any function", nil, texAudA, http.StatusOK},
		{"empty admits none", &kdexv1alpha1.KDexFunctionTokenExchange{}, texAudA, http.StatusBadRequest},
		{"empty from list admits none", &kdexv1alpha1.KDexFunctionTokenExchange{From: []string{}}, texAudA, http.StatusBadRequest},
		{"a listed source", &kdexv1alpha1.KDexFunctionTokenExchange{From: []string{"fn-c", "fn-a"}}, texAudA, http.StatusOK},
		{"an unlisted source", &kdexv1alpha1.KDexFunctionTokenExchange{From: []string{"fn-c"}}, texAudA, http.StatusBadRequest},
		{"a listed name that is not Ready", &kdexv1alpha1.KDexFunctionTokenExchange{From: []string{"fn-pending"}}, texAudPending, http.StatusBadRequest},
		{"a listed name that does not exist", &kdexv1alpha1.KDexFunctionTokenExchange{From: []string{"fn-gone"}}, texAudA, http.StatusBadRequest},
		{"listing one Service-backed function admits its siblings", &kdexv1alpha1.KDexFunctionTokenExchange{From: []string{"kb-files"}}, texAudKnowdb, http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mux, key := newTokenExchangeAllowlistMux(t, tc.te)
			rec := texAllowExchange(t, mux, key, tc.fromAud, texE2ESubject)
			assert.Equal(t, tc.want, rec.Code, "body=%s", rec.Body.String())
		})
	}
}

// The allowlist refusal is the grant refusal's answer, byte for byte: the
// unknown-resource body, so it reveals nothing about the target.
func TestTokenExchangeFrom_RefusalMatchesGrantRefusal(t *testing.T) {
	mux, key := newTokenExchangeAllowlistMux(t, &kdexv1alpha1.KDexFunctionTokenExchange{From: []string{"fn-c"}})
	refused := texAllowExchange(t, mux, key, texAudA, texE2ESubject)
	require.Equal(t, http.StatusBadRequest, refused.Code)

	// The grant refusal: an admitted source whose subject lacks B's grant.
	grantRefused := texAllowExchange(t, mux, key, texAudC, "mallory")
	require.Equal(t, http.StatusBadRequest, grantRefused.Code)
	assert.Equal(t, grantRefused.Body.String(), refused.Body.String())
	assert.Equal(t, grantRefused.Header(), refused.Header())

	// And the listed source still gets through.
	assert.Equal(t, http.StatusOK, texAllowExchange(t, mux, key, texAudC, texE2ESubject).Code)
}

// tokenExchange governs token exchange only: a client allowed to name B
// still gets a client_credentials token for it when B admits no exchange.
func TestTokenExchangeFrom_DoesNotGovernClientCredentials(t *testing.T) {
	mux, _ := newTokenExchangeAllowlistMux(t, &kdexv1alpha1.KDexFunctionTokenExchange{})
	rec := texAllowPost(mux, url.Values{
		"grant_type": {auth.GRANT_TYPE_CLIENT_CREDENTIALS},
		"resource":   {"/v1/internal"},
	}, texAllowBClient)
	assert.Equal(t, http.StatusOK, rec.Code, "body=%s", rec.Body.String())
}
