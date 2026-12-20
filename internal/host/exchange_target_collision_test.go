/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package host

import (
	"net/http"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

const (
	collisionBasePath = "/v1/dup"
	collisionClient   = "dup-caller"
)

// collisionIdentityProvider grants everyone the colliding basePath's
// function grant, so only the target choice is under test.
type collisionIdentityProvider struct{ texStubIdentityProvider }

func (collisionIdentityProvider) FindInternalRolesAndEntitlements(auth.BindingSubject, *auth.BindingNames) ([]string, []string, error) {
	return []string{"dup-reader"}, []string{"functions:" + collisionBasePath + ":read"}, nil
}

// An internal and a non-internal function at one basePath resolve to the
// non-internal one, for token exchange and client_credentials alike, in
// whichever order the host lists them: the one the host routes that path
// to. #332 quad G6.
func TestTargets_ABasePathCollisionResolvesToTheNonInternalFunction(t *testing.T) {
	public := readyFunction("fn-dup-public", collisionBasePath, "https://fn-dup-public.ns.svc.cluster.local")
	internal := readyFunction("fn-dup-internal", collisionBasePath, "https://fn-dup-internal.ns.svc.cluster.local")
	internal.Spec.Internal = true

	for name, functions := range map[string][]kdexv1alpha1.KDexFunction{
		"internal listed first": {internal, public},
		"internal listed last":  {public, internal},
	} {
		t.Run(name, func(t *testing.T) {
			mux, _, _, fatSigner, _ := newTokenExchangeE2EMuxWith(t, texE2EOptions{
				functions: functions,
				clients: map[string]auth.AuthClient{collisionClient: {
					ClientID:          collisionClient,
					ClientSecret:      texE2EClientSecret,
					AllowedGrantTypes: []string{auth.GRANT_TYPE_CLIENT_CREDENTIALS},
					AllowedResources:  []string{collisionBasePath},
				}},
				idp: collisionIdentityProvider{},
			})

			cc := postClientCredentials(t, mux, collisionClient, collisionBasePath)
			require.Equal(t, http.StatusOK, cc.Code, cc.Body.String())
			assert.Equal(t, []any{public.Status.URL}, unverifiedClaims(t, cc.Body.Bytes())["aud"], "client_credentials")

			fat, err := fatSigner.Sign(jwt.MapClaims{"sub": texE2ESubject})
			require.NoError(t, err)
			ex := postExchange(t, mux, fat, collisionBasePath)
			require.Equal(t, http.StatusOK, ex.Code, ex.Body.String())
			assert.Equal(t, []any{public.Status.URL}, unverifiedClaims(t, ex.Body.Bytes())["aud"], "token exchange")
		})
	}
}
