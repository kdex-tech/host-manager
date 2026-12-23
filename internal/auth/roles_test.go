package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr/funcr"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"golang.org/x/crypto/bcrypt"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestNewRoleProvider(t *testing.T) {
	s := runtime.NewScheme()
	v1.AddToScheme(s)
	kdexv1alpha1.AddToScheme(s)
	cb := func() *fake.ClientBuilder {
		return fake.NewClientBuilder().WithScheme(s).WithIndex(
			&kdexv1alpha1.KDexRoleBinding{},
			"spec.subject", func(rawObj client.Object) []string {
				roleBinding := rawObj.(*kdexv1alpha1.KDexRoleBinding)
				if roleBinding.Spec.Subject == "" {
					return nil
				}
				return []string{roleBinding.Spec.Subject}
			},
		).WithIndex(
			&kdexv1alpha1.KDexRoleBinding{},
			"spec.hostRef.name", func(rawObj client.Object) []string {
				roleBinding := rawObj.(*kdexv1alpha1.KDexRoleBinding)
				if roleBinding.Spec.HostRef.Name == "" {
					return nil
				}
				return []string{roleBinding.Spec.HostRef.Name}
			},
		).WithIndex(
			&kdexv1alpha1.KDexRole{},
			"spec.hostRef.name", func(rawObj client.Object) []string {
				role := rawObj.(*kdexv1alpha1.KDexRole)
				if role.Spec.HostRef.Name == "" {
					return nil
				}
				return []string{role.Spec.HostRef.Name}
			},
		)
	}

	tests := []struct {
		name                string
		c                   client.Client
		focalHost           string
		controllerNamespace string
		secrets             kdexv1alpha1.Secrets
		assertions          func(t *testing.T, got InternalIdentityProvider, gotErr error)
	}{
		{
			name:                "constructor",
			c:                   cb().Build(),
			focalHost:           "foo",
			controllerNamespace: "foo",
			assertions: func(t *testing.T, got InternalIdentityProvider, gotErr error) {
				assert.Nil(t, gotErr)
			},
		},
		{
			name:                "ResolveIdentity - invalid user, no RoleBindings",
			c:                   cb().WithObjects().Build(),
			focalHost:           "foo",
			controllerNamespace: "foo",
			assertions: func(t *testing.T, got InternalIdentityProvider, gotErr error) {
				assert.Nil(t, gotErr)
				_, err := got.FindInternal("username", "password")
				assert.NotNil(t, err)
				assert.Contains(t, err.Error(), "invalid credentials")
			},
		},
		{
			name: "ResolveIdentity - rolebinding exists, no password secret",
			c: cb().WithObjects(
				&kdexv1alpha1.KDexRole{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "role-1",
						Namespace: "foo",
					},
					Spec: kdexv1alpha1.KDexRoleSpec{
						HostRef: v1.LocalObjectReference{
							Name: "foo",
						},
						Rules: []kdexv1alpha1.PolicyRule{
							{
								Resources: []string{"page"},
								Verbs:     []string{"read", "write"},
							},
						},
					},
				},
				&kdexv1alpha1.KDexRoleBinding{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "role-binging-1",
						Namespace: "foo",
					},
					Spec: kdexv1alpha1.KDexRoleBindingSpec{
						HostRef: v1.LocalObjectReference{
							Name: "foo",
						},
						Subject: "username",
						Roles:   []string{"role-1"},
					},
				},
			).Build(),
			focalHost:           "foo",
			controllerNamespace: "foo",
			assertions: func(t *testing.T, got InternalIdentityProvider, gotErr error) {
				assert.Nil(t, gotErr)
				_, err := got.FindInternal("username", "password")
				assert.NotNil(t, err)
				assert.Contains(t, err.Error(), "invalid credentials")
			},
		},
		{
			name: "ResolveIdentity - rolebinding exists, password secret, wrong password",
			c: cb().WithObjects(
				&kdexv1alpha1.KDexRole{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "role-1",
						Namespace: "foo",
					},
					Spec: kdexv1alpha1.KDexRoleSpec{
						HostRef: v1.LocalObjectReference{
							Name: "foo",
						},
						Rules: []kdexv1alpha1.PolicyRule{
							{
								Resources: []string{"page"},
								Verbs:     []string{"read", "write"},
							},
						},
					},
				},
				&kdexv1alpha1.KDexRoleBinding{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "role-binging-1",
						Namespace: "foo",
					},
					Spec: kdexv1alpha1.KDexRoleBindingSpec{
						HostRef: v1.LocalObjectReference{
							Name: "foo",
						},
						Subject: "username",
						Roles:   []string{"role-1"},
					},
				},
			).Build(),
			focalHost:           "foo",
			controllerNamespace: "foo",
			secrets: kdexv1alpha1.Secrets{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "foo",
						Namespace: "foo",
						Annotations: map[string]string{
							"kdex.dev/secret-type": "subject",
						},
					},
					Data: map[string][]byte{
						"sub":      []byte("username"),
						"password": []byte("passw0rd"),
						"email":    []byte("username@email.foo"),
					},
				},
			},
			assertions: func(t *testing.T, got InternalIdentityProvider, gotErr error) {
				assert.Nil(t, gotErr)
				_, err := got.FindInternal("username", "password")
				assert.NotNil(t, err)
				assert.Contains(t, err.Error(), "invalid password for subject")
			},
		},
		{
			name: "ResolveIdentity - rolebinding exists, password secret, right password",
			c: cb().WithObjects(
				&kdexv1alpha1.KDexRole{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "role-1",
						Namespace: "foo",
					},
					Spec: kdexv1alpha1.KDexRoleSpec{
						HostRef: v1.LocalObjectReference{
							Name: "foo",
						},
						Rules: []kdexv1alpha1.PolicyRule{
							{
								Resources: []string{"page"},
								Verbs:     []string{"read", "write"},
							},
						},
					},
				},
				&kdexv1alpha1.KDexRoleBinding{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "role-binging-1",
						Namespace: "foo",
					},
					Spec: kdexv1alpha1.KDexRoleBindingSpec{
						HostRef: v1.LocalObjectReference{
							Name: "foo",
						},
						Subject: "username",
						Roles:   []string{"role-1"},
					},
				},
			).Build(),
			focalHost:           "foo",
			controllerNamespace: "foo",
			secrets: kdexv1alpha1.Secrets{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "foo",
						Namespace: "foo",
						Annotations: map[string]string{
							"kdex.dev/secret-type": "subject",
						},
					},
					Data: map[string][]byte{
						"sub":      []byte("username"),
						"password": []byte("passw0rd"),
						"email":    []byte("username@email.foo"),
					},
				},
			},
			assertions: func(t *testing.T, got InternalIdentityProvider, gotErr error) {
				assert.Nil(t, gotErr)
				ident, err := got.FindInternal("username", "passw0rd")
				assert.Nil(t, err)
				assert.Equal(t, "username", ident["sub"])
				assert.Equal(t, "username@email.foo", ident["email"])
			},
		},
		{
			name: "ResolveScopes - no subject",
			c: cb().WithObjects(
				&kdexv1alpha1.KDexRole{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "role-1",
						Namespace: "foo",
					},
					Spec: kdexv1alpha1.KDexRoleSpec{
						HostRef: v1.LocalObjectReference{
							Name: "foo",
						},
						Rules: []kdexv1alpha1.PolicyRule{
							{
								Resources: []string{"page"},
								Verbs:     []string{"read", "write"},
							},
						},
					},
				},
				&kdexv1alpha1.KDexRoleBinding{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "role-binging-1",
						Namespace: "foo",
					},
					Spec: kdexv1alpha1.KDexRoleBindingSpec{
						HostRef: v1.LocalObjectReference{
							Name: "foo",
						},
						Subject: "username",
						Roles:   []string{"role-1"},
					},
				},
			).Build(),
			focalHost:           "foo",
			controllerNamespace: "foo",
			assertions: func(t *testing.T, got InternalIdentityProvider, gotErr error) {
				assert.Nil(t, gotErr)
				_, entitlements, err := got.FindInternalRolesAndEntitlements(BindingSubject{Key: "", Kind: kdexv1alpha1.SubjectKindUser}, nil)
				assert.Nil(t, err)
				assert.Equal(t, []string{}, entitlements)
			},
		},
		{
			name: "ResolveScopes - with subject",
			c: cb().WithObjects(
				&kdexv1alpha1.KDexRole{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "role-1",
						Namespace: "foo",
					},
					Spec: kdexv1alpha1.KDexRoleSpec{
						HostRef: v1.LocalObjectReference{
							Name: "foo",
						},
						Rules: []kdexv1alpha1.PolicyRule{
							{
								Resources: []string{"page"},
								Verbs:     []string{"read", "write"},
							},
						},
					},
				},
				&kdexv1alpha1.KDexRoleBinding{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "role-binging-1",
						Namespace: "foo",
					},
					Spec: kdexv1alpha1.KDexRoleBindingSpec{
						HostRef: v1.LocalObjectReference{
							Name: "foo",
						},
						Subject: "username",
						Roles:   []string{"role-1"},
					},
				},
			).Build(),
			focalHost:           "foo",
			controllerNamespace: "foo",
			assertions: func(t *testing.T, got InternalIdentityProvider, gotErr error) {
				assert.Nil(t, gotErr)
				_, entitlements, err := got.FindInternalRolesAndEntitlements(BindingSubject{Key: "username", Kind: kdexv1alpha1.SubjectKindUser}, nil)
				assert.Nil(t, err)
				assert.Equal(t, []string{"page::read", "page::write"}, entitlements)
			},
		},
		{
			name: "ResolveScopes - with regex subject",
			c: cb().WithObjects(
				&kdexv1alpha1.KDexRole{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "admin-role",
						Namespace: "foo",
					},
					Spec: kdexv1alpha1.KDexRoleSpec{
						HostRef: v1.LocalObjectReference{Name: "foo"},
						Rules:   []kdexv1alpha1.PolicyRule{{Resources: []string{"admin"}, Verbs: []string{"all"}}},
					},
				},
				&kdexv1alpha1.KDexRoleBinding{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "admin-binding",
						Namespace: "foo",
					},
					Spec: kdexv1alpha1.KDexRoleBindingSpec{
						HostRef: v1.LocalObjectReference{Name: "foo"},
						Subject: "/^admin-.*$/",
						Roles:   []string{"admin-role"},
					},
				},
			).Build(),
			focalHost:           "foo",
			controllerNamespace: "foo",
			assertions: func(t *testing.T, got InternalIdentityProvider, gotErr error) {
				assert.Nil(t, gotErr)
				roles, _, _ := got.FindInternalRolesAndEntitlements(BindingSubject{Key: "admin-user", Kind: kdexv1alpha1.SubjectKindUser}, nil)
				assert.Equal(t, []string{"admin-role"}, roles)
				roles, _, _ = got.FindInternalRolesAndEntitlements(BindingSubject{Key: "other-user", Kind: kdexv1alpha1.SubjectKindUser}, nil)
				assert.Empty(t, roles)
			},
		},
		{
			name: "ResolveScopes - with wildcard subject",
			c: cb().WithObjects(
				&kdexv1alpha1.KDexRole{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "public-role",
						Namespace: "foo",
					},
					Spec: kdexv1alpha1.KDexRoleSpec{
						HostRef: v1.LocalObjectReference{Name: "foo"},
						Rules:   []kdexv1alpha1.PolicyRule{{Resources: []string{"public"}, Verbs: []string{"read"}}},
					},
				},
				&kdexv1alpha1.KDexRoleBinding{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "public-binding",
						Namespace: "foo",
					},
					Spec: kdexv1alpha1.KDexRoleBindingSpec{
						HostRef: v1.LocalObjectReference{Name: "foo"},
						Subject: "*",
						Roles:   []string{"public-role"},
					},
				},
			).Build(),
			focalHost:           "foo",
			controllerNamespace: "foo",
			assertions: func(t *testing.T, got InternalIdentityProvider, gotErr error) {
				assert.Nil(t, gotErr)
				roles, _, _ := got.FindInternalRolesAndEntitlements(BindingSubject{Key: "any-user", Kind: kdexv1alpha1.SubjectKindUser}, nil)
				assert.Equal(t, []string{"public-role"}, roles)
			},
		},
		{
			name: "ResolveScopes - opaque scope emitted verbatim, structured unchanged",
			c: cb().WithObjects(
				&kdexv1alpha1.KDexRole{
					ObjectMeta: metav1.ObjectMeta{Name: "opaque-role", Namespace: "foo"},
					Spec: kdexv1alpha1.KDexRoleSpec{
						HostRef: v1.LocalObjectReference{Name: "foo"},
						Rules: []kdexv1alpha1.PolicyRule{
							{Scopes: []string{"vector_stores_create"}},
							{Resources: []string{"vector_stores"}, ResourceNames: []string{"vs_alice"}, Verbs: []string{"read"}},
						},
					},
				},
				&kdexv1alpha1.KDexRoleBinding{
					ObjectMeta: metav1.ObjectMeta{Name: "opaque-binding", Namespace: "foo"},
					Spec: kdexv1alpha1.KDexRoleBindingSpec{
						HostRef: v1.LocalObjectReference{Name: "foo"},
						Subject: "alice",
						Roles:   []string{"opaque-role"},
					},
				},
			).Build(),
			focalHost:           "foo",
			controllerNamespace: "foo",
			assertions: func(t *testing.T, got InternalIdentityProvider, gotErr error) {
				assert.Nil(t, gotErr)
				_, entitlements, err := got.FindInternalRolesAndEntitlements(BindingSubject{Key: "alice", Kind: kdexv1alpha1.SubjectKindUser}, nil)
				assert.Nil(t, err)
				// opaque scope is verbatim (no colons injected); structured stays colon-joined.
				assert.Equal(t, []string{"vector_stores_create", "vector_stores:vs_alice:read"}, entitlements)
			},
		},
		{
			name: "VerifyLocalIdentity - wrong password",
			c: cb().WithObjects(
				&kdexv1alpha1.KDexRole{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "role-1",
						Namespace: "foo",
					},
					Spec: kdexv1alpha1.KDexRoleSpec{
						HostRef: v1.LocalObjectReference{
							Name: "foo",
						},
						Rules: []kdexv1alpha1.PolicyRule{
							{
								Resources: []string{"page"},
								Verbs:     []string{"read", "write"},
							},
						},
					},
				},
				&kdexv1alpha1.KDexRoleBinding{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "role-binging-1",
						Namespace: "foo",
					},
					Spec: kdexv1alpha1.KDexRoleBindingSpec{
						HostRef: v1.LocalObjectReference{
							Name: "foo",
						},
						Subject: "username",
						Roles:   []string{"role-1"},
					},
				},
			).Build(),
			focalHost:           "foo",
			controllerNamespace: "foo",
			secrets: kdexv1alpha1.Secrets{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "foo",
						Namespace: "foo",
						Annotations: map[string]string{
							"kdex.dev/secret-type": "subject",
						},
					},
					Data: map[string][]byte{
						"sub":      []byte("username"),
						"password": []byte("passw0rd"),
						"email":    []byte("username@email.foo"),
					},
				},
			},
			assertions: func(t *testing.T, got InternalIdentityProvider, gotErr error) {
				assert.Nil(t, gotErr)
				_, err := got.FindInternal("username", "password")
				assert.NotNil(t, err)
			},
		},
		{
			name: "VerifyLocalIdentity - login by email",
			c: cb().WithObjects(
				&kdexv1alpha1.KDexRole{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "role-1",
						Namespace: "foo",
					},
					Spec: kdexv1alpha1.KDexRoleSpec{
						HostRef: v1.LocalObjectReference{
							Name: "foo",
						},
						Rules: []kdexv1alpha1.PolicyRule{
							{
								Resources: []string{"page"},
								Verbs:     []string{"read", "write"},
							},
						},
					},
				},
				&kdexv1alpha1.KDexRoleBinding{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "role-binging-1",
						Namespace: "foo",
					},
					Spec: kdexv1alpha1.KDexRoleBindingSpec{
						HostRef: v1.LocalObjectReference{
							Name: "foo",
						},
						Subject: "username",
						Roles:   []string{"role-1"},
					},
				},
			).Build(),
			focalHost:           "foo",
			controllerNamespace: "foo",
			secrets: kdexv1alpha1.Secrets{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "foo",
						Namespace: "foo",
						Annotations: map[string]string{
							"kdex.dev/secret-type": "subject",
						},
					},
					Data: map[string][]byte{
						"sub":      []byte("username"),
						"password": []byte("passw0rd"),
						"email":    []byte("username@email.foo"),
					},
				},
			},
			assertions: func(t *testing.T, got InternalIdentityProvider, gotErr error) {
				assert.Nil(t, gotErr)
				ident, err := got.FindInternal("username@email.foo", "passw0rd")
				assert.Nil(t, err)
				assert.NotNil(t, ident)
				assert.Equal(t, "username", ident["sub"])
				assert.Equal(t, "username@email.foo", ident["email"])
				assert.Equal(t, []string{"page::read", "page::write"}, ident["entitlements"])
			},
		},
		{
			name: "VerifyLocalIdentity - correct password",

			c: cb().WithObjects(
				&kdexv1alpha1.KDexRole{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "role-1",
						Namespace: "foo",
					},
					Spec: kdexv1alpha1.KDexRoleSpec{
						HostRef: v1.LocalObjectReference{
							Name: "foo",
						},
						Rules: []kdexv1alpha1.PolicyRule{
							{
								Resources: []string{"page"},
								Verbs:     []string{"read", "write"},
							},
						},
					},
				},
				&kdexv1alpha1.KDexRoleBinding{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "role-binging-1",
						Namespace: "foo",
					},
					Spec: kdexv1alpha1.KDexRoleBindingSpec{
						HostRef: v1.LocalObjectReference{
							Name: "foo",
						},
						Subject: "username",
						Roles:   []string{"role-1"},
					},
				},
			).Build(),
			focalHost:           "foo",
			controllerNamespace: "foo",
			secrets: kdexv1alpha1.Secrets{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "foo",
						Namespace: "foo",
						Annotations: map[string]string{
							"kdex.dev/secret-type": "subject",
						},
					},
					Data: map[string][]byte{
						"sub":      []byte("username"),
						"password": []byte("passw0rd"),
						"email":    []byte("username@email.foo"),
					},
				},
			},
			assertions: func(t *testing.T, got InternalIdentityProvider, gotErr error) {
				assert.Nil(t, gotErr)
				ident, err := got.FindInternal("username", "passw0rd")
				assert.Nil(t, err)
				assert.NotNil(t, ident)
				assert.Equal(t, "username", ident["sub"])
				assert.Equal(t, "username@email.foo", ident["email"])
				assert.Equal(t, []string{"page::read", "page::write"}, ident["entitlements"])
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, gotErr := NewRoleProvider(context.Background(), tt.c, tt.focalHost, tt.controllerNamespace, []Lookup{
				NewSecretLookup(tt.secrets),
			})
			tt.assertions(t, got, gotErr)
		})
	}
}

func TestLookupChain_SecretBeforeHTTP(t *testing.T) {
	// Mock HTTP server that always succeeds with a different sub
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok": true, "claims": {"sub": "from-http", "email": "x@y"}}`))
	}))
	defer srv.Close()

	// SecretLookup carrying a "bootstrap" subject
	bootstrapSecret := v1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "bootstrap-admin",
			Annotations: map[string]string{"kdex.dev/secret-type": "subject"},
		},
		Data: map[string][]byte{
			"sub":      []byte("bootstrap-admin"),
			"password": []byte("admin-pw"),
		},
	}
	secrets := kdexv1alpha1.Secrets{bootstrapSecret}

	httpLookup, err := NewHTTPLookup(makeHTTPLookupSecret(t, srv.URL, "1000", make([]byte, 32)))
	if err != nil {
		t.Fatalf("NewHTTPLookup: %v", err)
	}

	// Chain ordering matches controller wiring: [SecretLookup, HTTPLookup]
	chain := []Lookup{NewSecretLookup(secrets), httpLookup}

	// Bootstrap subject must resolve via SecretLookup (not via HTTPLookup)
	for _, l := range chain {
		ok, claims, _ := l.FindInternal("bootstrap-admin", "admin-pw")
		if ok {
			if claims["sub"] != "bootstrap-admin" {
				t.Errorf("bootstrap resolution went to wrong lookup; claims[sub]=%v", claims["sub"])
			}
			return // first match wins
		}
	}
	t.Fatal("bootstrap-admin was not matched by any lookup")
}

func TestLookupChain_HTTPFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok": true, "claims": {"sub": "01950ea5-..."}}`))
	}))
	defer srv.Close()

	// Empty SecretLookup (no bootstrap subject)
	secrets := kdexv1alpha1.Secrets{}
	httpLookup, _ := NewHTTPLookup(makeHTTPLookupSecret(t, srv.URL, "1000", make([]byte, 32)))
	chain := []Lookup{NewSecretLookup(secrets), httpLookup}

	for _, l := range chain {
		ok, claims, _ := l.FindInternal("alice@knowdrive.example", "hunter2")
		if ok {
			if claims["sub"] != "01950ea5-..." {
				t.Errorf("expected HTTP resolution, got claims[sub]=%v", claims["sub"])
			}
			return
		}
	}
	t.Fatal("KnowDrive user was not matched")
}

// TestSecretLookup_FindInternal_HashAsPasswordIsRejected pins the fix for
// kdex-tech/host-manager#47: when a subject Secret stores a bcrypt hash
// (the documented, recommended storage), submitting the hash itself as
// the password must NOT authenticate. Pre-fix, the `string(passBytes) ==
// password` shortcut in FindInternal accepted the hash and short-circuited
// past bcrypt, giving anyone who could read the Secret YAML a full
// account-takeover primitive.
func TestSecretLookup_FindInternal_HashAsPasswordIsRejected(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("real-password"), bcrypt.MinCost)
	assert.NoError(t, err)

	secret := v1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "alice",
			Annotations: map[string]string{"kdex.dev/secret-type": "subject"},
		},
		Data: map[string][]byte{
			"sub":      []byte("alice"),
			"password": hash,
		},
	}
	sl := NewSecretLookup(kdexv1alpha1.Secrets{secret})

	// The attack: submit the hash itself as the password.
	ok, claims, ferr := sl.FindInternal("alice", string(hash))
	assert.False(t, ok, "submitting the bcrypt hash as the password must NOT authenticate (#47)")
	assert.Nil(t, claims)
	assert.Error(t, ferr, "must return an invalid-password error")
}

// TestSecretLookup_FindInternal_BcryptHappyPaths pins the positive
// behavior so the #47 fix can't silently break legitimate logins.
func TestSecretLookup_FindInternal_BcryptHappyPaths(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("real-password"), bcrypt.MinCost)
	assert.NoError(t, err)

	secret := v1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "alice",
			Annotations: map[string]string{"kdex.dev/secret-type": "subject"},
		},
		Data: map[string][]byte{
			"sub":      []byte("alice"),
			"password": hash,
		},
	}
	sl := NewSecretLookup(kdexv1alpha1.Secrets{secret})

	t.Run("correct password authenticates", func(t *testing.T) {
		ok, claims, ferr := sl.FindInternal("alice", "real-password")
		assert.True(t, ok)
		assert.NoError(t, ferr)
		assert.Equal(t, "alice", claims["sub"])
	})

	t.Run("wrong password is rejected", func(t *testing.T) {
		ok, _, ferr := sl.FindInternal("alice", "wrong-password")
		assert.False(t, ok)
		assert.Error(t, ferr)
	})
}

// TestScopeProvider_FindInternalWithSource_ReportsVouchingLookup pins the
// provenance LoginLocal keys the break-glass hook exemption on: the source is
// the Type() of the lookup that vouched, so a subject Secret reports
// LookupTypeSecret and a subject resolved further down the chain does not.
// See kdex-tech/host-manager#226.
func TestScopeProvider_FindInternalWithSource_ReportsVouchingLookup(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"ok": true, "claims": {"sub": "alice"}}`))
	}))
	defer srv.Close()
	httpLookup, err := NewHTTPLookup(makeHTTPLookupSecret(t, srv.URL, "1000", make([]byte, 32)))
	assert.NoError(t, err)

	sp := &scopeProvider{lookups: []Lookup{
		NewSecretLookup(kdexv1alpha1.Secrets{{
			ObjectMeta: metav1.ObjectMeta{
				Name:        "break-glass",
				Annotations: map[string]string{"kdex.dev/secret-type": "subject"},
			},
			Data: map[string][]byte{"sub": []byte("break-glass"), "password": []byte("pw")},
		}}),
		httpLookup,
	}}

	_, source, err := sp.FindInternalWithSource("break-glass", "pw")
	assert.NoError(t, err)
	assert.Equal(t, LookupTypeSecret, source)

	_, source, err = sp.FindInternalWithSource("alice", "pw")
	assert.NoError(t, err)
	assert.Equal(t, HTTP, source)

	_, source, err = sp.FindInternalWithSource("break-glass", "wrong")
	assert.Error(t, err)
	assert.Empty(t, source, "a rejected credential vouches for nothing")
}

// A grant is formatted "<resource>:<resourceName>:<verb>", so a part holding
// ':' (or a resourceName holding '{' / '}', which reads as a placeholder no
// grant ever binds) would mean something other than what was written. Such
// grants are refused; the rest of the rule still expands. See #289.
func TestBuildMappingTable_RefusesMalformedGrantParts(t *testing.T) {
	roles := &kdexv1alpha1.KDexRoleList{Items: []kdexv1alpha1.KDexRole{{
		ObjectMeta: metav1.ObjectMeta{Name: "r"},
		Spec: kdexv1alpha1.KDexRoleSpec{Rules: []kdexv1alpha1.PolicyRule{
			{Resources: []string{"docs"}, ResourceNames: []string{"{id}", "a:b", "doc_1", "vis%3Amembers"}, Verbs: []string{"read"}},
			{Resources: []string{"bad:res"}, Verbs: []string{"read"}},
			{Resources: []string{"docs"}, Verbs: []string{"read:all", "write"}},
			{Scopes: []string{"ok_scope", "bad:scope"}},
		}},
	}}}

	table := (&scopeProvider{}).buildMappingTable(roles)

	assert.ElementsMatch(t, []string{
		"docs:doc_1:read",
		"docs:vis%3Amembers:read", // percent-encoded is the supported spelling
		"docs::write",
		"ok_scope",
	}, table["r"])
}

// resolvingHTTPLookup is an http lookup named ns/<name> whose resolve
// endpoint answers claims.
func resolvingHTTPLookup(t *testing.T, name, claims string) Lookup {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"claims": ` + claims + `}`))
	}))
	t.Cleanup(srv.Close)
	secret := makeHTTPLookupSecret(t, srv.URL, "1000", make([]byte, 32))
	secret.Name, secret.Namespace = name, "ns"
	secret.Data["resolve-url"] = []byte(srv.URL)
	l, err := NewHTTPLookup(secret)
	if err != nil {
		t.Fatalf("NewHTTPLookup: %v", err)
	}
	return l
}

// collisionProvider is a scopeProvider over two http lookups that both
// answer "team", with different values, logging at V(0) into the returned
// builder, on a clock the test moves.
func collisionProvider(t *testing.T) (*scopeProvider, *strings.Builder, *time.Time) {
	t.Helper()
	var logged strings.Builder
	now := time.Unix(1_700_000_000, 0)
	rp := &scopeProvider{
		lookups: []Lookup{
			resolvingHTTPLookup(t, "lookup-a", `{"team": "value-from-a", "only_a": "x"}`),
			resolvingHTTPLookup(t, "lookup-b", `{"team": "value-from-b", "only_b": "y", "same": "z"}`),
			resolvingHTTPLookup(t, "lookup-c", `{"same": "z"}`),
		},
		claimLog: funcr.New(func(_, args string) { logged.WriteString(args + "\n") }, funcr.Options{Verbosity: 0}),
		now:      func() time.Time { return now },
	}
	return rp, &logged, &now
}

// The collision warning's rate-limit id holds at most 256 bytes of the
// claim name, so a backend's very long claim names cannot each pin a large
// map key (#235).
func TestClaimCollisionRateLimitKeyIsCapped(t *testing.T) {
	rp, _, _ := collisionProvider(t)
	rp.logClaimCollision(strings.Repeat("k", 5000), 0, 1)
	assert.Len(t, rp.claimCollisions.windows, 1)
	for id := range rp.claimCollisions.windows {
		key, _, ok := strings.Cut(id, "\x00")
		assert.True(t, ok, "the id has no separator")
		assert.LessOrEqual(t, len(key), 256, "the claim-name part of the id is capped")
	}
}

// Several http lookups merge first-wins per key (#235): the earlier lookup's
// value is kept, the later one's keys that are new are added.
func TestResolveClaims_FirstWinsAcrossHTTPLookups(t *testing.T) {
	rp, _, _ := collisionProvider(t)
	for name, resolve := range map[string]func(string) (jwt.MapClaims, error){
		"ResolveClaims":          func(s string) (jwt.MapClaims, error) { return rp.ResolveClaims(s), nil },
		"ResolveClaimsWithError": rp.ResolveClaimsWithError,
	} {
		claims, err := resolve("alice")
		assert.NoError(t, err, name)
		assert.Equal(t, "value-from-a", claims["team"], "%s: the first lookup wins", name)
		assert.Equal(t, "x", claims["only_a"], name)
		assert.Equal(t, "y", claims["only_b"], "%s: a later lookup's new key is added", name)
		assert.Equal(t, "z", claims["same"], name)
	}
}

// A key two lookups answer with different values is logged at V(0), naming
// the key and both lookups, never a value or the subject; once per window
// per (key, lookup pair). The same value from two lookups is no collision.
func TestResolveClaims_CollisionWarningIsRateLimited(t *testing.T) {
	for _, tc := range []struct {
		name    string
		resolve func(rp *scopeProvider)
	}{
		{"ResolveClaims", func(rp *scopeProvider) { rp.ResolveClaims("alice") }},
		{"ResolveClaimsWithError", func(rp *scopeProvider) { _, _ = rp.ResolveClaimsWithError("alice") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rp, logged, now := collisionProvider(t)
			tc.resolve(rp)
			lines := strings.Split(strings.TrimSpace(logged.String()), "\n")
			if assert.Len(t, lines, 1, "one warning: only team collides; same has equal values") {
				line := lines[0]
				for _, part := range []string{`"key"="team"`, "ns/lookup-a", "ns/lookup-b"} {
					assert.Contains(t, line, part)
				}
				for _, secret := range []string{"value-from-a", "value-from-b", "alice"} {
					assert.NotContains(t, line, secret, "the warning never logs a value or the subject")
				}
				assert.NotContains(t, line, "ns/lookup-c")
			}

			tc.resolve(rp)
			assert.Equal(t, 1, strings.Count(logged.String(), "\n"), "the same collision within the window is not logged again")

			*now = now.Add(grantFailureTTL)
			tc.resolve(rp)
			assert.Equal(t, 2, strings.Count(logged.String(), "\n"), "logged again once the window passed")
		})
	}
}
