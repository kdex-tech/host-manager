package auth

import (
	"context"
	"testing"

	"github.com/go-logr/logr"
	entitlements "github.com/kdex-tech/entitlements/go"
	"github.com/stretchr/testify/assert"
	"kdex.dev/crds/api/v1alpha1"
)

func TestNewAuthorizationChecker(t *testing.T) {
	tests := []struct {
		name       string
		assertions func(t *testing.T, got *AuthorizationChecker)
	}{
		{
			name: "constructor",
			assertions: func(t *testing.T, got *AuthorizationChecker) {
				assert.NotNil(t, got)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NewAuthorizationChecker([]string{}, logr.Logger{})
			tt.assertions(t, got)
		})
	}
}

func TestAuthorizationChecker_CheckAccess(t *testing.T) {
	tests := []struct {
		name            string
		kind            string
		resourceName    string
		claims          AuthContext
		req             []v1alpha1.SecurityRequirement
		anonymousGrants []string
		succeeds        bool
	}{
		{
			name:         "CheckPageAccess - claims= / req=[]",
			kind:         "pages",
			resourceName: "1",
			claims:       nil,
			req:          nil,
			succeeds:     false,
		},
		{
			name:            "CheckPageAccess - claims= / req=[] + anon",
			kind:            "pages",
			resourceName:    "1",
			claims:          nil,
			req:             nil,
			anonymousGrants: []string{"pages:read"},
			succeeds:        true,
		},
		{
			name:         "CheckPageAccess - claims= / req=[{bearer:[pages]}]",
			kind:         "pages",
			resourceName: "1",
			claims:       nil,
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"pages"},
				},
			},
			succeeds: false,
		},
		{
			name:         "CheckPageAccess - claims= / req=[{bearer:[pages]}] + anon",
			kind:         "pages",
			resourceName: "1",
			claims:       nil,
			req: []v1alpha1.SecurityRequirement{
				{
					// opaque scope doesn't match
					"bearer": []string{"pages"},
				},
			},
			anonymousGrants: []string{"pages:read"},
			succeeds:        false,
		},
		{
			name:         "CheckPageAccess - claims=admin / req=[{bearer:[foo:1:read]}{oauth2:[admin]}]",
			kind:         "foo",
			resourceName: "1",
			claims: AuthContext{
				"scope": "admin",
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"foo:1:read"},
				},
				{
					"oauth2": []string{"admin"},
				},
			},
			anonymousGrants: []string{"foo:read"},
			succeeds:        true,
		},
		{
			name:         "CheckPageAccess - claims=admin / req=[{bearer:[foo:1:read],oauth2:[admin]}]",
			kind:         "foo",
			resourceName: "1",
			claims: AuthContext{
				"scope": "admin",
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"foo:1:read"},
					"oauth2": []string{"admin"},
				},
			},
			succeeds: false,
		},
		{
			name:         "CheckPageAccess - claims=pages / req=[{bearer:[pages]}] + anon",
			kind:         "pages",
			resourceName: "1",
			claims: AuthContext{
				"entitlements": []string{"pages"},
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"pages"},
				},
			},
			anonymousGrants: []string{"pages:read"},
			succeeds:        false, // v0.2: anonymousEntitlements no longer leak to an authenticated (non-empty-entitlements) caller
		},
		{
			name:         "CheckPageAccess - claims=pages / req=[{bearer:[]}]",
			kind:         "pages",
			resourceName: "1",
			claims: AuthContext{
				"entitlements": []string{"pages"},
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{},
				},
			},
			succeeds: false,
		},
		{
			name:         "CheckPageAccess - claims=users / req=[{bearer:[pages]}]",
			kind:         "pages",
			resourceName: "1",
			claims: AuthContext{
				"entitlements": []string{"users"},
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"pages"},
				},
			},
			succeeds: false,
		},
		{
			name:         "CheckPageAccess - claims=read / req=[{beader:[read]}]",
			kind:         "pages",
			resourceName: "1",
			claims: AuthContext{
				"entitlements": []string{"read"},
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"read"},
				},
			},
			succeeds: false,
		},
		{
			name:         "CheckPageAccess - claims=read / req=[{beader:[read]}] + anon",
			kind:         "pages",
			resourceName: "1",
			claims: AuthContext{
				"entitlements": []string{"read"},
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"read"},
				},
			},
			anonymousGrants: []string{"pages:read"},
			succeeds:        false, // v0.2: anonymousEntitlements no longer leak to an authenticated (non-empty-entitlements) caller
		},
		{
			name:         "CheckPageAccess - claims=pages:1:read / req=[{bearer:[pages:1:read]}]",
			kind:         "pages",
			resourceName: "1",
			claims: AuthContext{
				"entitlements": []string{"pages:1:read"},
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"pages:1:read"},
				},
			},
			succeeds: true,
		},
		{
			name:         "CheckPageAccess - claims=pages::read / req=[{bearer:[pages:1:read]}]",
			kind:         "pages",
			resourceName: "1",
			claims: AuthContext{
				"entitlements": []string{"pages::read"},
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"pages:1:read"},
				},
			},
			succeeds: true,
		},
		{
			name:         "CheckPageAccess - claims=pages:read / req=[{bearer:[pages:1:read]}]",
			kind:         "pages",
			resourceName: "1",
			claims: AuthContext{
				"entitlements": []string{"pages:read"},
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"pages:1:read"},
				},
			},
			succeeds: true,
		},
		{
			name:         "CheckPageAccess - claims=pages:1:read / req=[{bearer:[pages:read]}]",
			kind:         "pages",
			resourceName: "1",
			claims: AuthContext{
				"entitlements": []string{"pages:1:read"},
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"pages:read"},
				},
			},
			succeeds: true,
		},
		{
			name:         "CheckPageAccess - claims=pages:read / req=[{bearer:[pages:read]}]",
			kind:         "pages",
			resourceName: "1",
			claims: AuthContext{
				"entitlements": []string{"pages:read"},
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"pages:read"},
				},
			},
			succeeds: true,
		},
		{
			name:         "CheckPageAccess - claims=pages:1:read / req=[{bearer:[pages:2:read]}]",
			kind:         "pages",
			resourceName: "1",
			claims: AuthContext{
				"entitlements": []string{"pages:1:read"},
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"pages:2:read"},
				},
			},
			succeeds: false,
		},
		{
			name:         "CheckPageAccess - claims=pages:1:read / req=[{bearer:[bar:1:read]}]",
			kind:         "pages",
			resourceName: "1",
			claims: AuthContext{
				"entitlements": []string{"pages:1:read"},
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"bar:1:read"},
				},
			},
			succeeds: false,
		},
		{
			name:         "CheckPageAccess - claims=pages:all / req=[{bearer:[pages:read]}]",
			kind:         "pages",
			resourceName: "1",
			claims: AuthContext{
				"entitlements": []string{"pages:all"},
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"pages:read"},
				},
			},
			succeeds: true,
		},
		{
			name:         "CheckPageAccess - claims=pages:all / req=[{bearer:[pages:read]}]",
			kind:         "pages",
			resourceName: "1",
			claims: AuthContext{
				"entitlements": []string{"pages:all"},
			},
			req:      []v1alpha1.SecurityRequirement{},
			succeeds: true,
		},
		{
			name:         "CheckPageAccess - claims=pages:1:all / req=[{bearer:[pages:read]}]",
			kind:         "pages",
			resourceName: "1",
			claims: AuthContext{
				"entitlements": []string{"pages:1:all"},
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"pages:read"},
				},
			},
			succeeds: true,
		},
		{
			name:         "CheckPageAccess - claims=foo:1:all / req=[{bearer:[foo:1:all]}]",
			kind:         "foo",
			resourceName: "1",
			claims: AuthContext{
				"entitlements": []string{"foo:1:all"},
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"foo:1:read"},
				},
			},
			succeeds: true,
		},
		{
			name:         "CheckPageAccess - claims=foo:1:foo / req=[{bearer:[foo:1:read]}]",
			kind:         "foo",
			resourceName: "1",
			claims: AuthContext{
				"entitlements": []string{"foo:1:foo"},
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"foo:1:read"},
				},
			},
			succeeds: false,
		},
		{
			name:         "CheckPageAccess - claims=foo:1:read / req=[{bearer:[foo:1:read]}{oauth2:[admin]}]",
			kind:         "foo",
			resourceName: "1",
			claims: AuthContext{
				"entitlements": []string{"foo:1:read"},
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"foo:1:read"},
				},
				{
					"oauth2": []string{"admin"},
				},
			},
			succeeds: true,
		},
		{
			name:         "CheckPageAccess - claims=foo:1:read / req=[{bearer:[foo:1:read],oauth2:[admin]}]",
			kind:         "foo",
			resourceName: "1",
			claims: AuthContext{
				"entitlements": []string{"foo:1:read"},
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"foo:1:read"},
					"oauth2": []string{"admin"},
				},
			},
			succeeds: false,
		},
		{
			// A scope is not an oauth2 grant: scope bucketing is off
			// (AuthorizationChecker.scopeBuckets).
			name:         "CheckPageAccess - claims=foo:1:read,scope admin / req=[{bearer:[foo:1:read],oauth2:[admin]}]",
			kind:         "foo",
			resourceName: "1",
			claims: AuthContext{
				"entitlements": []string{"foo:1:read"},
				"scope":        "admin",
				"auth_method":  "oauth2",
			},
			req: []v1alpha1.SecurityRequirement{
				{
					"bearer": []string{"foo:1:read"},
					"oauth2": []string{"admin"},
				},
			},
			succeeds: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.claims != nil {
				ctx = SetAuthContext(ctx, tt.claims)
			}
			checker := NewAuthorizationChecker(tt.anonymousGrants, logr.Logger{})
			access, err := checker.CheckAccess(
				ctx, tt.kind, tt.resourceName, tt.req)
			if assert.NoError(t, err) {
				assert.Equal(t, tt.succeeds, access)
			}
		})
	}
}

// §4 regression: a PAT-bridge-authenticated caller (proxy PASETO PAT ->
// authContext, marked with PATBridgeClaim) whose role-resolved entitlements
// are filed under the "entitlements" claim MUST satisfy an operation that
// declares ONLY the "oauth2" scheme — because a PAT minted through the
// authorization-code (oauth2) flow IS an oauth2 authentication. A PAT caller
// WITHOUT the required entitlement must still be denied, and a non-PAT caller
// (no marker) must NOT have its bearer entitlements satisfy an oauth2-only
// requirement (the original, pre-§4 bucketing).
func TestAuthorizationChecker_PATBridgeSatisfiesOAuth2Requirement(t *testing.T) {
	const resource = "functions"
	const resourceName = "/api/v1/mcp"
	const required = "functions:/api/v1/mcp:read"

	// oauth2-ONLY requirement (no bearer alternative): this is the §4 shape.
	oauth2Only := []v1alpha1.SecurityRequirement{
		{"oauth2": []string{required}},
	}

	tests := []struct {
		name     string
		claims   AuthContext
		req      []v1alpha1.SecurityRequirement
		succeeds bool
	}{
		{
			name: "PAT caller WITH entitlement satisfies oauth2-only requirement",
			claims: AuthContext{
				"sub":          "alice",
				"entitlements": []string{required},
				PATBridgeClaim: true,
			},
			req:      oauth2Only,
			succeeds: true,
		},
		{
			name: "PAT caller WITHOUT entitlement is denied (oauth2-only)",
			claims: AuthContext{
				"sub":          "mallory",
				"entitlements": []string{"functions:/something/else:read"},
				PATBridgeClaim: true,
			},
			req:      oauth2Only,
			succeeds: false,
		},
		{
			name: "non-PAT bearer caller does NOT satisfy oauth2-only requirement",
			claims: AuthContext{
				"sub":          "bob",
				"entitlements": []string{required},
				// no PATBridgeClaim marker -> bearer-only bucketing preserved.
			},
			req:      oauth2Only,
			succeeds: false,
		},
		{
			name: "non-PAT bearer caller still satisfies a bearer requirement",
			claims: AuthContext{
				"sub":          "bob",
				"entitlements": []string{required},
			},
			req:      []v1alpha1.SecurityRequirement{{"bearer": []string{required}}},
			succeeds: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := SetAuthContext(context.Background(), tt.claims)
			checker := NewAuthorizationChecker(nil, logr.Logger{})
			access, err := checker.CheckAccess(ctx, resource, resourceName, tt.req)
			if assert.NoError(t, err) {
				assert.Equal(t, tt.succeeds, access)
			}
		})
	}
}

// Regression for kdex-tech/host-manager#26. ParseRequirements must be
// safe against degenerate inputs — both nil and len(0) slices, and any
// runtime panic inside the range loop (e.g. a corrupted slice header
// from a DeepCopy edge case as observed in production). Without a
// guard, a panic here orphans the RLock held by callers like RebuildMux
// and deadlocks every subsequent controller reconcile.
func TestAuthorizationChecker_ParseRequirements_NilSafe(t *testing.T) {
	checker := NewAuthorizationChecker([]string{}, logr.Logger{})

	t.Run("nil slice returns non-nil empty result without panic", func(t *testing.T) {
		assert.NotPanics(t, func() {
			result := checker.ParseRequirements(nil)
			assert.NotNil(t, result)
		})
	})

	t.Run("empty slice returns non-nil empty result without panic", func(t *testing.T) {
		assert.NotPanics(t, func() {
			result := checker.ParseRequirements([]v1alpha1.SecurityRequirement{})
			assert.NotNil(t, result)
		})
	})

	t.Run("populated slice still works", func(t *testing.T) {
		assert.NotPanics(t, func() {
			result := checker.ParseRequirements([]v1alpha1.SecurityRequirement{
				{"bearer": []string{"pages"}},
			})
			assert.NotNil(t, result)
		})
	})
}

// entitlements v0.7.0 rejects a ':' in resource, resourceName or verb with an
// error (joined into "<resource>:<resourceName>:<verb>" it would re-split into
// another shape). For host-manager such an identity names nothing a caller can
// hold, so it is an ordinary denial -- (false, nil) -- not an error every
// caller would turn into a 500 (#195).
func TestAuthorizationChecker_ColonInIdentityIsADenial(t *testing.T) {
	ac := NewAuthorizationChecker([]string{"pages::all", "roles::read"}, logr.Discard())
	held := ac.GetParsedEntitlements(context.Background())
	none := ac.ParseRequirements(nil)

	for _, tc := range []struct{ resource, name, verb string }{
		{"pages", "/a:b", "read"},
		{"roles", "x@y:z", "read"},
		{"pages", "/a", "foo:read"},
		{"a:b", "c", "read"},
	} {
		ok, err := ac.VerifyResourceParsedEntitlements(tc.resource, tc.name, held, none, tc.verb)
		assert.NoError(t, err, "%+v", tc)
		assert.False(t, ok, "%+v", tc)

		ok, err = ac.CheckAccess(context.Background(), tc.resource, tc.name, nil, tc.verb)
		assert.NoError(t, err, "CheckAccess %+v", tc)
		assert.False(t, ok, "CheckAccess %+v", tc)
	}

	// The wildcard holder is still admitted on an ordinary name.
	ok, err := ac.VerifyResourceParsedEntitlements("pages", "/a", held, none, "read")
	assert.NoError(t, err)
	assert.True(t, ok)
}

// TestAuthorizationChecker_HoldsScopeParsedMatchesHoldsScope pins that
// HoldsScopeParsed, given the caller's already-parsed entitlements, decides
// exactly as HoldsScope does: contextual, flat and opaque scopes alike.
func TestAuthorizationChecker_HoldsScopeParsedMatchesHoldsScope(t *testing.T) {
	ac := NewAuthorizationChecker(nil, logr.Discard())
	ctx := SetAuthContext(context.Background(), AuthContext{
		"sub":          "alice",
		"entitlements": []string{"tags:t:read", "vector_stores:vs_a@tags:u:read", "email"},
	})
	parsed := ac.GetParsedEntitlements(ctx)

	for scope, want := range map[string]bool{
		"vector_stores:vs_a@tags:t:read": true,  // flat grant covers every context
		"vector_stores:vs_a@tags:u:read": true,  // contextual exact
		"vector_stores:vs_b@tags:u:read": false, // another store
		"tags:u:read":                    false, // contextual never covers flat
		"email":                          true,  // opaque exact
		"profile":                        false, // opaque, not held
	} {
		assert.Equal(t, want, ac.HoldsScopeParsed(parsed, scope), "HoldsScopeParsed %s", scope)
		assert.Equal(t, want, ac.HoldsScope(ctx, scope), "HoldsScope %s", scope)
	}
}

// TestAuthorizationChecker_DominatesCheck pins the held set DominatesCheck
// compares against: the caller's authContext entitlements, or -- for a caller
// with none -- the checker's anonymous entitlements, which an authenticated
// caller never receives.
func TestAuthorizationChecker_DominatesCheck(t *testing.T) {
	ac := NewAuthorizationChecker([]string{"pages::read"}, logr.Discard())

	anon := context.Background()
	assert.True(t, ac.DominatesCheck(anon, "pages::read"), "anonymous entitlement dominates")
	assert.True(t, ac.DominatesCheck(anon, "pages:*:read"))
	assert.False(t, ac.DominatesCheck(anon, "pages::all"))

	alice := SetAuthContext(context.Background(), AuthContext{
		"sub":          "alice",
		"entitlements": []string{"tags:*:all", "vector_stores:vs_a@docs:d1:read"},
	})
	assert.False(t, ac.DominatesCheck(alice, "pages::read"), "anonymous grants don't apply to an authenticated caller")
	assert.True(t, ac.DominatesCheck(alice, "tags::write"))
	assert.True(t, ac.DominatesCheck(alice, "vector_stores:vs_a@tags::read"))
	assert.False(t, ac.DominatesCheck(alice, "vector_stores:*@docs:d1:read"))
	assert.True(t, ac.DominatesCheck(alice, "vector_stores:vs_a@docs:d1:read"))
}

// TestAuthorizationChecker_HeldForDominanceAnonymityMatchesTheGate pins #310
// quad 2 Q2-1: HeldForDominance hand-copies the library's private anonymity
// rule (anonymous iff no scheme holds a non-empty list), so for every caller
// class the wildcard path must decide "anonymous?" exactly as the gate does.
// The probe requirement is one only the anonymous entitlements satisfy, so
// HoldsScopeParsed (the gate) and Dominates over HeldForDominance (the
// wildcard path) agree iff both treat the caller as anonymous or both don't.
func TestAuthorizationChecker_HeldForDominanceAnonymityMatchesTheGate(t *testing.T) {
	const anonOnly = "anon_res::read" // wildcard: takes the dominance path
	ac := NewAuthorizationChecker([]string{anonOnly}, logr.Discard())

	tests := []struct {
		name      string
		ctx       context.Context
		anonymous bool
	}{
		{"anonymous, no auth context", context.Background(), true},
		{"empty entitlements with other claims", SetAuthContext(context.Background(), AuthContext{
			"sub":          "alice",
			"email":        "alice@example.com",
			"entitlements": []string{},
		}), true},
		{"PAT-bridge", SetAuthContext(context.Background(), AuthContext{
			"sub":          "alice",
			"entitlements": []string{"pages:/home:read"},
			PATBridgeClaim: true,
		}), false},
		{"authenticated", SetAuthContext(context.Background(), AuthContext{
			"sub":          "alice",
			"entitlements": []string{"pages:/home:read"},
		}), false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gate := ac.HoldsScopeParsed(ac.GetParsedEntitlements(tt.ctx), anonOnly)
			wildcard := false
			for _, h := range ac.HeldForDominance(tt.ctx) {
				if entitlements.Dominates(h, anonOnly) {
					wildcard = true
				}
			}
			assert.Equal(t, tt.anonymous, gate, "gate's anonymity decision")
			assert.Equal(t, gate, wildcard, "wildcard path must agree with the gate")
			assert.Equal(t, gate, ac.DominatesCheck(tt.ctx, anonOnly))
		})
	}
}
