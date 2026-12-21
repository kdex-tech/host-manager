package auth

import (
	"context"
	"fmt"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/sign"
)

// ContextKey is a custom type for context keys to avoid collisions.
type ContextKey string

const (
	// authContextKey is the key used to store the JWT claims in the context.
	authContextKey ContextKey = "auth"

	// PATBridgeClaim is the auth-context claim set ONLY by the proxy PAT
	// bridge (internal/host/proxy.go) when it authenticates a PASETO PAT
	// bound to the function's RFC 8707 resource, or any PAT on a function
	// declaring an apiKey* scheme (KDexFunctionHandler.mirrorsOAuth2), and
	// resolves the subject's role-derived entitlements. A PAT minted through
	// the authorization-code (oauth2) flow is semantically an oauth2
	// authentication, so callers carrying
	// this marker have their role-resolved entitlements mirrored into the
	// "oauth2" scheme bucket (in addition to "bearer") by
	// GetParsedEntitlements — letting them satisfy oauth2-only operation
	// requirements. This marker is intentionally distinct from
	// auth_method=="oauth2": an ordinary JWT-cookie user who logged in via
	// the oauth2 flow also carries auth_method=="oauth2" but must NOT have
	// their bearer entitlements satisfy oauth2 requirements. Only the PAT
	// bridge sets this claim. See kdex-tech/host-manager §4.
	PATBridgeClaim = "pat_bridge"
)

type AuthContext jwt.MapClaims

// GetAuthContext retrieves the claims from the context.
func GetAuthContext(ctx context.Context) (AuthContext, bool) {
	claims, ok := ctx.Value(authContextKey).(AuthContext)
	return claims, ok
}

// ClaimIssuedAt is the issue-time claim, which GetIssuedAt reads. A context
// built from an API token sets it to the token's iat, as a JWT-parsed claim
// carries it (seconds, float64), so a mint can tell a credential from before
// a subject revocation from one after it (#257).
const ClaimIssuedAt = "iat"

// ClaimSubjectKind is the claim recording the kind of the credential's
// subject (kdexv1alpha1.SubjectKind), set when the credential is issued and
// carried from then on. Only the host sets it: a mint, and a context built
// from a credential the host issued, from the kind that credential records
// (Exchanger.PATAuthContext from a PAT, TransferGet from a /-/transfer/
// link's record). No claim from outside sets it: it is reserved
// (sign.ReservedClaims), so it is stripped from an upstream id_token and
// dropped from every claimMappings result. Exchanger.ContextSubjectKind reads it.
// See kdex-tech/host-manager#255.
const ClaimSubjectKind = sign.ClaimSubjectKind

// ClaimClientID is the RFC 9068 client_id claim (sign.ClaimClientID): the
// client the credential was issued to, mint-decided and reserved. See
// kdex-tech/host-manager#295.
const ClaimClientID = sign.ClaimClientID

// ClaimAuthMethod is how the credential was obtained (sign.ClaimAuthMethod):
// an AuthMethod, mint-decided and reserved.
const ClaimAuthMethod = sign.ClaimAuthMethod

// ClaimIDP is the identity provider a session's identity claims came from
// (sign.ClaimIDP): IDPOIDC for an OIDC login and its refreshes.
const ClaimIDP = sign.ClaimIDP

// ClaimScope is a host JWT's granted OAuth scope (sign.ClaimScope).
const ClaimScope = sign.ClaimScope

// ClaimScp is an API token's static scope (sign.ClaimScp), never an OAuth
// consent.
const ClaimScp = sign.ClaimScp

// ClaimAttenuated marks a context, and the FAT minted from it, whose
// credential is narrower than its subject (sign.ClaimAttenuated). Token
// exchange refuses a FAT carrying it (#332).
const ClaimAttenuated = sign.ClaimAttenuated

// SetAuthContext sets the auth context in the context.
func SetAuthContext(ctx context.Context, ac AuthContext) context.Context {
	return context.WithValue(ctx, authContextKey, ac)
}

// GetExpirationTime implements the Claims interface.
func (ac AuthContext) GetExpirationTime() (*jwt.NumericDate, error) {
	return jwt.MapClaims(ac).GetExpirationTime()
}

// GetNotBefore implements the Claims interface.
func (ac AuthContext) GetNotBefore() (*jwt.NumericDate, error) {
	return jwt.MapClaims(ac).GetNotBefore()
}

// GetIssuedAt implements the Claims interface.
func (ac AuthContext) GetIssuedAt() (*jwt.NumericDate, error) {
	return jwt.MapClaims(ac).GetIssuedAt()
}

// GetAudience implements the Claims interface.
func (ac AuthContext) GetAudience() (jwt.ClaimStrings, error) {
	return jwt.MapClaims(ac).GetAudience()
}

// GetIssuer implements the Claims interface.
func (ac AuthContext) GetIssuer() (string, error) {
	return jwt.MapClaims(ac).GetIssuer()
}

// GetSubject implements the Claims interface.
func (ac AuthContext) GetSubject() (string, error) {
	return jwt.MapClaims(ac).GetSubject()
}

func (ac AuthContext) GetEntitlements() ([]string, error) {
	return ac.parseToStringArray("entitlements")
}

// IsPATBridge reports whether this auth context was produced by the proxy
// PAT bridge. See PATBridgeClaim.
func (ac AuthContext) IsPATBridge() bool {
	b, _ := ac[PATBridgeClaim].(bool)
	return b
}

// IsCapability reports whether this context's credential is a bearer
// capability (CapUsesClaim): bounded-use, its attenuated entitlements its
// whole authority. The one reading of the claim; IsAttenuated covers it.
func (ac AuthContext) IsCapability() bool {
	capability, _ := ac[CapUsesClaim].(bool)
	return capability
}

// IsAttenuated reports whether this context's credential is narrower than
// its subject: a bearer capability (IsCapability), or a context the host
// marked (MarkAttenuated). The proxy marks the FAT it mints for such a
// context, and token exchange refuses that FAT (#332).
func (ac AuthContext) IsAttenuated() bool {
	marked, _ := ac[ClaimAttenuated].(bool)
	return ac.IsCapability() || marked
}

// MarkAttenuated marks ac attenuated (ClaimAttenuated). Only the host calls
// it, where it builds a context from a credential it knows to be narrower
// than its subject. Every site that marks one (#332):
//   - refreshSessionGrants (session_grants.go): a host JWT whose scope
//     withholds a grant family (roles or entitlements); the only place a
//     JWT's scope becomes the marker;
//   - KDexFunctionHandler.bridgePAT (host/proxy.go): an API token bound to
//     a function's resource (RFC 8707), not the host;
//   - the proxy's FAT mint (host/proxy.go): a capability (IsCapability)
//     caller, whose FAT carries the marker in place of kdx_cap;
//   - the /-/transfer/ link handler (host/transfer.go): a transfer link's
//     context.
//
// A new attenuated credential must be marked here too, or the FAT minted
// for it is exchangeable for the subject's full grants.
func (ac AuthContext) MarkAttenuated() {
	ac[ClaimAttenuated] = true
}

// ClientCredentialsSubject returns the subject of a client_credentials token,
// whose subject is the client itself. ok is false for every other kind of
// token.
func (ac AuthContext) ClientCredentialsSubject() (string, bool) {
	if grantType, _ := ac["grant_type"].(string); grantType != GRANT_TYPE_CLIENT_CREDENTIALS {
		return "", false
	}
	sub, _ := ac["sub"].(string)
	return sub, sub != ""
}

func (ac AuthContext) GetAuthMethod() (AuthMethod, error) {
	authMethod, ok := ac[ClaimAuthMethod].(string)
	if !ok {
		return "", fmt.Errorf("auth_method is not a string")
	}
	return AuthMethod(authMethod), nil
}

func (ac AuthContext) GetRoles() ([]string, error) {
	return ac.parseToStringArray("roles")
}

func (ac AuthContext) GetScopes() ([]string, error) {
	key := ClaimScope
	var cs []string
	switch v := ac[key].(type) {
	case string:
		for s := range strings.SplitSeq(v, " ") {
			cs = append(cs, strings.TrimSpace(s))
		}
	case []string:
		for _, s := range v {
			cs = append(cs, strings.TrimSpace(s))
		}
	case []any:
		for _, a := range v {
			vs, ok := a.(string)
			if !ok {
				return nil, fmt.Errorf("%s is invalid", key)
			}
			cs = append(cs, strings.TrimSpace(vs))
		}
	}

	return cs, nil
}

// parseToStringArray tries to parse a key in the map claims type as a
// []string type, which can either be a string, an array of string, or a
// space-separated string.
func (ac AuthContext) parseToStringArray(key string) ([]string, error) {
	var cs []string
	switch v := ac[key].(type) {
	case string:
		cs = append(cs, strings.TrimSpace(v))
	case []string:
		for _, s := range v {
			cs = append(cs, strings.TrimSpace(s))
		}
	case []any:
		for _, a := range v {
			vs, ok := a.(string)
			if !ok {
				return nil, fmt.Errorf("%s is invalid", key)
			}
			cs = append(cs, strings.TrimSpace(vs))
		}
	}

	return cs, nil
}

type authSourceKeyType struct{}

var authSourceKey authSourceKeyType

// AuthSourceHeader is the credential source withAuthSource records for an
// Authorization bearer token; COOKIE is the session cookie's.
const AuthSourceHeader = "header"

// withAuthSource records where the request's credential came from: COOKIE
// for the browser session cookie, AuthSourceHeader for an Authorization
// bearer token.
// Codes for dynamically registered clients are only issued to a browser
// session, so the authorization endpoint needs to know which it has.
func withAuthSource(ctx context.Context, source string) context.Context {
	return context.WithValue(ctx, authSourceKey, source)
}

// AuthSourceFromContext reports the credential source recorded by the
// authentication middleware, or "" when none was.
func AuthSourceFromContext(ctx context.Context) string {
	s, _ := ctx.Value(authSourceKey).(string)
	return s
}
