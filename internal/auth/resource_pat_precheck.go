package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// isResourcePATGrant reports whether a token request is answered with a
// resource PAT (writeResourcePATResponse): an authorization_code or
// refresh_token grant naming an oauth2-protected resource.
func (o *OAuth2) isResourcePATGrant(grantType, resource string) bool {
	if grantType != GRANT_TYPE_AUTHORIZATION_CODE && grantType != GRANT_TYPE_REFRESH_TOKEN {
		return false
	}
	return resource != "" && o.ResourceAudiences[resource]
}

// refuseResourcePATBeforeRedemption answers a resource-PAT request whose
// mint would be refused (apitoken.TokenManager.RefuseMint: the subject at
// its revocation cap, #261, or the key inside a fresh revocation's skew
// margin, #250) BEFORE the grant is redeemed. Redemption spends the grant:
// a refresh token is consumed (GetAndDelete) and a code is single-use, so
// a refusal after it would leave the client with nothing to retry with.
//
// The subject is read without redeeming (peekGrantSubject). The check is
// advisory: the mint checks again, so a revocation that lands between the
// two is still refused there, after redemption, as before. A grant whose
// subject cannot be read here, and a store error, fall through to the
// redemption and the mint, which decide as they did before.
//
// It reports the subject and true when it wrote the refusal; the error is
// for the audit log only.
func (o *OAuth2) refuseResourcePATBeforeRedemption(w http.ResponseWriter, r *http.Request, grantType, resource, clientID string) (string, bool, error) {
	e := o.AuthExchanger
	if !o.isResourcePATGrant(grantType, resource) || e == nil || e.config.TokenManager == nil {
		return "", false, nil
	}
	ctx := r.Context()
	credential := r.FormValue("refresh_token")
	if grantType == GRANT_TYPE_AUTHORIZATION_CODE {
		credential = r.FormValue("code")
	}
	sub := e.peekGrantSubject(ctx, grantType, credential, clientID)
	if sub == "" {
		return "", false, nil
	}
	err := e.config.TokenManager.RefuseMint(ctx, resource, sub, ResourcePATAction)
	if !writeResourcePATRefusal(w, err) {
		return "", false, nil
	}
	return sub, true, fmt.Errorf("refused the resource PAT before redeeming the grant: %w", err)
}

// peekGrantSubject reads the subject of the authorization code or refresh
// token a token request presents, WITHOUT redeeming it: a code is opened
// (it is a sealed JWE, and only its jti in authCodeCache marks it spent);
// a refresh record is read with Get, not GetAndDelete. It is "" for a grant
// that cannot be read, has expired, or was not issued to clientID, so the
// refusal says nothing about a subject whose grant the caller does not
// hold; the redemption then refuses that grant itself.
func (e *Exchanger) peekGrantSubject(ctx context.Context, grantType, credential, clientID string) string {
	if credential == "" {
		return ""
	}
	now := time.Now().Unix()
	switch grantType {
	case GRANT_TYPE_AUTHORIZATION_CODE:
		decrypted, err := e.open(sealPurposeAuthCode, credential)
		if err != nil {
			return ""
		}
		var claims AuthorizationCodeClaims
		if json.Unmarshal(decrypted, &claims) != nil || claims.ClientID != clientID || now > claims.Exp {
			return ""
		}
		return claims.Subject
	case GRANT_TYPE_REFRESH_TOKEN:
		if !e.IsRefreshTokenEnabled() {
			return ""
		}
		raw, found, _, err := e.refreshTokenCache.Get(ctx, credential)
		if err != nil || !found {
			return ""
		}
		var claims RefreshTokenClaims
		if json.Unmarshal([]byte(raw), &claims) != nil || claims.ClientID != clientID || now > claims.ExpiresAt {
			return ""
		}
		return claims.Subject
	}
	return ""
}
