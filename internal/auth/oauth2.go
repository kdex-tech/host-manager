package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	kdexhttp "github.com/kdex-tech/host-manager/internal/http"
	"github.com/kdex-tech/host-manager/internal/sign"
	"golang.org/x/oauth2"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// tokenTypeBearer is the RFC 6749 5.1 `token_type` value every grant this
// endpoint serves returns. Factored to a constant because handleTokenExchange
// pushed the literal's occurrence count past goconst's threshold.
const tokenTypeBearer = "Bearer"

// expiresInSeconds is a token response's expires_in for ts: the lifetime its
// mint reported (a function-audience token's, #332), else the host's
// TokenTTL, which every other standard JWT is signed for.
func expiresInSeconds(e *Exchanger, ts TokenSet) int {
	if ts.ExpiresIn > 0 {
		return int(ts.ExpiresIn.Seconds())
	}
	return int(e.GetTokenTTL().Seconds())
}

type OAuth2 struct {
	AuthConfig    *Config
	AuthExchanger *Exchanger
	// ResourceAudiences is the set of oauth2-protected resource identifiers
	// for this host (both the basePath and the full resource URI forms, per
	// RFC 8707). When a token request carries a `resource` value present in
	// this set, the authorization_code grant mints an audience-bound PASETO
	// PAT as the access_token instead of the standard JWT.
	ResourceAudiences map[string]bool
	// ExchangeTargets maps a token-exchange or client_credentials `resource`
	// value (basePath or issuer+basePath) to the target function: its
	// audience, mapper, and the predicate that applies its function grant
	// (ExchangeTarget). Snapshot handed in by the host, same pattern as
	// ResourceAudiences. It holds spec.Internal functions, marked Internal:
	// an RFC 8693 exchange ignores them (#332), and client_credentials
	// reaches them, as each confidential client's AllowedResources already
	// bounds what it may name.
	ExchangeTargets map[string]ExchangeTarget
	// AccessTokenTTL is the lifetime applied to a minted resource PAT.
	AccessTokenTTL time.Duration
	// RenderConsent renders the consent page for a dynamically registered
	// client. nil means RenderBuiltinConsent. The host may set its own
	// (stage 2: the Consent utility page); its CSP must allow no script but
	// ConsentScriptHash().
	RenderConsent func(http.ResponseWriter, *http.Request, ConsentView)
	// ConsentOriginAllowed decides whether a consent POST provably came from
	// this host's own page. nil refuses every POST (fail closed).
	ConsentOriginAllowed func(*http.Request) bool
}

// AuthorizeHandler serves /-/oauth/authorize. It is one linear sequence of
// checks whose ORDER is the security property (session source, then consent
// for prompt=none, then login_hint, then the consent page, then the code), so
// it is kept in one function rather than split to satisfy gocyclo.
//
//nolint:gocyclo
func (o *OAuth2) AuthorizeHandler(w http.ResponseWriter, r *http.Request) {
	var clientId, code, codeChallenge, codeChallengeMethod, redirectURI, resource, responseType, scope, state, subject string
	var callbackURL *url.URL
	var err error

	log := logf.FromContext(r.Context())

	defer func() {
		// Intentionally omitted from the log: code, code_challenge, state, and the
		// callback URL itself. The callback URL is built (below) by appending the
		// freshly issued `code` and the `state` to redirect_uri as query params, so
		// logging it re-leaks exactly the live authorization code and CSRF token this
		// handler must never echo (#11). redirect_uri already carries the structural
		// destination; log only whether a code/state was produced.
		log.V(1).Info(
			"OAuth2 authorization",
			"client_id", clientId,
			"code_challenge_method", codeChallengeMethod,
			"code_issued", code != "",
			"error", err,
			"redirect_uri", redirectURI,
			"response_type", responseType,
			"scope", scope,
			"state_present", state != "",
			"subject", subject)
	}()

	// 1. Validate parameters
	clientId = r.URL.Query().Get("client_id")
	codeChallenge = r.URL.Query().Get("code_challenge")
	codeChallengeMethod = r.URL.Query().Get("code_challenge_method")
	redirectURI = r.URL.Query().Get("redirect_uri")
	resource = r.URL.Query().Get("resource")
	responseType = r.URL.Query().Get("response_type")
	scope = r.URL.Query().Get("scope")
	state = r.URL.Query().Get("state")

	if clientId == "" {
		err = fmt.Errorf("missing client_id")
		http.Error(w, "Missing client_id", http.StatusBadRequest)
		return
	}

	if responseType != "code" {
		err = fmt.Errorf("unsupported response_type")
		http.Error(w, "Unsupported response_type", http.StatusBadRequest)
		return
	}

	authClient, ok, lerr := o.AuthExchanger.LookupClient(r.Context(), clientId)
	if lerr != nil {
		// The store, not the request, is at fault: a 400 here would tell a
		// legitimate client its registration is gone.
		err = fmt.Errorf("client lookup failed: %w", lerr)
		w.Header().Set("Retry-After", "5")
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return
	}
	if !ok {
		err = fmt.Errorf("invalid client_id")
		http.Error(w, "Invalid client_id", http.StatusBadRequest)
		return
	}

	if len(authClient.AllowedGrantTypes) > 0 && !slices.Contains(authClient.AllowedGrantTypes, GRANT_TYPE_AUTHORIZATION_CODE) {
		err = fmt.Errorf("grant_type authorization_code not allowed for this client")
		http.Error(w, "Unauthorized grant type", http.StatusUnauthorized)
		return
	}

	if len(authClient.AllowedScopes) > 0 && scope != "" {
		requestedScopes := strings.SplitSeq(scope, " ")
		for s := range requestedScopes {
			if s != "" && !slices.Contains(authClient.AllowedScopes, s) {
				err = fmt.Errorf("scope %s not allowed for this client", s)
				http.Error(w, "Unauthorized scope", http.StatusUnauthorized)
				return
			}
		}
	}

	if authClient.RequirePKCE && codeChallenge == "" {
		err = fmt.Errorf("PKCE is required for this client")
		http.Error(w, "PKCE required: missing code_challenge", http.StatusBadRequest)
		return
	}

	// When PKCE is in use, force S256. Pre-#96 the authorize handler
	// passed code_challenge_method through verbatim and the token
	// endpoint accepted `plain`/empty as a literal string compare —
	// allowing an attacker to downgrade their own flow to plain and
	// redeem an intercepted code with any matching verifier. RFC 7636
	// §4.2 has considered plain unsafe since 2015.
	if codeChallenge != "" && codeChallengeMethod != PKCE_METHOD_S256 {
		err = fmt.Errorf("unsupported code_challenge_method: only S256 is accepted")
		http.Error(w, "Unsupported code_challenge_method: only S256 is accepted", http.StatusBadRequest)
		return
	}

	if !slices.Contains(authClient.RedirectURIs, redirectURI) {
		err = fmt.Errorf("invalid redirect_uri")
		http.Error(w, "Invalid redirect_uri", http.StatusBadRequest)
		return
	}

	// 2. Parse redirect_uri
	callbackURL, err = url.Parse(redirectURI)
	if err != nil {
		err = fmt.Errorf("invalid redirect_uri")
		http.Error(w, "Invalid redirect_uri", http.StatusBadRequest)
		return
	}

	// 3. Check Authentication, honouring prompt and login_hint (OIDC Core
	// §3.1.2.1) so a client can ask WHICH account rather than taking whatever
	// session the browser holds. See kdex-tech/host-manager#233.
	prompt := strings.Fields(r.URL.Query().Get("prompt"))
	loginHint := r.URL.Query().Get("login_hint")
	if slices.Contains(prompt, "none") && len(prompt) > 1 {
		err = fmt.Errorf("prompt=none combined with other values")
		redirectAuthorizeError(w, r, callbackURL, state, "invalid_request")
		return
	}

	ctx := r.Context()
	authCtx, ok := GetAuthContext(ctx)
	// Codes for dynamically registered clients go only to a browser session.
	// A bearer token at authorize (a script holding some token for the user),
	// or a token minted for an OAuth client or as a capability, is treated as
	// signed out, so "the user allowed it" cannot be automated. See
	// isBrowserSession.
	if ok && authClient.RequireConsent && !isBrowserSession(ctx, authCtx) {
		ok = false
	}
	if !ok {
		if slices.Contains(prompt, "none") {
			err = fmt.Errorf("prompt=none without a session")
			redirectAuthorizeError(w, r, callbackURL, state, "login_required")
			return
		}
		http.Redirect(w, r, authorizeLoginURL(r, prompt, loginHint), http.StatusSeeOther)
		return
	}

	// We need the Subject -- and it must NAME somebody. An authorization code
	// is redeemable for a full JWT plus a rotating refresh token, so a code
	// carrying `Subject: ""` would launder a credential that names nobody into
	// a durable session that no gate can evaluate and no audit trail can
	// attribute. Gating on the PRESENCE of an auth context is not enough:
	// jwt.MapClaims.GetSubject reports a MISSING `sub` as ("", nil), so the
	// `err != nil` test alone never fired for the shape it was written for.
	//
	// 500, not a redirect and not a 4xx: a session that reached this handler
	// was already accepted by the middleware, so an empty subject here is a
	// server-side fault -- an operator misconfiguration -- and no action the
	// caller can take will change it. Same ruling, same framing, as the mint
	// and validation refusals (sign.ErrSubjectlessCredential).
	//
	// DEFENCE IN DEPTH: WithAuthentication now refuses to inject a
	// subject-less context at all, so this should be unreachable. It stays
	// because this handler is the doorway to a durable credential and must not
	// depend on an upstream invariant for a property it can assert itself.
	subject, err = authCtx.GetSubject()
	if err != nil || subject == "" {
		log.Error(sign.ErrSubjectlessCredential,
			"refusing to issue an authorization code for a session that names nobody; "+
				sign.SubjectlessRemedy,
			"client_id", clientId)
		err = fmt.Errorf("%w: authorization code", sign.ErrSubjectlessCredential)
		http.Error(w, "Invalid session", http.StatusInternalServerError)
		return
	}

	areq := parseAuthorizeRequest(r.URL.Query())
	covered := true
	if authClient.RequireConsent {
		covered = o.consentCovers(ctx, subject, areq)
		// Decided before login_hint is looked at, with one answer whatever
		// the hint, so an unconsented client cannot use prompt=none +
		// login_hint to learn who is signed in.
		if !covered && slices.Contains(prompt, "none") {
			err = fmt.Errorf("prompt=none without consent")
			redirectAuthorizeError(w, r, callbackURL, state, "consent_required")
			return
		}
	}

	if slices.Contains(prompt, "login") || slices.Contains(prompt, "select_account") ||
		(loginHint != "" && !sessionMatchesHint(authCtx, loginHint)) {
		if slices.Contains(prompt, "none") {
			// prompt=none must never show UI: the session is for another
			// account than the client asked for, so say so instead.
			err = fmt.Errorf("prompt=none with a session for another account than login_hint")
			redirectAuthorizeError(w, r, callbackURL, state, "login_required")
			return
		}
		http.Redirect(w, r, authorizeLoginURL(r, prompt, loginHint), http.StatusSeeOther)
		return
	}

	// A session from before the subject's revocation must not open a new
	// lineage: the code it would issue redeems to fresh credentials that
	// pass every later cutoff check (kdex-tech/host-manager#257). It is
	// treated as signed out, after the prompt and hint handling above, so
	// a re-login recovers: prompt=none gets login_required, anything else
	// a forced login (a plain one would see the still-valid cookie and
	// come straight back).
	if revoked, rerr := o.AuthExchanger.config.CredentialPredatesRevocation(ctx, authCtx); rerr != nil {
		log.Error(rerr, "could not check the subject's revocation", "client_id", clientId)
		err = fmt.Errorf("authorize: subject revocation check failed")
		http.Error(w, "Service Unavailable", http.StatusServiceUnavailable)
		return
	} else if revoked {
		log.V(1).Info("authorize: the subject was revoked after this session authenticated; signing in again", "client_id", clientId)
		err = fmt.Errorf("authorize: session predates the subject's revocation")
		if slices.Contains(prompt, "none") {
			redirectAuthorizeError(w, r, callbackURL, state, "login_required")
			return
		}
		http.Redirect(w, r, authorizeLoginURL(r, append(slices.Clone(prompt), "login"), loginHint), http.StatusSeeOther)
		return
	}

	if authClient.RequireConsent && (!covered || slices.Contains(prompt, "consent")) {
		account, _ := authCtx["email"].(string)
		if account == "" {
			account = subject
		}
		o.renderConsent(w, r, authClient, subject, account, areq)
		return
	}

	// 4. Generate Authorization Code
	//
	// IDPClaims carries the session's identity claims (email/email_verified,
	// the profile family and the role-binding claim) so the code-redemption
	// mint can resolve the RoleBindingClaim binding key without a fresh IdP
	// round-trip -- mirroring what the refresh path replays. It is narrowed
	// HERE, by the same authCodeIdentityClaims redemption applies, so the code
	// never stores the session's roles, entitlements or ClaimMappings output;
	// redemption narrows again for codes issued before this. authCtx is
	// `AuthContext` (defined as `type AuthContext jwt.MapClaims`, context.go),
	// which has no Claims() accessor, so it is converted to jwt.MapClaims
	// directly. See kdex-tech/host-manager#189 and #311.
	claims := AuthorizationCodeClaims{
		AuthMethod:          AuthMethodOAuth2,
		ClientID:            clientId,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		IDPClaims:           o.AuthExchanger.authCodeIdentityClaims(jwt.MapClaims(authCtx)),
		RedirectURI:         redirectURI,
		Resource:            resource,
		Scope:               scope,
		Subject:             subject,
	}
	if iat, ierr := authCtx.GetIssuedAt(); ierr == nil && iat != nil {
		claims.AuthenticatedAt = iat.Unix()
	}

	code, err = o.AuthExchanger.CreateAuthorizationCode(r.Context(), claims)
	if err != nil {
		err = fmt.Errorf("failed to create auth code")
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	q := callbackURL.Query()
	q.Set("code", code)
	if state != "" {
		q.Set("state", state)
	}
	callbackURL.RawQuery = q.Encode()

	http.Redirect(w, r, callbackURL.String(), http.StatusFound)
}

// authorizeLoginURL sends an authorize request to the login page. login_hint
// and the login/select_account prompt values go on to the login (and from
// there to the provider) and are removed from the return URL, so coming back
// to authorize issues a code instead of looping -- even when the user picks
// another account at the provider than the hint named; the client decides
// what to do with that. consent is kept on the return URL (and never sent
// upstream) so a `prompt=login consent` request still shows the consent page
// after login.
func authorizeLoginURL(r *http.Request, prompt []string, loginHint string) string {
	ret := *r.URL
	q := withoutPrompt(r.URL.Query(), "login", "select_account", "none")
	q.Del("login_hint")
	ret.RawQuery = q.Encode()

	v := url.Values{"return": {ret.String()}}
	// Only what the provider can act on goes upstream; consent is ours.
	if upstream := slices.DeleteFunc(slices.Clone(prompt), func(p string) bool {
		return p != "login" && p != "select_account"
	}); len(upstream) > 0 {
		v.Set("prompt", strings.Join(upstream, " "))
	}
	if loginHint != "" {
		v.Set("login_hint", loginHint)
	}
	return "/-/login?" + v.Encode()
}

// sessionMatchesHint reports whether a login_hint names the session's account,
// by email (case-insensitively) or by subject. A local account may carry no
// email, so the subject is the only name it has.
func sessionMatchesHint(authCtx AuthContext, loginHint string) bool {
	if email, _ := authCtx["email"].(string); email != "" && strings.EqualFold(email, loginHint) {
		return true
	}
	sub, _ := authCtx["sub"].(string)
	return sub != "" && sub == loginHint
}

// redirectAuthorizeError returns an authorization error to the client's
// (already validated) redirect_uri, RFC 6749 §4.1.2.1.
func redirectAuthorizeError(w http.ResponseWriter, r *http.Request, callbackURL *url.URL, state, code string) {
	u := *callbackURL
	q := u.Query()
	q.Set("error", code)
	if state != "" {
		q.Set("state", state)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (o *OAuth2) OAuthGet(w http.ResponseWriter, r *http.Request) {
	log := logf.FromContext(r.Context())

	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")

	if code == "" {
		http.Error(w, "No code in request", http.StatusBadRequest)
		return
	}

	// Tie the code to a login THIS browser started before it is exchanged.
	// Without this anyone holding a code from their own provider login could
	// sign a victim's browser in as themselves. See
	// kdex-tech/host-manager#234.
	login, err := o.consumeLoginState(w, r, state)
	if err != nil {
		log.V(1).Info("refusing an OIDC callback not bound to this browser", "cause", err.Error())
		http.Error(w, "Login was not started from this browser; please sign in again", http.StatusBadRequest)
		return
	}

	// Exchange code for ID Token
	oidcTokens, err := o.AuthExchanger.ExchangeCode(r.Context(), code, oauth2.VerifierOption(login.Verifier))
	if err != nil {
		log.Error(err, "failed to exchange oauth code")
		http.Error(w, "Failed to exchange token", http.StatusUnauthorized)
		return
	}

	if err := o.AuthExchanger.CheckIDTokenNonce(r.Context(), oidcTokens.RawIDToken, login.Nonce); err != nil {
		log.V(1).Info("refusing an OIDC callback whose id_token belongs to another login", "cause", err.Error())
		http.Error(w, "Login was not started from this browser; please sign in again", http.StatusBadRequest)
		return
	}

	// Exchange ID Token for Local Token
	ts, err := o.AuthExchanger.ExchangeToken(r.Context(), oidcTokens)
	if err != nil {
		log.Error(err, "failed to exchange for local token")
		http.Error(w, "Failed to exchange for local token", http.StatusUnauthorized)
		return
	}

	store := o.AuthConfig.OIDC.IDTokenStore

	if err := store.Set(w, r, oidcTokens.RawIDToken); err != nil {
		log.Error(err, "failed to store session hint")
		http.Error(w, "Failed to store session hint", http.StatusInternalServerError)
		return
	}

	// Set the session cookie and, when there is a refresh token, the refresh
	// cookie: both AutoExtendSession branches (internal/auth/middleware.go)
	// find the session by it, so without it an OIDC session hard-expires at
	// jwt.tokenTTL however long refreshTokenTTL / maxSessionAge are (#189).
	// A session too large for a cookie is a server error, never a redirect
	// the browser would loop on with no cookie (#313); SetSessionCookies
	// logs it.
	if err := SetSessionCookies(r.Context(), w, o.AuthConfig.CookieName, ts.AccessToken, ts.RefreshToken, kdexhttp.IsSecure(r)); err != nil {
		WriteSessionCookieError(w)
		return
	}

	// The return path was sanitized when the login started and has ridden in
	// the encrypted cookie since; state itself is now an opaque nonce.
	http.Redirect(w, r, login.Return, http.StatusSeeOther)
}

// clientCredentialsGrant handles the client_credentials case: it rejects public
// clients, and when a `resource` is requested, gates it against the client's
// AllowedResources and the host's ExchangeTargets (internal functions
// included) before minting a
// resource-audience token (else host-audience). It writes the OAuth error and
// returns handled=true when it has already responded.
func (o *OAuth2) clientCredentialsGrant(w http.ResponseWriter, r *http.Request, client AuthClient, clientId, clientSecret, scope, resource string) (ts TokenSet, handled bool, err error) {
	if client.Public {
		err = fmt.Errorf("client_credentials grant_type is not supported for public clients")
		writeOAuthError(w, http.StatusBadRequest, errCodeUnauthorizedClient, "client_credentials is not supported for public clients")
		return ts, true, err
	}
	if resource != "" {
		target, isTarget := o.ExchangeTargets[resource]
		if !isTarget || !slices.Contains(client.AllowedResources, resource) {
			err = fmt.Errorf("resource %q not permitted for client %q", resource, clientId)
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidTarget, resourceNotPermittedDescription)
			return ts, true, err
		}
		ts, err = o.AuthExchanger.LoginClientResource(r.Context(), clientId, clientSecret, scope, target)
		if errors.Is(err, ErrTargetNotPermitted) {
			// The allowlist refusal's status and body above, so the
			// response does not tell a function the client lacks the
			// grant for from one it may not name (#332). The timing
			// differs: this refusal ran a grant resolve. The log text
			// is the allowlist refusal's too.
			err = fmt.Errorf("resource %q not permitted for client %q", resource, clientId)
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidTarget, resourceNotPermittedDescription)
			return ts, true, err
		}
		return ts, false, err
	}
	ts, err = o.AuthExchanger.LoginClient(r.Context(), clientId, clientSecret, scope)
	return ts, false, err
}

// refuseScopeNotAllowed answers 400 invalid_scope, and returns the error
// for the audit log, when scope names a scope client's AllowedScopes (when
// it has any) does not hold.
func refuseScopeNotAllowed(w http.ResponseWriter, client AuthClient, scope string) error {
	if len(client.AllowedScopes) == 0 || scope == "" {
		return nil
	}
	for s := range strings.SplitSeq(scope, " ") {
		if s != "" && !slices.Contains(client.AllowedScopes, s) {
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidScope, "requested scope is not allowed for this client")
			return fmt.Errorf("scope %s not allowed for this client", s)
		}
	}
	return nil
}

func (o *OAuth2) OAuth2TokenHandler(w http.ResponseWriter, r *http.Request) {
	var clientId, clientSecret, code, codeVerifier, grantType, password, redirectURI, resource, scope, username string
	// clientSource is the Secret that supplied the client (namespace/name) for
	// a statically configured one; empty for DCR clients and for a client id
	// that was never found. It is metadata, never a value from the Secret.
	var clientSource string
	var ts TokenSet
	var err error

	log := logf.FromContext(r.Context())
	defer func() {
		// Intentionally omitted from the log: client_secret, code, code_verifier,
		// id_token, password. These are secrets or live credentials and must never
		// appear in logs (#11). Log only structural metadata.
		// client_source names the Secret the credential was checked against.
		// Without it "invalid client_secret" cannot be told apart from a
		// shadowed key or from another Secret owning this client id — the two
		// ways a correct rotation still fails. See kdex-tech/host-manager#297.
		log.V(1).Info(
			"OAuth2 token exchange",
			"client_id", clientId,
			"client_source", clientSource,
			"client_secret_present", clientSecret != "",
			"code_verifier_present", codeVerifier != "",
			"error", err,
			"grant_type", grantType,
			"id_token_issued", ts.IDToken != "",
			"password_present", password != "",
			"redirect_uri", redirectURI,
			"resource", resource,
			"scope", scope,
			"subject", ts.Subject,
			"username", username)
	}()

	if r.Method != http.MethodPost {
		err = fmt.Errorf("method not allowed")
		writeOAuthError(w, http.StatusMethodNotAllowed, errCodeInvalidRequest, "the token endpoint requires POST")
		return
	}

	if err = r.ParseForm(); err != nil {
		err = fmt.Errorf("failed to parse form: %w", err)
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "malformed request body")
		return
	}

	// The RFC 8693 token-exchange grant is CLIENTLESS: the subject_token (a
	// host-issued FAT) is the authentication, not a client_id/client_secret.
	// This branch therefore runs BEFORE the client-authentication block below
	// so no client is required.
	grantType = r.FormValue("grant_type")
	if grantType == GRANT_TYPE_TOKEN_EXCHANGE {
		// Logged by the line above, as every other grant is: its
		// resource, the verified subject and why it was refused (#332).
		resource = r.FormValue("resource")
		ts.Subject, err = o.handleTokenExchange(w, r)
		return
	}

	// client_id and client_secret may arrive through basic auth
	var usedBasicAuth bool
	clientId, clientSecret, usedBasicAuth = r.BasicAuth()

	/*
		grant_type          |Client Type |Required Parameters                                |Optional Parameters
		====================|============|===================================================|===================
		authorization_code  |Private     |code, redirect_uri, client_id, client_secret       |state
							|Public      |code, redirect_uri, client_id, code_verifier       |state
		client_credentials  |Private     |client_id, client_secret                           |scope
		password            |Private     |username, password, client_id, client_secret       |scope
							|Public      |username, password, client_id                      |scope
		refresh_token       |Private     |refresh_token, client_id, client_secret            |scope
							|Public      |refresh_token, client_id                           |scope
	*/

	if clientId == "" {
		clientId = r.FormValue("client_id")
	}

	client, ok, lerr := o.AuthExchanger.LookupClient(r.Context(), clientId)
	if lerr != nil {
		err = fmt.Errorf("client lookup failed: %w", lerr)
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, "client lookup failed")
		return
	}
	if !ok {
		err = fmt.Errorf("invalid client_id")
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidClient, "unknown client_id")
		return
	}
	clientSource = client.Source

	if !client.Public {
		if clientSecret == "" {
			clientSecret = r.FormValue("client_secret")
		}
		if clientSecret != client.ClientSecret {
			err = fmt.Errorf("invalid client_secret")
			if usedBasicAuth {
				// 5.2: 401 applies only when client authentication was
				// attempted via the Authorization header, and then obliges
				// a WWW-Authenticate challenge.
				// PreserveHeader, not Header().Set: this handler runs inside
				// the mux that internal/host's unwrap layer wraps, and that
				// layer wipes the header map before re-rendering a >= 400 for
				// an HTML-accepting caller. A challenge RFC 6749 5.2 makes
				// mandatory has to be recorded as host-authored to survive it.
				PreserveHeader(w, "WWW-Authenticate", `Basic realm="token"`)
				writeOAuthError(w, http.StatusUnauthorized, errCodeInvalidClient, "client authentication failed")
			} else {
				// Public PKCE clients send no Authorization header, so 5.2
				// permits 400 — and we would have no meaningful challenge to
				// put in WWW-Authenticate anyway. This is the path every
				// current client takes.
				writeOAuthError(w, http.StatusBadRequest, errCodeInvalidClient, "client authentication failed")
			}
			return
		}
	}

	codeVerifier = r.FormValue("code_verifier")
	scope = r.FormValue("scope")
	resource = r.FormValue("resource")

	if len(client.AllowedGrantTypes) > 0 && !slices.Contains(client.AllowedGrantTypes, grantType) {
		err = fmt.Errorf("grant_type %s not allowed for this client", grantType)
		writeOAuthError(w, http.StatusBadRequest, errCodeUnauthorizedClient, "this client is not authorized for that grant_type")
		return
	}

	if err = refuseScopeNotAllowed(w, client, scope); err != nil {
		return
	}

	// A resource-PAT mint that would be refused is refused here, before the
	// switch below redeems (spends) the code or refresh token (#261, #250).
	if sub, handled, herr := o.refuseResourcePATBeforeRedemption(w, r, grantType, resource, clientId); handled {
		ts.Subject, err = sub, herr
		return
	}

	switch grantType {
	case GRANT_TYPE_AUTHORIZATION_CODE:
		code = r.FormValue("code")
		if code == "" {
			err = fmt.Errorf("code is required")
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "code is required")
			return
		}
		redirectURI = r.FormValue("redirect_uri")
		if redirectURI == "" {
			err = fmt.Errorf("redirect_uri is required")
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "redirect_uri is required")
			return
		}
		ts, err = o.AuthExchanger.RedeemAuthorizationCode(r.Context(), code, clientId, redirectURI, codeVerifier)
	case GRANT_TYPE_CLIENT_CREDENTIALS:
		var handled bool
		ts, handled, err = o.clientCredentialsGrant(w, r, client, clientId, clientSecret, scope, resource)
		if handled {
			return
		}
	case "password":
		username = r.FormValue("username")
		password = r.FormValue("password")
		ts, err = o.AuthExchanger.LoginLocal(r.Context(), username, password, scope, clientId, AuthMethodOAuth2)
	case GRANT_TYPE_REFRESH_TOKEN:
		tokenID := r.FormValue("refresh_token")
		if tokenID == "" {
			err = fmt.Errorf("refresh_token is required")
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "refresh_token is required")
			return
		}
		ts, err = o.AuthExchanger.RedeemRefreshToken(r.Context(), tokenID, clientId)
	default:
		err = fmt.Errorf("unsupported grant_type")
		writeOAuthError(w, http.StatusBadRequest, errCodeUnsupportedGrantType, "unsupported grant_type")
		return
	}

	if err != nil {
		status, code, description := oauthErrorForRedemption(err)
		// Keep the full wrapped cause on `err` for the deferred log; only
		// the classified description reaches the client.
		err = fmt.Errorf("token request failed: %w", err)
		writeOAuthError(w, status, code, description)
		return
	}

	// The same ruling as /-/oauth/authorize, applied to every grant this
	// endpoint serves. All four arms above return a TokenSet whose Subject is
	// the identity the tokens were minted for, and `ts.Subject` is what
	// writeResourcePATResponse hands to MintResourcePAT -- so an empty one
	// would mint a PASETO PAT with `sub: ""`, a bearer credential naming
	// nobody that the function proxy would then bridge into an auth context.
	//
	// One check here rather than four in the arms: this is the single frame
	// every grant passes through with its subject decided, so no grant added
	// later can miss it. 500 server_error for the reason the authorize handler
	// gives -- a credential source that vouches without naming is a server
	// misconfiguration, not anything the client did wrong.
	if ts.Subject == "" {
		log.Error(sign.ErrSubjectlessCredential,
			"refusing to issue tokens for a grant that resolved no subject; "+sign.SubjectlessRemedy,
			"client_id", clientId, "grant_type", grantType)
		err = fmt.Errorf("%w: %s grant", sign.ErrSubjectlessCredential, grantType)
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, genericServerErrorDescription)
		return
	}

	// RFC 8707 resource-bound access token path. Handled returns true when the
	// grant/resource pair is oauth2-protected and the response has already been
	// written (success or error); fall through only for standard-JWT grants.
	if handled, herr := o.writeResourcePATResponse(r.Context(), w, grantType, resource, clientId, ts); handled {
		err = herr
		return
	}

	resp := TokenResponse{
		AccessToken:  ts.AccessToken,
		ExpiresIn:    expiresInSeconds(o.AuthExchanger, ts),
		IDToken:      ts.IDToken,
		RefreshToken: ts.RefreshToken,
		Scope:        ts.Scope,
		TokenType:    tokenTypeBearer,
	}

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if err = json.NewEncoder(w).Encode(resp); err != nil {
		err = fmt.Errorf("failed to encode token response: %w", err)
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, genericServerErrorDescription)
		return
	}
}

// writeResourcePATResponse mints an RFC 8707 resource-bound PASETO PAT for an
// oauth2-protected MCP resource and writes it as the token response. The PAT's
// aud is the resource URI; entitlements are intentionally NOT baked in — the
// function proxy re-resolves them from the subject's roles at request time.
//
// It applies to both the authorization_code grant and the refresh_token grant.
// The refresh_token case matters for long-lived MCP sessions: without it,
// refreshing silently downgrades the resource-scoped PAT to a host-audience
// JWT, which the function proxy's audience check then rejects.
//
// The boolean reports whether the response was handled here. false means the
// grant/resource pair is not resource-bound and the caller should fall through
// to the standard JWT response. When true, any returned error is for audit
// logging only — the HTTP response has already been written.
//
// clientID is the client the grant authenticated: the code's client for
// authorization_code, and for refresh_token the client RedeemRefreshToken
// has checked against the refresh record's. The PAT records it (#295).
func (o *OAuth2) writeResourcePATResponse(ctx context.Context, w http.ResponseWriter, grantType, resource, clientID string, ts TokenSet) (bool, error) {
	if !o.isResourcePATGrant(grantType, resource) {
		return false, nil
	}

	pat, ttl, err := o.AuthExchanger.MintResourcePAT(ctx, resource, ts.Subject, clientID, ts.Scope, o.AccessTokenTTL)
	if writeResourcePATRefusal(w, err) {
		return true, fmt.Errorf("failed to mint resource PAT: %w", err)
	}
	if err != nil {
		// This is the SAME token response MCP clients receive from the
		// standard-JWT path just below — the exact client class #168 was
		// filed about — so it gets the same RFC 6749 5.2 JSON shape, not
		// text/plain.
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, genericServerErrorDescription)
		return true, fmt.Errorf("failed to mint resource PAT: %w", err)
	}

	resp := TokenResponse{
		AccessToken:  pat,
		ExpiresIn:    int(ttl.Seconds()),
		RefreshToken: ts.RefreshToken,
		Scope:        ts.Scope,
		TokenType:    tokenTypeBearer,
	}
	w.Header().Set("Content-Type", "application/json")
	// RFC 6749 5.1 requires no-store on the token endpoint's success
	// response; this path bypasses the standard success path below and was
	// missing both headers entirely before #168 review.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if err = json.NewEncoder(w).Encode(resp); err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, genericServerErrorDescription)
		return true, fmt.Errorf("failed to encode token response: %w", err)
	}
	return true, nil
}

// writeResourcePATRefusal answers a resource-PAT mint that err refuses
// (apitoken.ClassifyRefusal), and reports whether it wrote: the subject at
// its revocation cap (429 revocation_limit, no Retry-After, #261), the key
// inside a fresh revocation's skew margin (503 revocation_settling with
// Retry-After, #250), or the revocation store past
// apitoken.RevocationStoreTimeout (503 revocation_store_timeout,
// Retry-After 1). Each reason is an extension code (RFC 6749 8.5), the same
// reason /-/apitokens/mint answers. Any other err, nil included, is left to
// the caller. Both the pre-redemption check
// (refuseResourcePATBeforeRedemption) and the mint answer through it.
func writeResourcePATRefusal(w http.ResponseWriter, err error) bool {
	refusal, ok := apitoken.ClassifyRefusal(err)
	if !ok {
		return false
	}
	if refusal.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(refusal.RetryAfter))
	}
	writeOAuthError(w, refusal.Status, refusal.Reason, resourcePATRefusalDescriptions[refusal.Reason])
	return true
}

// resourcePATRefusalDescriptions are the error_description of each
// writeResourcePATRefusal reason.
var resourcePATRefusalDescriptions = map[string]string{
	apitoken.ReasonRevocationLimit:        "the subject holds as many per-key API token revocations as this host keeps",
	apitoken.ReasonRevocationSettling:     "the API token's key was revoked moments ago; retry after Retry-After",
	apitoken.ReasonRevocationContended:    "the subject's API token revocations kept changing; retry after Retry-After",
	apitoken.ReasonRevocationStoreTimeout: "the API token revocation store did not answer in time; retry after Retry-After",
}

// TokenResponse represents the OAuth2 token response.
type TokenResponse struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int    `json:"expires_in"`
	IDToken     string `json:"id_token,omitempty"`
	// IssuedTokenType is RFC 8693 2.2.1's required field on a token-exchange
	// response, naming the type of the issued access_token. Empty (and thus
	// omitted) for every other grant this endpoint serves.
	IssuedTokenType string `json:"issued_token_type,omitempty"`
	RefreshToken    string `json:"refresh_token,omitempty"`
	Scope           string `json:"scope,omitempty"`
	TokenType       string `json:"token_type"`
}

// handleTokenExchange implements the RFC 8693 token-exchange grant. It is
// clientless: the subject_token (a host-issued FAT) is the authentication, so
// this path deliberately runs before OAuth2TokenHandler's client-auth block.
// It returns the subject_token's verified subject (empty when the token did
// not verify) and why the exchange was refused, for the token endpoint's
// log line; the response is already written.
//
// The subject_token is checked before the resource is looked up, so a
// caller without a valid one gets the same status and body whatever it
// names, and cannot probe which functions exist (#332). Past that, an
// unknown resource, one whose grant the subject lacks, and one whose
// tokenExchange.from does not admit the calling function (#334) get the
// same status and body too. The timing is not the same: a refused grant
// check costs a grant resolve that the others do not.
func (o *OAuth2) handleTokenExchange(w http.ResponseWriter, r *http.Request) (string, error) {
	subjectToken := r.FormValue("subject_token")
	subjectTokenType := r.FormValue("subject_token_type")
	resource := r.FormValue("resource")

	if subjectToken == "" || resource == "" {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "subject_token and resource are required")
		return "", fmt.Errorf("subject_token and resource are required")
	}
	// Accept the access_token subject type (JWT). Reject others explicitly.
	if subjectTokenType != "" && subjectTokenType != "urn:ietf:params:oauth:token-type:access_token" {
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "unsupported subject_token_type")
		return "", fmt.Errorf("unsupported subject_token_type %q", subjectTokenType)
	}

	subject, err := o.AuthExchanger.VerifySubjectToken(r.Context(), subjectToken)
	if err != nil {
		// Subject-token faults are the client's; resolver faults are ours.
		if errors.Is(err, ErrServerError) {
			writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, genericServerErrorDescription)
			return subject.Subject(), err
		}
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "invalid subject_token")
		return subject.Subject(), err
	}

	target, ok := o.ExchangeTargets[resource]
	if !ok || target.Internal {
		// An internal function gets the unknown-resource answer too: the
		// host does not route one, and token exchange does not reach one
		// (#332). Only the log says which.
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidTarget, unknownResourceDescription)
		if ok {
			return subject.Subject(), fmt.Errorf("resource %q is an internal function, no exchange target", resource)
		}
		return subject.Subject(), fmt.Errorf("resource %q is no exchange target", resource)
	}

	ts, err := o.AuthExchanger.ExchangeForSubject(subject, target)
	if err != nil {
		// A target whose grant the subject lacks, or whose
		// tokenExchange.from does not admit the calling function (#334),
		// is answered with the unknown-resource status and body above
		// (#332).
		if errors.Is(err, ErrTargetNotPermitted) {
			writeOAuthError(w, http.StatusBadRequest, errCodeInvalidTarget, unknownResourceDescription)
			return subject.Subject(), fmt.Errorf("resource %q not permitted for subject: %w", resource, err)
		}
		if errors.Is(err, ErrServerError) {
			writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, genericServerErrorDescription)
			return subject.Subject(), err
		}
		writeOAuthError(w, http.StatusBadRequest, errCodeInvalidRequest, "invalid subject_token")
		return subject.Subject(), err
	}

	resp := TokenResponse{
		AccessToken:     ts.AccessToken,
		IssuedTokenType: "urn:ietf:params:oauth:token-type:access_token",
		TokenType:       tokenTypeBearer,
		// The lifetime signed into this token: a function-audience
		// token's (ExchangeForSubject sets ts.ExpiresIn to its signed
		// exp - iat, #332), not o.AccessTokenTTL -- that field is
		// the resource-PAT lifetime used by writeResourcePATResponse's
		// audience-bound PATs, an entirely different grant path.
		ExpiresIn: expiresInSeconds(o.AuthExchanger, ts),
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		writeOAuthError(w, http.StatusInternalServerError, errCodeServerError, genericServerErrorDescription)
		return ts.Subject, fmt.Errorf("failed to encode token response: %w", err)
	}
	return ts.Subject, nil
}
