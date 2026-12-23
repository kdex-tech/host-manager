package host

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	entitlements "github.com/kdex-tech/entitlements/go"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	"github.com/kdex-tech/host-manager/internal/auth/denial"
	"github.com/kdex-tech/host-manager/internal/auth/idtoken"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/kdex-tech/host-manager/internal/utils"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// AnnotationInvalidatesGrantsOnWrite marks a KDexFunction whose successful
// writes mutate membership/role state; host-manager bumps the shared grant
// generation on such a response so browser sessions re-resolve (#203).
const AnnotationInvalidatesGrantsOnWrite = "kdex.dev/invalidates-grants-on-write"

// shouldInvalidateGrants reports whether a proxied response should bump the
// grant generation: a 2xx, state-changing method on a grants-source function.
func shouldInvalidateGrants(fn *kdexv1alpha1.KDexFunction, method string, status int) bool {
	if fn == nil || fn.Annotations[AnnotationInvalidatesGrantsOnWrite] != "true" {
		return false
	}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	}
	return status >= 200 && status < 300
}

// fatAudienceFor returns the audience to mint a Function Access Token for.
//
// For Knative-deployed functions (no Spec.Backend), each function has its
// own Knative Service so Status.URL identifies a recipient uniquely; the
// audience is Status.URL verbatim.
//
// For Service-backed functions (Spec.Backend.Type=Service), multiple sibling
// KDexFunction CRs commonly proxy to the same backend Service — typically
// the case when one upstream API is split across resource-family CRs to
// fit under the Spec.API.Paths MaxProperties cap. The backend's JWT
// validator usually has a single audience configured; to satisfy it from
// any of those siblings' FATs, the audience is the Service origin
// (scheme + host[:port]) without the Spec.Backend.Service.Path suffix. All
// sibling functions backed by the same Service then mint FATs with the
// same audience.
//
// See kdex-tech/host-manager#98 for background on the shared-backend case.
func fatAudienceFor(fn *kdexv1alpha1.KDexFunction) string {
	if fn.Spec.Backend == nil {
		return fn.Status.URL
	}
	u, err := url.Parse(fn.Status.URL)
	if err != nil {
		return fn.Status.URL
	}
	u.Path = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

// isAPIKeyScheme reports whether a security scheme name is one of the host's
// stateless API-token (PASETO) apiKey* schemes advertised in
// OpenAPIBuilder.SecuritySchemes(). See kdex-tech/host-manager#103.
func isAPIKeyScheme(name string) bool {
	switch name {
	case "apiKeyCookie", "apiKeyHeader", "apiKeyQuery":
		return true
	default:
		return false
	}
}

// appendAPITokens appends the PASETO API tokens carried on the request in
// the three apiKey* scheme locations the host advertises, in order: the
// X-API-TOKEN cookie, the X-API-TOKEN header and the api_token query
// parameter. Empty locations are skipped.
func appendAPITokens(dst []string, r *http.Request) []string {
	if c, err := r.Cookie(apiTokenName); err == nil && c.Value != "" {
		dst = append(dst, c.Value)
	}
	if h := r.Header.Get(apiTokenName); h != "" {
		dst = append(dst, h)
	}
	if q := r.URL.Query().Get(apiTokenQueryParam); q != "" {
		dst = append(dst, q)
	}
	return dst
}

// extractBearerPAT returns the PASETO API token carried as
// `Authorization: Bearer <pat>` (the scheme in any case, auth.BearerToken),
// but only when the bearer credential looks like a PASETO PAT (bare
// "v4.public." or this host's brand prefix), so a host-audience JWT on the
// Authorization header is never mistaken for a PAT and never costs a PASETO
// parse (#103). Returns "" otherwise.
func extractBearerPAT(r *http.Request, tokenPrefix string) string {
	if tok, err := auth.BearerToken(r); err == nil && tok != "" && auth.LooksLikePAT(tok, tokenPrefix) {
		return tok
	}
	return ""
}

// patValidator is the one *apitoken.TokenManager method the PAT bridge calls.
type patValidator interface {
	ValidateTokenForAudiences(ctx context.Context, signed string, audiences []string) (*apitoken.TokenData, error)
}

// patCredentials returns the PATs the bridge should try for this function,
// in order, each at most once; nil when the request carries none the
// function admits.
//
// `bearer` is the scheme for every host-issued credential, so a PAT on
// `Authorization: Bearer` is read for every function the gate checks (#331). The
// X-API-TOKEN cookie and header and the api_token query are the apiKey*
// locations: they are read only when the function declares an apiKey*
// scheme (#103), and are tried first, as they always were. The bridge stops
// at the first that validates, so a stale or invalid X-API-TOKEN does not
// shadow a valid bearer PAT (#331 quad 2). There are at most four
// candidates, so a request costs at most four validations.
func (fh *KDexFunctionHandler) patCredentials(r *http.Request, tokenPrefix string) []string {
	if !fh.secured {
		return nil
	}
	var toks []string
	if fh.acceptsAPIKey {
		toks = appendAPITokens(toks, r)
	}
	if tok := extractBearerPAT(r, tokenPrefix); tok != "" {
		toks = append(toks, tok)
	}
	if len(toks) > 1 {
		// The same PAT in two locations fails or passes the same way, so it
		// is validated once. Order is kept: the first occurrence stays.
		seen := toks[:0]
		for _, tok := range toks {
			if !slices.Contains(seen, tok) {
				seen = append(seen, tok)
			}
		}
		toks = seen
	}
	return toks
}

// patAudiences returns the audiences a PAT may carry at this function, most
// specific first.
//
//	oauth2-protected                -> its RFC 8707 resource URI
//	declares bearer or apiKey*, or
//	is not oauth2-protected at all  -> the host audience
//
// So an oauth2-only function keeps accepting its resource audience alone,
// and a bearer-only function accepts the host audience alone: it is not an
// RFC 8707 resource, no issuer mints a resource audience for it, and a PAT
// bound to any resource (its own path included) is refused there. A function
// declaring oauth2 beside bearer or apiKey* accepts both. A PAT bound to
// resource A presented at resource B fails every entry (A != B, A != host),
// so cross-resource replay stays blocked. Which alternatives a validated PAT
// then satisfies depends on the audience it matched (mirrorsOAuth2).
func (fh *KDexFunctionHandler) patAudiences(hostAudience string) []string {
	auds := make([]string, 0, 2)
	if fh.oauth2Protected && fh.oauth2Resource != "" {
		auds = append(auds, fh.oauth2Resource)
	}
	if (fh.acceptsAPIKey || fh.acceptsBearer || !fh.oauth2Protected) && hostAudience != "" {
		auds = append(auds, hostAudience)
	}
	return auds
}

// mirrorsOAuth2 reports whether a PAT this function validated for audience
// aud is marked auth.PATBridgeClaim, which mirrors the caller's entitlements
// into the "oauth2" scheme bucket so the PAT satisfies alternatives declared
// only under oauth2. Two cases, and no other:
//
//   - the PAT is bound to this function's RFC 8707 resource: it was minted
//     through the oauth2 flow for exactly this resource, so it IS an oauth2
//     authentication here;
//   - the function declares an apiKey* scheme: the pre-#331 rule, under
//     which a host-audience developer key satisfies every alternative of a
//     function opting into PAT locations (knowdb-mcp: bearer + apiKey* +
//     oauth2).
//
// A host-audience PAT on a function declaring bearer and oauth2 but no
// apiKey* therefore satisfies the bearer alternatives only, exactly as the
// same user's JWT does: admitting the host audience for bearer must not let
// the PAT out-reach the JWT on oauth2-only alternatives, per function or per
// operation (#331 quad 2).
func (fh *KDexFunctionHandler) mirrorsOAuth2(aud string) bool {
	if fh.acceptsAPIKey {
		return true
	}
	return fh.oauth2Protected && fh.oauth2Resource != "" && aud == fh.oauth2Resource
}

// bridgePAT is the PASETO -> authContext bridge. The caller runs it only
// where the gate runs (an authorization checker is set), and it acts only
// when (a) the function declares an operation (fh.secured), each of which
// the gate checks, (b) the request carries a PAT the function admits
// (patCredentials), and (c) WithAuthentication did not already populate
// authContext (a JWT wins on mixed-token requests). Otherwise it returns r
// unchanged.
//
// On success the returned request carries a structured authContext
// (sub/roles/entitlements/scp) derived from the token subject, so the
// identity gate and the FAT mint in the proxy Rewrite treat the API-token
// caller exactly like a JWT-authed one. The FAT then stands in for the raw
// PASETO, which the Rewrite never forwards in a cookie, a header or the
// query. See kdex-tech/host-manager#103. An invalid, expired, revoked or
// audience-mismatched PAT leaves the request anonymous, and the gate
// decides.
//
// Which PATs a function admits (#331): `bearer` is the scheme for every
// host-issued credential, so `Authorization: Bearer <pat>` is read on EVERY
// gated function, whatever schemes it declares, including on an operation
// with no security block, which the gate still checks against the
// function-level grant. The X-API-TOKEN cookie and header and the api_token
// query are read only when an apiKey* scheme opts the function in. A JWT or
// session-cookie caller, or one with no credential, never reaches
// validation: either authContext is already set, or patCredentials finds no
// PAT-looking token, so they pay no PASETO cost (#103).
//
// Resource binding is a property of the TOKEN, not of the function. Only one
// issuer mints a resource-path audience: the RFC 8707 branch of the token
// endpoint (auth.OAuth2.writeResourcePATResponse), reached when an
// authorization_code/refresh_token request carries a recognized `resource`
// -- the DCR/MCP-client flow. Every other issuer mints the HOST audience,
// notably /-/apitokens/mint, which backs the developer-keys UI. So the
// acceptable audiences are derived from what the function's schemes admit
// (patAudiences). Conditioning the resource audience on the function alone
// made a CR's own apiKeyHeader/apiKeyQuery alternatives unsatisfiable -- no
// minted developer key could ever pass.
func (fh *KDexFunctionHandler) bridgePAT(r *http.Request, authConfig *auth.Config, authExchanger *auth.Exchanger) *http.Request {
	if !fh.secured || authConfig == nil || authConfig.TokenManager == nil {
		return r
	}
	if _, alreadyLoggedIn := auth.GetAuthContext(r.Context()); alreadyLoggedIn {
		return r
	}
	auds := fh.patAudiences(authConfig.Audience)
	toks := fh.patCredentials(r, authConfig.TokenPrefix())
	if len(auds) == 0 || len(toks) == 0 {
		return r
	}
	var validator patValidator = authConfig.TokenManager
	if fh.validatorOverride != nil {
		validator = fh.validatorOverride
	}
	log := logf.FromContext(r.Context())
	// One parse and signature verify per candidate, against every audience
	// the function admits, stopping at the first that validates.
	var data *apitoken.TokenData
	for _, tok := range toks {
		d, err := validator.ValidateTokenForAudiences(r.Context(), tok, auds)
		if err == nil {
			data = d
			break
		}
		log.V(1).Info("api token rejected", "function", fh.Function.Name, "err", err.Error())
	}
	if data == nil {
		return r
	}
	// The same context the host PAT middleware builds, resolved with the
	// kind the PAT records, so PASETO and JWT callers get identical
	// structured entitlements. The backend claims PATAuthContext merges are
	// resolved only on this bridge path, so a JWT/cookie caller, whose grants
	// the gate already resolved live (#313), and a downscoped capability
	// token, whose attenuated entitlements the gate kept, are never
	// re-resolved or re-inflated here. See #138.
	ac, err := authExchanger.PATAuthContext(r.Context(), data, auth.SiteProxyPAT)
	if err != nil {
		auth.LogPATContextError(r.Context(), err, auth.SiteProxyPAT, "function", fh.Function.Name)
		return r
	}
	// The marker is read solely by GetParsedEntitlements, which then mirrors
	// these entitlements into the oauth2 bucket, so the caller satisfies an
	// operation declaring ONLY {oauth2: [...]}. Which PATs carry it:
	// mirrorsOAuth2. JWT/cookie callers never do.
	if fh.mirrorsOAuth2(data.Audience) {
		ac[auth.PATBridgeClaim] = true
	}
	// A PAT bound to this function's resource (RFC 8707) reaches only this
	// function, so it is narrower than its subject: the FAT minted for it
	// must not be exchangeable for another function (#332). Only this bridge
	// admits a non-host audience.
	if data.Audience != authConfig.Audience {
		ac.MarkAttenuated()
	}
	return r.WithContext(auth.SetAuthContext(r.Context(), ac))
}

//nolint:gocyclo
func (hh *HostHandler) reverseProxyHandler(fn *kdexv1alpha1.KDexFunction, issuer string) http.Handler {
	target, err := url.Parse(fn.Status.URL)
	if err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hh.log.Error(err, "failed to parse function URL", "url", fn.Status.URL)
			http.Error(w, "invalid function URL", http.StatusInternalServerError)
		})
	}

	// The FAT inherits the HOST's claimMappings (e.g. a backend claim ->
	// entitlements) PLUS any function-specific ones, so a rule authored once on
	// the host applies to every token the host issues — session AND FAT. Host
	// rules run first; function rules refine. Without this, a host rule that
	// merges bridge-resolved grants never runs at FAT mint and the grant is
	// dropped by the projection allowlist. See kdex-tech/host-manager#138.
	// The token endpoint's mints for this function use the same mapper
	// (functionClaimMapper, #332).
	// The host's own rules were reported when its auth config was built.
	sign.WarnReservedTargets(fn.Spec.ClaimMappings, "source", "KDexFunction spec.claimMappings", "function", fn.Name)
	mapper, claimMappings, err := functionClaimMapper(hh.authConfig.ClaimMappings, fn)
	if err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hh.log.Error(err, "failed to create mapper", "mapper", claimMappings)
			http.Error(w, "invalid mapper", http.StatusInternalServerError)
		})
	}

	// The host's session cookie name, which its other credential cookies are
	// named from; see hostCredentialCookie.
	sessionCookie := hh.authConfig.CookieName

	// NewSigner refuses an empty audience, a zero duration, an empty issuer, a
	// nil key or an empty key id. The error was assigned and never read, so a
	// nil signer was wired into the Rewrite closure below: an anonymous request
	// proxied through with NO Function Access Token, and an authenticated one
	// dereferenced nil in Project. Fail closed here, exactly as the bad-URL and
	// bad-mapper paths above already do.
	//
	// The FAT lives auth.FunctionTokenTTL: 5 minutes, or the host's TokenTTL
	// where that is shorter, the one lifetime of every function-audience
	// token (#332).
	fatTTL := auth.FunctionTokenTTL(hh.authConfig.TokenTTL)
	signer, err := sign.NewSigner(
		fatAudienceFor(fn),
		fatTTL,
		issuer,
		&hh.authConfig.ActivePair.Private,
		hh.authConfig.ActivePair.KeyId,
		mapper,
	)
	if err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hh.log.Error(err, "failed to create FAT signer", "function", fn.Name)
			http.Error(w, "invalid function signer", http.StatusInternalServerError)
		})
	}

	// Downscoped Function Access Token (FAT) Cache. TTL is slightly less
	// than the signer duration so a cache hit always yields a token with
	// meaningful remaining life downstream — see fatCacheTTL below.
	tokenCache := hh.cacheManager.GetCache("token", cache.CacheOptions{
		TTL:      new(fatCacheTTL(fatTTL)),
		Uncycled: true,
	})

	proxy := &httputil.ReverseProxy{
		Rewrite: func(preq *httputil.ProxyRequest) {
			log := logf.FromContext(preq.In.Context())

			log.V(2).Info("PROXY: modifying request", "url", preq.In.URL)

			// 1. Set Target and Host
			preq.Out.URL.Scheme = target.Scheme
			preq.Out.URL.Host = target.Host
			preq.Out.Host = target.Host // Essential for FaaS routing

			// 2. Precise Path Joining
			// For Knative-deployed functions (no Backend), we preserve the full
			// incoming path because the generated function code expects to see
			// the BasePath. For Service-backed functions, the upstream service
			// is unaware of the BasePath, so we strip it before prepending the
			// backend's mount path.
			escaped := upstreamEscapedPath(preq.In.URL.EscapedPath(), target.EscapedPath(),
				fn.Spec.API.BasePath, fn.Spec.Backend != nil)
			// Cannot fail: both parts come from URL.EscapedPath, which only
			// yields valid escapes.
			preq.Out.URL.Path, _ = url.PathUnescape(escaped)
			preq.Out.URL.RawPath = escaped

			// 3. Query parameters: Out already carries the inbound query, less
			// the pairs Go cannot parse (a ';', a bad escape), which
			// ReverseProxy drops before calling Rewrite. Never copy the raw
			// inbound query back: a backend that splits on ';' would see
			// parameters the host never parsed -- an api_token the strip below
			// misses, or a second value for a parameter a requirement is bound
			// to.

			// Only a FAT reaches the backend as Authorization. The caller's
			// own bearer is a host credential: dropped here, it cannot reach
			// the backend when the caller is anonymous or minting fails.
			preq.Out.Header.Del("Authorization")

			authContext, isLoggedIn := auth.GetAuthContext(preq.In.Context())
			if isLoggedIn {
				cookies := map[string]any{}
				for _, cookie := range preq.In.Cookies() {
					// The mapper below runs the function author's rules, so
					// a host credential here would let one copy every
					// caller's session or refresh token into the FAT for
					// the backend to replay at the host (#90 stripped only
					// the Cookie header).
					if hostCredentialCookie(cookie.Name, sessionCookie) {
						continue
					}
					cookies[cookie.Name] = cookie.Value
				}
				if len(cookies) > 0 {
					authContext["cookies"] = cookies
				}
				headers := map[string]any{}
				for key, value := range preq.In.Header {
					// Strip sensitive headers from the snapshot so they
					// can't leak into the FAT through ClaimMappings that
					// extract `self.headers.<name>`. Specifically:
					//   - Authorization: the user's host-audience token
					//   - Cookie: the user's whole session cookie jar
					//   - X-Api-Token: the caller's API token
					//   - X-Forwarded-*: attacker-spoofable on the
					//     inbound request (SetXForwarded appends the
					//     true chain to preq.Out, but the snapshot here
					//     is preq.In and runs before that).
					// See kdex-tech/host-manager#90.
					canonical := http.CanonicalHeaderKey(key)
					if canonical == "Authorization" || canonical == "Cookie" || canonical == "Set-Cookie" || canonical == apiTokenHeader {
						continue
					}
					if strings.HasPrefix(canonical, "X-Forwarded-") || canonical == "Forwarded" {
						continue
					}
					headers[key] = value
				}
				if len(headers) > 0 {
					authContext["headers"] = headers
				}

				// A capability's context carries kdx_cap, which the
				// projection does not; the FAT carries the host's own
				// attenuation marker instead, which no rule can clear, so
				// token exchange refuses it (#332). Contexts the host
				// marked already carry it.
				if authContext.IsAttenuated() {
					authContext.MarkAttenuated()
				}

				// Cache key derived from the DETERMINISTIC PROJECTION of the
				// authContext (what actually ends up in the signed JWT), not the
				// raw authContext. The raw form carries per-request headers
				// (Traceparent, X-Request-Id, If-None-Match, …) that invalidate
				// the cache on every call in OTel-instrumented call paths. See
				// kdex-tech/host-manager#37.
				//
				// The credential's issue time is in the key too (missing is 0),
				// for every subject kind, although the projection never carries
				// it: after a client is removed and re-added, a credential issued
				// after the re-add would otherwise be served a FAT cached for one
				// issued before the removal. A session refresh moves iat, so it
				// costs one cache miss. See kdex-tech/host-manager#271.
				projected, err := signer.Project(jwt.MapClaims(authContext))
				if err != nil {
					log.Error(err, "failed to project claims")
				} else {
					tokenKey := fmt.Sprintf("%s-%s-%d", fn.Name, utils.Hash(projected), credentialIssuedAt(authContext))

					if token, exists, isCurrent, _ := tokenCache.Get(preq.In.Context(), tokenKey); exists && isCurrent {
						preq.Out.Header.Set("Authorization", "Bearer "+token)
					} else {
						token, err := signer.SignProjected(projected)
						if err != nil {
							log.Error(err, "failed to sign token")
						} else {
							if err := tokenCache.Set(preq.In.Context(), tokenKey, token); err != nil {
								log.Error(err, "failed to set token in cache")
							}
							preq.Out.Header.Set("Authorization", "Bearer "+token)
						}
					}
				}
			}

			// No cookie reaches the backend, and no API token in any of the
			// three places one travels. An API token is a host-audience
			// credential: the backend could replay it at the host, or at any
			// other function, as the caller. Functions accept only the FAT
			// (fngogen#18) and nothing reads the raw token, so it goes whether
			// or not the caller has a FAT -- an anonymous call to an open
			// function would otherwise hand its author any token a client
			// attaches host-wide.
			preq.Out.Header.Del("Cookie")
			preq.Out.Header.Del(apiTokenName)
			preq.Out.URL.RawQuery = withoutQueryParam(preq.Out.URL.RawQuery, apiTokenQueryParam)

			// 4. Standard Proxy Headers
			preq.Out.Header.Set("X-Kdex-Forwarded", "true")
			preq.SetXForwarded()
		},
		ModifyResponse: func(resp *http.Response) error {
			log := logf.FromContext(resp.Request.Context())

			log.V(2).Info("PROXY: modifying response", "url", resp.Request.URL)

			// mint_token AS-augmentation: splice the mint_token descriptor into a
			// tools/list response body forwarded upstream. The marker is set in
			// fh.Handler when the request was recognized as a tools/list call on
			// a mint-token-enabled function; non-JSON or non-tools/list bodies
			// pass through untouched.
			if discoveryURL, isToolsList := resp.Request.Context().Value(mintTokenListDiscoveryURLKey).(string); isToolsList &&
				strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
				raw, rerr := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if rerr == nil {
					if spliced, ok := spliceASToolDescriptors(raw, discoveryURL); ok {
						raw = spliced
					}
					resp.Body = io.NopCloser(bytes.NewReader(raw))
					resp.ContentLength = int64(len(raw))
					resp.Header.Set("Content-Length", fmt.Sprintf("%d", len(raw)))
				} else {
					resp.Body = io.NopCloser(bytes.NewReader(raw))
				}
			}

			// 5. Rewrite Set-Cookie Domain
			// This ensures cookies from the FaaS backend are tied to your proxy domain
			cookies := resp.Header["Set-Cookie"]
			for i, cookie := range cookies {
				// We remove the specific Domain attribute so the browser
				// defaults to the domain the user actually visited (your proxy).
				// You could also explicitly replace it with your proxy's domain.
				resp.Header["Set-Cookie"][i] = hh.stripCookieDomain(cookie)
			}

			// #203: a successful membership mutation on a grants-source function
			// bumps the shared grant generation so browser sessions re-resolve
			// on their next request. Coarse: any 2xx write invalidates all
			// cached grants (membership mutations are rare).
			//
			// This is a global epoch, so one mutation costs O(active sessions) of
			// re-resolve work on the next request wave — accepted because
			// membership mutations are rare relative to reads. The follow-up if it
			// ever bites is per-subject precise invalidation (already listed under
			// the design's "Out of scope"); this is the SEC-S2/PERF-F4 record.
			// Deliberately NO debounce on the bump: debouncing would let a mutation
			// landing inside the window of a prior consumed bump lag to the 60s TTL,
			// defeating the immediate-revocation guarantee this feature exists for.
			//
			// Immediacy also depends on the generation cache being shared (Valkey):
			// without it, in a multi-replica deployment each replica falls back to
			// its own 60s TTL for a bump raised on another replica (SEC-S5) — the
			// ≤60s backstop still holds.
			if hh.authExchanger != nil &&
				shouldInvalidateGrants(fn, resp.Request.Method, resp.StatusCode) {
				// The mutation already committed (2xx); use a background context so
				// this client's disconnect can't cancel the Valkey Set and leave the
				// invalidation half-applied (#203 review).
				hh.authExchanger.BumpGrantGeneration(context.Background())
			}
			return nil
		},
		Transport: newProxyTransport(hh.proxyTimeouts),
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log := logf.FromContext(r.Context())

			// Redact the query string before logging: the proxy forwards
			// arbitrary function requests, whose query params can carry
			// credentials (tokens, codes), and this is Error-level so it is
			// always emitted. Log the path only. See #11.
			loggedURL := *r.URL
			loggedURL.RawQuery = ""
			loggedURL.Fragment = ""

			log.Error(err, "PROXY: backend failure", "url", loggedURL.String())

			code := http.StatusBadGateway
			if errors.Is(err, context.DeadlineExceeded) {
				code = http.StatusGatewayTimeout
			}

			http.Error(w, err.Error(), code)
		},
	}

	patternMux := http.NewServeMux()
	parsedRequirements := make(map[string]entitlements.ParsedRequirements)
	bindingSpecs := make(map[string]bindingSpec)
	invalidBindings := make(map[string]bindingFault)
	contextualKeys := make(map[string]map[string]struct{})
	// declaredOps is every operation the spec declares, keyed method + " " +
	// pattern. It is what makes an UNDECLARED route refusable: without it, the
	// gate below could not tell "this route declares no requirements" from
	// "this route was never declared at all", and answered both the same way.
	// It records declarations, not requirements: an operation with no security
	// block is in it and absent from parsedRequirements.
	declaredOps := make(map[string]struct{})

	// failClosed is the handler for a function that cannot be routed safely.
	// It is not a *KDexFunctionHandler, so rebuildMuxSnapshot skips the route
	// (it 404s) while every other function on the host keeps serving.
	failClosed := func(err error, msg string, keysAndValues ...any) http.Handler {
		hh.log.Error(err, msg, append([]any{"function", fn.Name}, keysAndValues...)...)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "invalid function", http.StatusInternalServerError)
		})
	}

	// The PASETO->authContext bridge's per-function inputs, at per-function
	// (not per-operation) granularity, matching the existing identity gate:
	//
	//   - secured: the function declares an operation. The gate checks every
	//     declared operation -- one with no security block still needs the
	//     function-level grant (functions:<basePath>) -- so a PAT on
	//     Authorization: Bearer is bridged wherever the gate runs (#331).
	//   - acceptsAPIKey: any operation declares an apiKey* scheme. It opts
	//     the function into the X-API-TOKEN cookie and header and the
	//     api_token query as PAT locations, and into the host audience
	//     (#103).
	//   - acceptsBearer: any operation declares the bearer scheme, which
	//     admits the host audience beside an oauth2 resource audience.
	acceptsAPIKey := false
	secured, acceptsBearer := false, false

	fnOps := hh.functionOpsLocked(fn)
	for p := range fn.Spec.API.Paths {
		// An empty handler: only the pattern match is used. A key ServeMux
		// refuses -- an invalid pattern ("/a/{", "/a/{rest...}/x") or one
		// conflicting with a sibling key ("/a/{a}/x" beside "/a/x/{b}") --
		// panics in Handle. Unrecovered, that panic escaped every RebuildMux,
		// so one tenant's KDexFunction stopped the whole host's route rebuild.
		// The function is refused instead; nothing else is affected.
		if err := handleRecovered(patternMux, p, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})); err != nil {
			return failClosed(err, "invalid or conflicting spec.api.paths key; function not routed", "key", p)
		}

		for _, method := range httpMethods {
			op := fnOps[p][method]
			if op == nil {
				continue
			}
			key := method + " " + p
			declaredOps[key] = struct{}{}
			secured = true

			// Parse the binding declaration even when the op has no security
			// block: a malformed declaration is an authoring error worth
			// surfacing wherever it appears.
			if spec, err := parseBindingSpec(op.Extensions); err != nil {
				hh.log.Error(err, "invalid x-entitlement-binding; placeholders on this route will not bind",
					"function", fn.Name, "route", key)
				invalidBindings[key] = invalidBindings[key].with("invalid x-entitlement-binding: "+err.Error(), nil)
			} else if spec != nil {
				bindingSpecs[key] = spec
			}

			if op.Security != nil {
				// The gate is skipped when there is no checker, so a secured
				// operation would be proxied ungated: fail closed rather than
				// nil-guard. Unreachable in production (SetHost sets the
				// checker together with the authConfig this handler needs).
				if hh.authChecker == nil {
					return failClosed(nil, "operation declares security but no authorization checker is configured; function not routed", "route", key)
				}
				raw := make([]kdexv1alpha1.SecurityRequirement, 0, len(*op.Security))
				for _, s := range *op.Security {
					sr := kdexv1alpha1.SecurityRequirement(s)
					raw = append(raw, sr)
					for scheme := range sr {
						if isAPIKeyScheme(scheme) {
							acceptsAPIKey = true
						}
						if scheme == auth.SchemeBearer {
							acceptsBearer = true
						}
					}
				}
				parsedRequirements[key] = hh.authChecker.ParseRequirements(raw)
				if ck := contextualPlaceholders(raw); ck != nil {
					contextualKeys[key] = ck
				}
				// A key bound in both forms would need two values; refuse
				// the route's binding as a malformed declaration is refused:
				// nothing binds, so every request is a CR fault (#277).
				if mixed := mixedFormPlaceholders(raw); mixed != nil {
					const reason = "placeholder used in both a contextual and a 3-segment requirement"
					hh.log.Error(nil, reason+"; placeholders on this route will not bind",
						"function", fn.Name, "route", key, "keys", mixed)
					invalidBindings[key] = invalidBindings[key].with(reason, mixed)
				}
			}
		}
	}

	// declaredMethods[pattern] is every method a request may use on pattern:
	// each one operationKey resolves, so an implicit HEAD (riding on GET) is
	// listed in Allow exactly when the gate would admit it. httpMethods is
	// sorted, so Allow is too.
	declaredMethods := make(map[string][]string)
	for p := range fn.Spec.API.Paths {
		for _, method := range httpMethods {
			if _, ok := operationKey(declaredOps, method, p); ok {
				declaredMethods[p] = append(declaredMethods[p], method)
			}
		}
	}

	fh := &KDexFunctionHandler{
		Function:           fn,
		parsedRequirements: parsedRequirements,
		bindingSpecs:       bindingSpecs,
		invalidBindings:    invalidBindings,
		contextualKeys:     contextualKeys,
		declaredOps:        declaredOps,
		declaredMethods:    declaredMethods,
		patternMux:         patternMux,
		secured:            secured,
		acceptsBearer:      acceptsBearer,
		acceptsAPIKey:      acceptsAPIKey,
		issuer:             issuer,
	}

	// Detect whether THIS function is oauth2-protected (declares the built-in
	// "oauth2" scheme on any operation) and, if so, capture its RFC 8707 resource
	// URI, the audience a PAT is validated against first (patAudiences). See
	// Plan B Task 9. An oauth2 operation is a declared operation, so the
	// function is already secured.
	if res, ok := hh.oauth2ResourceLocked(fn.Spec.API.BasePath); ok {
		fh.oauth2Protected = true
		fh.oauth2Resource = res.Resource
		fh.oauth2Scopes = res.Scopes
	}

	if fh.oauth2Protected && hh.authConfig != nil && hh.authConfig.MintTokenEnabled {
		fh.asToolsEnabled = true
	}

	// Capture the start time and log the completion
	fh.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log := logf.FromContext(r.Context())

		start := time.Now()
		defer func() {
			code := http.StatusOK
			if ew := GetErrorResponseWriter(w); ew != nil {
				code = ew.statusCode
			}

			// Log the Completion
			log.V(2).Info("proxy request finished",
				"function", fn.Name,
				"statusCode", code,
				"duration", time.Since(start).String(),
			)
		}()

		// Log the Inbound Request
		log.V(2).Info("proxy request started",
			"function", fn.Name,
			"method", r.Method,
			"path", r.URL.Path,
			"target", target.String(),
		)

		// No ".." segment, encoded or not, ever reaches the gate or the
		// upstream. ServeMux matches on the escaped path, so %2E%2E%2F
		// arrives inside a single mapped segment; decoded, it climbed out of
		// the base path and the backend's mount path to any route on the
		// backend's port (e.g. knowdb's unauthenticated /internal/*). No
		// resource is legitimately named "..", so refuse it outright.
		if hasDotDotSegment(r.URL.Path) {
			http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
			return
		}

		// Route shape is settled before anything else runs: the API-token
		// bridge, the claimMappings mapper, the gate and the proxy all see
		// only a declared pattern and method. Both refusals depend on the
		// spec alone, so they hold with or without an authorization checker,
		// and the backend is never reached. (A session or capability JWT was
		// already verified by the outer authentication middleware.)
		//
		// An undeclared PATH is the host mux's own 404 (#293),
		// indistinguishable from an unrouted one. It is route shape, not
		// authorization, so it offers no challenge -- re-authorizing cannot
		// make a path exist -- and leaks nothing: /-/openapi already publishes
		// every Ready function's paths. A function passing a subtree through
		// declares it with a {name...} catch-all key, gated by that
		// operation's own security.
		//
		// The pattern is "" exactly when nothing declared matches. A
		// trailing-slash redirect does report a pattern: "/x" when only
		// "/x/{rest...}" is declared names that subtree, so it is gated by its
		// operation's security and proxied like the subtree. Unclean paths
		// ("//", "/./") never arrive: the host mux redirects them first
		// (CONNECT, which ServeMux never cleans, matches nothing and 404s).
		//
		// An undeclared METHOD on a declared pattern is a 405 (#291): it has
		// no requirements of its own, and falling back to the function-level
		// grant let a read grant reach a write method.
		_, pattern := fh.patternMux.Handler(r)
		if pattern == "" {
			log.V(1).Info("undeclared path refused",
				"function", fn.Name, "method", r.Method, "path", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if methods, declared := fh.declaredMethods[pattern]; declared && !slices.Contains(methods, r.Method) {
			w.Header().Set("Allow", strings.Join(methods, ", "))
			if r.Method == http.MethodOptions {
				// OPTIONS is answered rather than refused: Allow is precisely
				// what it asks for (RFC 9110 §9.3.7). It is still not proxied,
				// so a backend that wants to answer its own OPTIONS -- a CORS
				// preflight, say -- has to declare the operation.
				w.WriteHeader(http.StatusNoContent)
				return
			}
			log.V(1).Info("undeclared method refused",
				"function", fn.Name, "method", r.Method, "pattern", pattern)
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed),
				http.StatusMethodNotAllowed)
			return
		}

		// Snapshot the only hh field this handler reads (authChecker)
		// under a tight RLock, then release before doing the auth check
		// and proxy round-trip. Pre-fix the RLock was held across
		// proxy.ServeHTTP, which pinned hh.mu for the entire upstream
		// HTTP round-trip — a single hung backend silently wedged every
		// reconcile via writer-starvation on hh.mu. See
		// kdex-tech/host-manager#59.
		//
		// The captured AuthorizationChecker is safe to use after release:
		// its internals (ec, log) are immutable post-construction, and
		// the closure-captured proxy state (target, signer, tokenCache,
		// fh.patternMux, fh.parsedRequirements, fn) is set up once at
		// handler-build time.
		hh.mu.RLock()
		authChecker := hh.authChecker
		authConfig := hh.authConfig
		authExchanger := hh.authExchanger
		hh.mu.RUnlock()

		// PASETO -> authContext bridge, only where the gate runs (bridgePAT).
		if authChecker != nil {
			r = fh.bridgePAT(r, authConfig, authExchanger)
		}

		// Enrich the authContext with the SAME host + fn.Spec.ClaimMappings mapper
		// the FAT signer uses (built above), BEFORE the context is used to derive
		// `held` (the mint_token attenuation source), the identity gate, or the
		// FAT — so all three read one consistent, fully-enriched entitlement set.
		// Covers both a bridged PAT (context assembled above) and a JWT/cookie
		// caller (context set by the middleware); mutates the context map in place.
		// Idempotent for an already-enriched context and attenuation-safe: a
		// downscoped capability token carries no source claims to re-expand. This
		// is the authContext-enrichment invariant; no claim is special-cased. #142
		if ac, ok := auth.GetAuthContext(r.Context()); ok {
			auth.EnrichAuthContext(ac, mapper)
		}

		if authChecker != nil {
			// key is the operation the request resolves to -- GET's for an
			// implicit HEAD -- and selects its binding spec below as well as
			// its requirements.
			reqs, key, declared := fh.routeRequirements(authChecker, r.Method, pattern)
			if !declared {
				// Unreachable: the 404 and 405 above admit only a declared
				// pattern and method. Should a later change open a path
				// around them, a route with nothing declared must not be
				// admitted on the function-level grant -- the very hole those
				// refusals close -- so this fails closed, as a server fault.
				log.Error(nil, "no declared operation for a gated request; refusing",
					"function", fn.Name, "method", r.Method, "pattern", pattern)
				http.Error(w, http.StatusText(http.StatusInternalServerError),
					http.StatusInternalServerError)
				return
			}

			// Bind {param} requirements from the request before verifying, so the
			// gate checks the store actually being addressed rather than a
			// wildcard any single-store grant satisfies (entitlements#4).
			//
			// A bind error DENIES and must never fall through to Verify: an
			// unbound placeholder is an ordinary literal there, and a held
			// wildcard matches any literal, so falling through would silently
			// admit every wildcard holder. The error is the invariant enforcing
			// itself -- it means the CR declared an identity this layer cannot
			// supply.
			//
			// BindRequirements is a no-op for placeholder-free requirement sets,
			// so this is safe to call unconditionally -- no guard needed.
			spec := fh.bindingSpecs[key]
			pkeys := placeholderKeys(spec, pattern)
			// A route whose declaration is malformed binds NOTHING, so its
			// placeholders stay unbound and fail closed below. Resolving it
			// without the declaration would fall back to the same-named path
			// parameter -- a source the author did not declare, while the
			// backend reads the declared one.
			fault, malformedBinding := fh.invalidBindings[key]
			// A query parameter or header a binding reads must have one value:
			// the gate checks the first, and a backend that takes the last
			// (Django, PHP) would act on one the gate never checked.
			if !malformedBinding && ambiguousBindingSource(r, spec, pkeys) {
				log.V(1).Info("requirement binding refused: a bound source is ambiguous or the query is malformed",
					"function", fn.Name, "route", key)
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}
			var binding entitlements.Binding
			if !malformedBinding {
				binding = resolveBinding(r, pattern, spec, pkeys)
			}
			// A placeholder in a contextual requirement binds canonically
			// encoded: contextual grants are, and matching compares bytes
			// (#277). One with no encoding names no grant, and a raw "*"
			// would bind a literal the backend may read as "all": refuse
			// both here, as the caller's error.
			if !canonicalizeContextual(binding, fh.contextualKeys[key]) {
				log.V(1).Info("requirement binding refused: a contextual value is \"*\" or has no canonical encoding",
					"function", fn.Name, "route", key)
				http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
				return
			}
			boundReqs, bindErr := authChecker.BindRequirements(reqs, binding)
			if bindErr != nil {
				// A bound value of "*", one containing ':', or a {placeholder}
				// came from the caller's own request: a client error, not a
				// CR fault. As a 500 it let any anonymous caller drive
				// error-logged 5xx by putting "*" in a path. Only a
				// 3-segment-only placeholder can bind one: a contextual value
				// is encoded above.
				if errors.Is(bindErr, entitlements.ErrInvalidBoundValue) {
					log.V(1).Info("requirement binding failed: invalid bound value",
						"function", fn.Name, "route", key)
					http.Error(w, http.StatusText(http.StatusBadRequest),
						http.StatusBadRequest)
					return
				}
				// ErrUnboundPlaceholder covers two conditions that answer
				// differently (#195). A placeholder whose declared source is a
				// header/query value the caller OMITTED is a client error the
				// caller can fix by re-sending -- a 400, NOT a 500. Answering
				// 500 here let an unauthenticated caller drive error-logged 5xx
				// just by omitting a header (a pre-auth 5xx/log amplifier).
				if !malformedBinding && bindFailureIsClientError(spec, binding, pkeys) {
					log.V(1).Info("requirement binding failed: caller omitted a declared source",
						"function", fn.Name, "route", key)
					http.Error(w, http.StatusText(http.StatusBadRequest),
						http.StatusBadRequest)
					return
				}
				// Otherwise it is a genuine server-side CR-configuration fault:
				// the requirement declares a placeholder no request the caller
				// could make would bind (undeclared and not a path segment, or a
				// path source that did not match). It says nothing about the
				// caller's credential, so -- like the checker-error branch a few
				// lines below -- it is a 500, not a denial. Rendering it as a 403
				// misattributed an operator's authoring defect to the visitor and
				// made it indistinguishable from a genuine denial except by an
				// incidental missing header.
				// docs/superpowers/specs/2026-08-28-denial-contract-design.md
				// A binding refused at build carries its cause, so this
				// line names it; the body stays generic.
				faultKV := []any{"function", fn.Name, "route", key}
				if malformedBinding {
					faultKV = append(faultKV, "reason", fault.reason, "keys", fault.keys)
				}
				log.Error(bindErr, "requirement binding failed; server fault", faultKV...)
				http.Error(w, http.StatusText(http.StatusInternalServerError),
					http.StatusInternalServerError)
				return
			}
			reqs = boundReqs

			parsedUserEntitlements := authChecker.GetParsedEntitlements(r.Context())
			authorized, err := verifyFunctionAccess(authChecker, fn.Spec.API.BasePath, parsedUserEntitlements, reqs)

			// A CHECK THAT FAILED TO RUN IS A SERVER FAULT, NOT A DENIAL.
			// The contract governs denials; a fault is neither a denial nor an
			// absence, so it is deliberately outside the three-row table and
			// takes no status from it -- in particular no WWW-Authenticate,
			// which would tell an MCP client to re-authorize over a failure no
			// credential can address. The checker never reached a verdict, so
			// nothing is known about this caller either way. The page gate
			// answers 500 here too (internal/host/page.go), so the two gates
			// still agree.
			// docs/superpowers/specs/2026-08-28-denial-contract-design.md
			if err != nil {
				log.Error(err, "authorization check failed", "function", fn.Name)
				http.Error(w, http.StatusText(http.StatusInternalServerError),
					http.StatusInternalServerError)
				return
			}

			if !authorized {
				log.V(1).Info("unauthorized access attempt", "function", fn.Name)
				// The denial contract retires the anti-enumeration 404 that
				// used to be this branch's else. It concealed nothing:
				// /-/openapi serves every Ready function's paths to
				// anonymous callers with no entitlement check
				// (internal/host/openapi.go), so enumeration was already
				// cheaper by GET than by probing. If /-/openapi is ever
				// gated or caller-filtered, revisit this.
				//
				// That condition is ENFORCED:
				// TestOpenAPIPublishesGatedFunctionPathsToAnonymousCallers
				// (internal/host/openapi_test.go) asserts a gated function
				// path is present in the document built for a caller who
				// presented no credential. Gating or caller-filtering
				// /-/openapi turns it red, which is the signal to revisit
				// this branch and internal/auth/denial.
				// docs/superpowers/specs/2026-08-28-denial-contract-design.md
				var meta string
				if fh.oauth2Protected && fh.oauth2Resource != "" {
					// resourceMetadataURL, not a local concatenation: the
					// same builder oauth2ResourceMetadataLocked uses, so
					// this challenge and the document the host actually
					// serves cannot drift apart
					// (internal/host/protected_resource.go).
					meta = resourceMetadataURL(fh.issuer, fn.Spec.API.BasePath)
				}
				denial.Write(w, r, denial.Opts{
					Outcome: denial.Classify(
						r.Context(), authChecker, parsedUserEntitlements,
						"functions", fn.Spec.API.BasePath),
					Issuer:           fh.issuer,
					ResourceMetadata: meta,
					Scopes:           fh.oauth2Scopes,
				})
				return
			}
		}

		// mint_token AS-augmentation: peek the JSON-RPC body of an
		// oauth2-protected MCP function. A tools/call for mint_token is handled
		// locally (never forwarded); a tools/list is marked so ModifyResponse
		// can splice the descriptor. All other bodies pass through untouched.
		if fh.asToolsEnabled && r.Method == http.MethodPost && r.Body != nil {
			// Peek up to maxMintPeekBytes+1 to classify the JSON-RPC body without
			// buffering an arbitrarily large request.
			peek, rerr := io.ReadAll(io.LimitReader(r.Body, maxMintPeekBytes+1))
			if rerr == nil && len(peek) <= maxMintPeekBytes {
				// Small enough to fully buffer (EOF reached within the cap): the
				// original body is drained, so close it and forward the buffer.
				_ = r.Body.Close()
				r.Body = io.NopCloser(bytes.NewReader(peek))
				parsed, isJSONRPC := parseSingleJSONRPC(peek)
				if id, args, matched := isMintTokenCall(parsed); isJSONRPC && matched {
					ac, _ := auth.GetAuthContext(r.Context())
					sub, _ := ac["sub"].(string)
					held := stringSliceFromClaim(ac["entitlements"])
					// authExchanger was snapshotted under hh.mu.RLock above.
					hh.writeMintTokenRPC(w, r, id, sub, authExchanger.ContextSubjectKind(ac), held, args)
					return
				}
				// whoami is a peer of mint_token: answered by the AS and never
				// forwarded, because only the AS knows who the caller is — the
				// backend sees a proxied request, not the credential.
				if id, matched := isWhoamiCall(parsed); isJSONRPC && matched {
					// authExchanger was snapshotted under hh.mu.RLock above.
					hh.writeWhoamiRPC(w, r, id, authExchanger)
					return
				}
				if isJSONRPC && isToolsListCall(parsed) {
					// Resolve the caller-facing /-/openapi discovery URL from the
					// INBOUND request here, where the ingress/Traefik-provided
					// X-Forwarded-* headers are intact — the outbound request's
					// SetXForwarded() would clobber them with internal values.
					r = r.WithContext(context.WithValue(
						r.Context(), mintTokenListDiscoveryURLKey, openapiDiscoveryURL(r)))
				}
			} else {
				// Oversized (or read error): NEVER truncate the forwarded body.
				// Prepend the peeked bytes back onto the still-unread remainder and
				// forward the full stream uninspected. The composed body's Close
				// closes the original underlying body (no leak).
				r.Body = struct {
					io.Reader
					io.Closer
				}{io.MultiReader(bytes.NewReader(peek), r.Body), r.Body}
			}
		}

		// Execute the proxy — runs WITHOUT holding hh.mu so a slow
		// upstream cannot starve the host's writers.
		proxy.ServeHTTP(w, r)
	})

	return fh
}

// functionAccessChecker is the part of the host's authorization checker the
// function gate uses.
type functionAccessChecker interface {
	GetParsedEntitlements(context.Context) entitlements.ParsedEntitlements
	ParseRequirements([]kdexv1alpha1.SecurityRequirement) entitlements.ParsedRequirements
	VerifyResourceParsedEntitlements(string, string, entitlements.ParsedEntitlements, entitlements.ParsedRequirements, ...string) (bool, error)
}

// verifyFunctionAccess is the gate's verdict on a caller for the function at
// basePath: the function-level grant (functions:<basePath>) plus reqs, the
// bound requirements of the operation called. The proxy runs it on every
// request; a function-audience mint (token exchange, client_credentials with
// a resource) runs it with no requirements, as it names no operation
// (functionGrantPermits), so neither mint can reach a function the gate
// refuses (#332).
func verifyFunctionAccess(checker functionAccessChecker, basePath string, held entitlements.ParsedEntitlements, reqs entitlements.ParsedRequirements) (bool, error) {
	return checker.VerifyResourceParsedEntitlements("functions", basePath, held, reqs)
}

// fatCacheTTL is how long a minted FAT of lifetime fatTTL stays cached:
// fatCacheTTLSkew short of its exp, so a hit has that much life left, or
// half its life where the token is too short-lived for the skew (a host
// TokenTTL under a minute, #332).
func fatCacheTTL(fatTTL time.Duration) time.Duration {
	if ttl := fatTTL - fatCacheTTLSkew; ttl >= fatTTL/2 {
		return ttl
	}
	return fatTTL / 2
}

// credentialIssuedAt is the caller's credential issue time in Unix seconds,
// or 0 when the context carries none or an unreadable one. It keys the FAT
// cache (#271).
func credentialIssuedAt(ac auth.AuthContext) int64 {
	iat, err := ac.GetIssuedAt()
	if err != nil || iat == nil {
		return 0
	}
	return iat.Unix()
}

// Defaults applied to zero-valued ProxyTimeouts fields. ResponseHeaderTimeout
// covers a typical Knative scale-from-zero cold start of a Go function with
// gRPC + cloudsqlconn + OpenTelemetry deps (~20–40s on observed workloads);
// operators with heavier functions can override via the corresponding
// --proxy-*-timeout flag / chart value.
const (
	defaultProxyDialTimeout           = 5 * time.Second
	defaultProxyResponseHeaderTimeout = 60 * time.Second
	defaultProxyIdleConnTimeout       = 90 * time.Second
	defaultProxyKeepAlive             = 30 * time.Second

	// fatCacheTTLSkew shrinks the cache entry's lifetime below the token's
	// own exp so a cache hit always yields a token with at least this much
	// remaining life. Without skew, an entry served right at TTL boundary
	// would hand out a token that expires mid-request downstream.
	fatCacheTTLSkew = 30 * time.Second

	// maxMintPeekBytes bounds how much of an MCP function's POST body the
	// mint_token interceptor buffers to classify it as a tools/call / tools/list
	// JSON-RPC request. A legitimate mint call is small; larger bodies are
	// forwarded in full and uninspected (never truncated).
	maxMintPeekBytes = 1 << 20
)

// newProxyTransport builds the http.Transport used by every KDexFunction
// reverse proxy. Zero-valued ProxyTimeouts fields are filled with the
// defaults above so callers and tests can pass an empty struct.
func newProxyTransport(t ProxyTimeouts) *http.Transport {
	dial := t.DialTimeout
	if dial <= 0 {
		dial = defaultProxyDialTimeout
	}
	respHeader := t.ResponseHeaderTimeout
	if respHeader <= 0 {
		respHeader = defaultProxyResponseHeaderTimeout
	}
	idleConn := t.IdleConnTimeout
	if idleConn <= 0 {
		idleConn = defaultProxyIdleConnTimeout
	}
	return &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   dial,
			KeepAlive: defaultProxyKeepAlive,
		}).DialContext,
		ResponseHeaderTimeout: respHeader,
		IdleConnTimeout:       idleConn,
	}
}

// httpMethods is every method an OpenAPI path item can declare, sorted.
var httpMethods = []string{"CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "TRACE"}

// operationKey resolves a request's method on pattern to the declared
// operation that governs it, keyed method + " " + pattern, and whether there
// is one.
//
// An explicitly declared operation governs itself. RFC 9110 §9.3.2: a
// resource that supports GET supports HEAD, so an UNDECLARED HEAD resolves to
// GET -- answered under the GET operation's requirements and binding, never on
// identity alone; reading a route's headers is reading the route. A HEAD the
// spec declares is its own operation, with its own (possibly empty)
// requirements, and does not inherit GET's.
func operationKey(declaredOps map[string]struct{}, method, pattern string) (string, bool) {
	if pattern == "" {
		return "", false
	}
	key := method + " " + pattern
	if _, ok := declaredOps[key]; ok {
		return key, true
	}
	if method == http.MethodHead {
		key = http.MethodGet + " " + pattern
		if _, ok := declaredOps[key]; ok {
			return key, true
		}
	}
	return "", false
}

// routeRequirements returns the parsed requirements of the operation a request
// with method on pattern resolves to (see operationKey), that operation's key,
// and whether there is one.
//
// A declared operation with no security block has no parsedRequirements entry:
// it gets EMPTY requirements, which still demand the function-level grant
// (functions:<basePath>:<verb>) -- that is what declaring no security means
// for a function. A request resolving to no declared operation gets nothing
// and false: there is no authorization to apply to a route that does not
// exist, so the caller must refuse it rather than fall back to the
// function-level grant (#291, #293).
func (fh *KDexFunctionHandler) routeRequirements(
	checker interface {
		ParseRequirements([]kdexv1alpha1.SecurityRequirement) entitlements.ParsedRequirements
	},
	method, pattern string,
) (entitlements.ParsedRequirements, string, bool) {
	key, ok := operationKey(fh.declaredOps, method, pattern)
	if !ok {
		var none entitlements.ParsedRequirements
		return none, "", false
	}
	if pr, ok := fh.parsedRequirements[key]; ok {
		return pr, key, true
	}
	return checker.ParseRequirements(nil), key, true
}

// upstreamEscapedPath returns the ESCAPED path to send upstream: the backend
// mount path (targetEscaped) followed by the request path, with basePath's
// segments stripped first when stripBase is set (Service-backed functions).
//
// It works on the escaped request path and never cleans it. The gate matched
// the route and bound its placeholders on r.URL.EscapedPath(), so the upstream
// must receive exactly those segments. Rebuilding from the decoded path let
// path.Join collapse a percent-encoded "..", and dropped RawPath so every %2F
// became a real '/': /v1/roles/%2E%2E%2Fadmin, authorized as the role
// "../admin", reached the upstream as /v1/admin. For a Service-backed
// function the gate is the only check, so that was a bypass.
func upstreamEscapedPath(requestEscaped, targetEscaped, basePath string, stripBase bool) string {
	rest := requestEscaped
	if stripBase {
		rest = trimBasePathSegments(requestEscaped, basePath)
	}
	p := strings.TrimSuffix(targetEscaped, "/") + rest
	if p == "" {
		return "/"
	}
	return p
}

// trimBasePathSegments removes basePath's leading segments from the escaped
// path p and returns what follows: "" when nothing does, else a path starting
// with '/'. Segments are compared decoded, so the base path still strips when
// the request spells it in another encoding (ServeMux matched it decoded). If
// p does not start with basePath's segments it is returned unchanged.
func trimBasePathSegments(p, basePath string) string {
	base := strings.Trim(basePath, "/")
	if base == "" {
		return p
	}
	want := strings.Split(base, "/")
	segs := strings.Split(strings.TrimPrefix(p, "/"), "/")
	if len(segs) < len(want) {
		return p
	}
	for i, w := range want {
		if got, err := url.PathUnescape(segs[i]); err != nil || got != w {
			return p
		}
	}
	if rest := segs[len(want):]; len(rest) > 0 {
		return "/" + strings.Join(rest, "/")
	}
	return ""
}

// hasDotDotSegment reports whether the DECODED path has a ".." segment. The
// decoded path is the right one to check: %2F decodes to a separator there,
// so "a%2F..%2Fb" and "%2E%2E" are both caught.
func hasDotDotSegment(decodedPath string) bool {
	for seg := range strings.SplitSeq(decodedPath, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// hostCredentialCookie reports whether a cookie carries one of the host's own
// credentials: the session and refresh tokens and the OIDC login state, which
// are all named from the host's session cookie name; the chunks of a session's
// id token; and a stateless API token. None of them may reach a claimMappings
// rule.
func hostCredentialCookie(name, sessionCookie string) bool {
	if name == apiTokenName || strings.HasPrefix(name, idtoken.HintCookieName) {
		return true
	}
	return sessionCookie != "" && strings.HasPrefix(name, sessionCookie)
}

// apiTokenName is the cookie and header a stateless API token travels in, and
// apiTokenQueryParam the query parameter.
const (
	apiTokenName       = "X-API-TOKEN"
	apiTokenQueryParam = "api_token"
)

// apiTokenHeader is apiTokenName as a canonical header key.
var apiTokenHeader = http.CanonicalHeaderKey(apiTokenName)

// withoutQueryParam drops every occurrence of the named parameter from a raw
// query string, leaving the others byte for byte as they were.
func withoutQueryParam(rawQuery, name string) string {
	if rawQuery == "" {
		return rawQuery
	}
	parts := strings.Split(rawQuery, "&")
	kept := parts[:0]
	for _, part := range parts {
		key, _, _ := strings.Cut(part, "=")
		if k, err := url.QueryUnescape(key); err == nil && k == name {
			continue
		}
		kept = append(kept, part)
	}
	return strings.Join(kept, "&")
}
