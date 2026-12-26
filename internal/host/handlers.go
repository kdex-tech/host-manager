package host

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	openapi "github.com/getkin/kin-openapi/openapi3"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/auth/denial"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
	"github.com/kdex-tech/host-manager/internal/utils"
	"golang.org/x/text/language"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	crdsopenapi "kdex.dev/crds/openapi"
	"kdex.dev/crds/render"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// wildcardSegmentRe matches Go 1.22 ServeMux pattern wildcards: `{name}` or
// `{name...}`. Used by patternRegistered to derive a probe URL.
var wildcardSegmentRe = regexp.MustCompile(`\{[^}]+\}`)

// patternRegistered reports whether pattern (in `"METHOD /path"` form) is
// already attached to mux. It synthesizes a probe URL that resolves to that
// pattern and inspects mux.Handler's reply. Probe URLs replace each `{...}`
// segment with a sentinel ("__kdex_probe__") unlikely to collide with any
// concrete prefix already registered on the mux.
func patternRegistered(mux *http.ServeMux, pattern string) bool {
	method, path, ok := strings.Cut(pattern, " ")
	if !ok {
		return false
	}
	// Strip the {$} end-of-path anchor so the probe URL is a concrete path.
	probe := strings.TrimSuffix(path, "{$}")
	probe = wildcardSegmentRe.ReplaceAllString(probe, "__kdex_probe__")
	if !strings.HasPrefix(probe, "/") {
		probe = "/" + probe
	}
	req, err := http.NewRequest(method, probe, nil)
	if err != nil {
		return false
	}
	_, matched := mux.Handler(req)
	return matched == pattern
}

// isLocalized reports whether a page should register its per-language
// enumerated routes (the non-default "/<lang>/..." twins and the
// default-language "/<default>/..." redirect). A nil Localized (the CRD's
// default, "" -> true) or an explicit *true means localized; only an
// explicit *false opts a page out to a bare-path-only registration.
func isLocalized(b *bool) bool {
	return b == nil || *b
}

// internalRedirect is a page route whose only job is to redirect to another
// path on this host: the #220 legacy slash form and the default-language
// prefix. redirectPath returns the path (no query) the route would redirect
// r to. A rewrite follows these routes internally instead of dispatching into
// them, so their Location -- which names the TARGET's URL -- never reaches
// the client (#217).
type internalRedirect interface {
	http.Handler
	redirectPath(r *http.Request) string
}

var (
	_ internalRedirect = defaultLangRedirect{}
	_ internalRedirect = legacySlashRedirect{}
)

// permanentRedirect 301-redirects to path, keeping the caller's query string:
// a canonicalizing 301 must not drop it (e.g. GET /en/pricing?tab=x should
// land on /pricing?tab=x, not /pricing) -- precedent:
// TestPageHandlerFunc_LoginReturnPreservesQueryString.
func permanentRedirect(w http.ResponseWriter, r *http.Request, path string) {
	if r.URL.RawQuery != "" {
		path += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, path, http.StatusMovedPermanently)
}

// defaultLangRedirect 301-redirects a request under the default language's
// own literal prefix (e.g. "/en/pricing") to the canonical bare path
// ("/pricing"), by trimming prefix -- the "/<default>" prefix itself (e.g.
// "/en") -- once from the front of r.URL.Path. Trimming the known prefix,
// rather than string-replacing the language code, keeps a segment like
// "/en/enterprise" from being mangled into something other than
// "/enterprise".
type defaultLangRedirect struct{ prefix string }

func (h defaultLangRedirect) redirectPath(r *http.Request) string {
	return strings.TrimPrefix(r.URL.Path, h.prefix)
}

func (h defaultLangRedirect) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	permanentRedirect(w, r, h.redirectPath(r))
}

// legacySlashRedirect 301-redirects the legacy slash form of a page (e.g.
// "/pricing/", "/fr/pricing/", "/en/pricing/") to canonical, the bare
// canonical path captured at registration ("/pricing", "/fr/pricing",
// "/pricing"; the default-language prefix's slash form targets the bare path
// in one hop). The Location is deliberately NOT derived from r.URL.Path, so a
// request re-dispatched with a different path (e.g. by a rewrite) still lands
// on the registered canonical URL. The query string is kept.
type legacySlashRedirect struct{ canonical string }

func (h legacySlashRedirect) redirectPath(*http.Request) string { return h.canonical }

func (h legacySlashRedirect) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	permanentRedirect(w, r, h.canonical)
}

// legacySlashRedirectHandler is legacySlashRedirect as a plain function, for
// direct invocation. Routes register the legacySlashRedirect value itself, so
// that a rewrite can recognize it as an internalRedirect.
func legacySlashRedirectHandler(canonicalPath string) http.HandlerFunc {
	return legacySlashRedirect{canonical: canonicalPath}.ServeHTTP
}

func (hh *HostHandler) addHandlerAndRegister(
	mux *http.ServeMux,
	pr pageRender,
	registeredPaths map[string]ko.PathInfo,
	translations *Translations,
	routes *routeRegistry,
) (err error) {
	// Snapshot basePath once so every downstream use (regPath, probe checks,
	// error messages) reads a consistent value, even if pr.ph's underlying
	// KDexPageSpec pointer is concurrently swapped by a reconcile.
	basePath := pr.ph.BasePath()
	if basePath == "" {
		hh.log.V(1).Info("page has empty basePath, skipping", "page", pr.ph.Name)
		return nil
	}

	// HTML and text pages register identically at their exact path;
	// toFinalPath only anchors slash-terminated basePaths (e.g. "/").
	regPath := toFinalPath(basePath)
	// Legacy slash form (/pricing/) -> 301 to the bare path. HTML pages
	// only: text pages (robots.txt) never had a meaningful slash form, and a
	// slash-terminated basePath is already its own slash form.
	legacySlash := !strings.HasSuffix(basePath, "/") &&
		pageModeOf(pr.ph.Page) != render.PageTypeText
	label := pr.ph.Label()

	// regFunc registers OpenAPI docs for one concrete route. lang is the
	// empty string for the bare default-language route, else the literal
	// prefix's language tag (e.g. "fr") -- passed through concretely now
	// that there is no single shared "/{l10n}" wildcard route to describe.
	regFunc := func(p string, n string, l string, pattern bool, lang string) {
		localized := lang != ""
		langSuffix := utils.IfElse(localized, " ("+lang+")", "")

		reqs := hh.convertRequirements(pr.ph.Page.Security)

		op := &openapi.Operation{
			Description: fmt.Sprintf("Get HTML for %s%s%s", l, utils.IfElse(pattern, " (pattern)", ""), langSuffix),
			// The concrete language (not the generic "localized" bool) makes
			// this unique: every non-default language's own route AND the
			// default language's redirect route pass a distinct lang here,
			// so folding lang in (instead of a shared "-localized" suffix)
			// keeps operationId unique per OpenAPI 3's document-wide
			// requirement -- e.g. "pricing-fr-get" vs. the "/en/pricing"
			// redirect's "pricing-en-get", instead of both colliding on
			// "pricing-localized-get".
			OperationID: fmt.Sprintf("%s%s%s-get", n, utils.IfElse(pattern, "-pattern", ""), utils.IfElse(localized, "-"+lang, "")),
			Parameters:  ko.ExtractParameters(p, "", http.Header{}),
			Responses: openapi.NewResponses(
				openapi.WithStatus(200, &openapi.ResponseRef{
					Value: &openapi.Response{
						Content: openapi.Content{
							"text/html": &openapi.MediaType{
								Schema: &openapi.SchemaRef{
									Value: &openapi.Schema{
										Format: "html",
										Type:   &openapi.Types{openapi.TypeString},
									},
								},
							},
						},
						Description: new(fmt.Sprintf("HTML for %s%s%s", l, utils.IfElse(pattern, " (pattern)", ""), langSuffix)),
					},
				}),
				openapi.WithStatus(303, &openapi.ResponseRef{
					Ref: ko.RespRefSeeOther,
				}),
				openapi.WithStatus(400, &openapi.ResponseRef{
					Ref: ko.RespRefBadRequest,
				}),
				openapi.WithStatus(404, &openapi.ResponseRef{
					Ref: ko.RespRefNotFound,
				}),
				openapi.WithStatus(500, &openapi.ResponseRef{
					Ref: ko.RespRefInternalServerError,
				}),
			),
			Security: reqs,
			Summary:  fmt.Sprintf("Get %s%s%s", l, utils.IfElse(pattern, " (pattern)", ""), langSuffix),
			Tags:     []string{n, "page"},
		}

		if rw := pr.ph.Page.Rewrite; rw != nil {
			alias := fmt.Sprintf("Alias of %s/%s%s", rw.TargetRef.Kind, rw.TargetRef.Name, langSuffix)
			op.Summary = alias
			op.Description = alias
			op.Responses.Set("200", &openapi.ResponseRef{
				Value: &openapi.Response{Description: new("Response of the target " + rw.TargetRef.Kind + "/" + rw.TargetRef.Name)},
			})
		}

		itemDesc := fmt.Sprintf("HTML page %s%s%s", l, utils.IfElse(pattern, " (pattern)", ""), langSuffix)
		if pageModeOf(pr.ph.Page) == render.PageTypeRewrite {
			itemDesc = op.Description
		}

		hh.registerPath(p, ko.PathInfo{
			API: ko.OpenAPI{
				BasePath: p,
				Paths: map[string]ko.PathItem{
					p: {
						Description: itemDesc,
						Get:         op,
						Summary:     fmt.Sprintf("Page %s%s%s", l, utils.IfElse(pattern, " (pattern)", ""), langSuffix),
					},
				},
			},
			Type: ko.PagePathType,
		}, registeredPaths)
	}

	owner := routeOwner{name: pr.ph.Name, basePath: basePath}

	// Defensive idempotency: query the mux state directly before registering,
	// so duplicate registrations are skipped cleanly instead of panicking
	// through the recover below. The recover is kept as a safety net for
	// genuinely invalid patterns (mux.HandleFunc also panics on those).
	//
	// A pattern already answered by the mux falls into one of three cases,
	// told apart via routes (the ownership tracker threaded through this
	// build's whole page loop, see rebuildMuxSnapshot):
	//   - no tracked owner: a built-in/system route (muxWithDefaultsLocked)
	//     already claims it -- pre-existing behavior, unchanged, V(1) log.
	//   - tracked owner is THIS page: idempotent self-re-registration (e.g.
	//     patternPath happens to equal regPath) -- not a bug, V(1) log.
	//   - tracked owner is a DIFFERENT page: a genuine cross-page route
	//     collision (kdex-tech/host-manager route-collision fix). The
	//     colliding page's route is refused -- never silently served, never
	//     silently dropped without a record -- logged at Error and recorded
	//     on routes for the reconciler to surface as a Degraded condition.
	registerIfNew := func(pattern string, handler http.Handler) bool {
		if !patternRegistered(mux, pattern) {
			// Claim only once mux.Handle succeeded: a pattern ServeMux
			// refuses (invalid, or a non-exact conflict) panics to the
			// recover below and is NOT registered, so a claim left behind
			// would be a phantom -- named as the winner by, or even
			// panicking, routeRegistry.conflictWith.
			mux.Handle(pattern, handler)
			routes.claim(pattern, owner)
			return true
		}

		if existingOwner, ok := routes.claimedBy(pattern); ok {
			if existingOwner == owner {
				hh.log.V(1).Info(
					"pattern already registered by this page, skipping",
					"pattern", pattern, "page", pr.ph.Name, "basePath", basePath,
				)
				return false
			}

			routes.recordCollision(pattern, existingOwner, owner)
			hh.log.Error(nil,
				"route collision: refusing to register page's route because another page already claims this pattern",
				"pattern", pattern,
				"winnerPage", existingOwner.name, "winnerBasePath", existingOwner.basePath,
				"loserPage", owner.name, "loserBasePath", owner.basePath,
			)
			return false
		}

		hh.log.V(1).Info(
			"pattern already registered, skipping",
			"pattern", pattern, "page", pr.ph.Name, "basePath", basePath,
		)
		return false
	}

	// capture any panics from invalid patterns
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("error registering %s (final %s): %v", basePath, regPath, r)
		}
	}()

	patternPath := ""
	localized := true
	if pr.ph.Page != nil {
		patternPath = pr.ph.Page.PatternPath
		localized = isLocalized(pr.ph.Page.Localized)
	}

	// One literal prefix per supported language, replacing the /{l10n}
	// wildcard (which matched ANY first path segment -- the root-namespace
	// bug this loop removes). The default language gets the bare route with
	// no prefix; every other supported language gets its own concrete
	// "/<lang>" + regPath route. The default language additionally gets
	// its own literal prefix, but registered as a 301 redirect to the
	// canonical bare path (see defaultLangRedirect) rather than a
	// second copy of the page, so /en/pricing canonicalizes to /pricing
	// instead of existing under two indexable URLs.
	//
	// All of that -- the non-default "/<lang>/..." twins AND the
	// default-language redirect -- is per-language enumeration and is gated
	// behind localized (KDexPage.Localized, default true). A page with
	// Localized:false registers only the bare default-language route below,
	// unconditionally, on every pass through the loop.
	for _, lang := range translations.Languages() {
		// A page is host-manager's own render, so it is compressible. A
		// rewrite alias is not: its target may be a function streaming
		// text/event-stream (see compressibleHandler).
		handler := compressible(http.HandlerFunc(hh.pageHandlerFunc(pr.ph, translations, lang)))
		if pageModeOf(pr.ph.Page) == render.PageTypeRewrite {
			handler = hh.rewriteHandlerFunc(pr, lang, mux)
		}

		if lang.String() == hh.defaultLanguage {
			if registerIfNew("GET "+regPath, handler) {
				regFunc(regPath, pr.ph.Name, label, false, "")
			}
			if legacySlash {
				// Compatibility redirect: deliberately no OpenAPI entry (regFunc).
				registerIfNew("GET "+regPath+"/{$}", legacySlashRedirect{canonical: regPath})
			}
			if patternPath != "" {
				if registerIfNew("GET "+patternPath, handler) {
					regFunc(patternPath, pr.ph.Name, label, true, "")
				}
			}

			if !localized {
				continue
			}

			defaultPrefix := "/" + lang.String()
			redirectHandler := defaultLangRedirect{prefix: defaultPrefix}

			prefixedFinalPath := defaultPrefix + regPath
			if registerIfNew("GET "+prefixedFinalPath, redirectHandler) {
				regFunc(prefixedFinalPath, pr.ph.Name, label, false, lang.String())
			}
			if legacySlash {
				registerIfNew("GET "+prefixedFinalPath+"/{$}", legacySlashRedirect{canonical: regPath})
			}
			if patternPath != "" {
				prefixedPatternPath := defaultPrefix + patternPath
				if registerIfNew("GET "+prefixedPatternPath, redirectHandler) {
					regFunc(prefixedPatternPath, pr.ph.Name, label, true, lang.String())
				}
			}
			continue
		}

		if !localized {
			continue
		}

		prefixedFinalPath := "/" + lang.String() + regPath
		if registerIfNew("GET "+prefixedFinalPath, handler) {
			regFunc(prefixedFinalPath, pr.ph.Name, label, false, lang.String())
		}
		if legacySlash {
			registerIfNew("GET "+prefixedFinalPath+"/{$}", legacySlashRedirect{canonical: prefixedFinalPath})
		}
		if patternPath != "" {
			prefixedPatternPath := "/" + lang.String() + patternPath
			if registerIfNew("GET "+prefixedPatternPath, handler) {
				regFunc(prefixedPatternPath, pr.ph.Name, label, true, lang.String())
			}
		}
	}

	return nil
}

// newOAuth2 builds the auth.OAuth2 every OAuth route uses, so a hook set for
// one (consent rendering, the consent origin check) cannot be missed on
// another. The host's scheme and domains are snapshotted at mux build, like
// ResourceAudiences, so the request path takes no host lock; renderConsentPage
// takes its own read lock.
func (hh *HostHandler) newOAuth2() *auth.OAuth2 {
	scheme := hh.scheme
	var domains []string
	if hh.host != nil {
		domains = slices.Clone(hh.host.Routing.Domains)
	}
	return &auth.OAuth2{
		AuthConfig:        hh.authConfig,
		AuthExchanger:     hh.authExchanger,
		ResourceAudiences: hh.oauth2ResourceAudiences(),
		// One map for both grants: exchange ignores its Internal entries;
		// client_credentials reaches them, bounded by each client's
		// AllowedResources (#332).
		ExchangeTargets: hh.functionTargets(),
		AccessTokenTTL:  hh.authConfig.TokenTTL,
		RenderConsent:   hh.renderConsentPage,
		ConsentOriginAllowed: func(r *http.Request) bool {
			return consentOriginAllowed(r, scheme, domains)
		},
	}
}

func (hh *HostHandler) authorizeHandler(mux *http.ServeMux, registeredPaths map[string]ko.PathInfo) {
	if !hh.IsAuthEnabled() {
		return
	}

	oauth2 := hh.newOAuth2()

	const path = auth.OAuthAuthorizePath
	// Apply Authentication Middleware
	handler := hh.authConfig.AddAuthentication(http.HandlerFunc(oauth2.AuthorizeHandler), hh.authExchanger)
	mux.Handle("GET "+path, handler)

	hh.registerPath(path, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: path,
			Paths: map[string]ko.PathItem{
				path: {
					Description: "The OAuth2 authorization endpoint",
					Get: &openapi.Operation{
						Description: "GET to start authorization flow",
						OperationID: "authorize-get",
						Parameters: openapi.Parameters{
							ko.QueryParam("client_id", "The client ID"),
							ko.QueryParam("redirect_uri", "The redirect URI"),
							ko.QueryParam("response_type", "The response type (must be 'code')"),
							ko.QueryParam("scope", "The requested scopes"),
							ko.QueryParam("state", "The state parameter for CSRF protection"),
						},
						Responses: openapi.NewResponses(
							openapi.WithStatus(200, &openapi.ResponseRef{
								Value: &openapi.Response{
									Content: openapi.Content{
										"text/html": &openapi.MediaType{
											Schema: &openapi.SchemaRef{
												Value: &openapi.Schema{
													Format: "html",
													Type:   &openapi.Types{openapi.TypeString},
												},
											},
										},
									},
									Description: new("The consent page for a dynamically registered client"),
								},
							}),
							openapi.WithStatus(302, &openapi.ResponseRef{
								Ref: ko.RespRefFound,
							}),
							openapi.WithStatus(400, &openapi.ResponseRef{
								Ref: ko.RespRefBadRequest,
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
						),
						Summary: "OAuth2 Authorization",
						Tags:    []string{"system", "oauth2", "auth"},
					},
					Summary: "OAuth2 authorization",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)

	consentHandler := hh.authConfig.AddAuthentication(http.HandlerFunc(oauth2.ConsentPost), hh.authExchanger)
	mux.Handle("POST "+auth.OAuthConsentPath, consentHandler)
	hh.registerPath(auth.OAuthConsentPath, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: auth.OAuthConsentPath,
			Paths: map[string]ko.PathItem{
				auth.OAuthConsentPath: {
					Description: "Records the signed-in user's decision on a consent page",
					Post: &openapi.Operation{
						Description: "Allow or deny a dynamically registered client; same-origin browser form posts only",
						OperationID: "oauth-consent-post",
						Responses: openapi.NewResponses(
							openapi.WithStatus(302, &openapi.ResponseRef{Ref: ko.RespRefFound}),
							openapi.WithStatus(303, &openapi.ResponseRef{Ref: ko.RespRefSeeOther}),
							openapi.WithStatus(403, &openapi.ResponseRef{Ref: ko.RespRefForbidden}),
							openapi.WithStatus(500, &openapi.ResponseRef{Ref: ko.RespRefInternalServerError}),
							openapi.WithStatus(503, &openapi.ResponseRef{
								Value: &openapi.Response{
									Description: new("The consent store is unavailable; retry after Retry-After."),
								},
							}),
						),
						Summary: "OAuth2 consent decision",
						Tags:    []string{"system", "oauth2", "auth"},
					},
					Summary: "OAuth2 consent",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)
}

func (hh *HostHandler) checkHandler(mux *http.ServeMux, registeredPaths map[string]ko.PathInfo) {
	const path = "/-/check"
	// Apply Authentication Middleware, then OPT IN to API-token identity.
	//
	// /-/check is a pure reporting endpoint — it answers "does the caller hold
	// this grant?" and confers nothing — so an API key should be able to ask
	// about itself. That is what kdex-tech/host-manager#175 was filed for.
	//
	// The opt-in is per route on purpose. Authenticating PATs in the global
	// middleware instead made a developer key a session-grade identity at
	// /-/oauth/authorize (redeemable for a JWT + rotating refresh token, which
	// escapes the key's own revocation) and at /-/apitokens/mint, and it
	// simultaneously displaced the proxy PAT bridge that aa73843 depends on.
	// Nothing inherits this by default.
	handler := hh.authConfig.WithAPITokenIdentity(hh.authExchanger)(
		hh.authConfig.AddAuthentication(http.HandlerFunc(hh.CheckHandler), hh.authExchanger))
	mux.Handle("POST "+path, handler)

	hh.registerPath(path, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: path,
			Paths: map[string]ko.PathItem{
				path: {
					Description: "Enables checking multiple resource entitlements for the current user in a single request.",
					Post: &openapi.Operation{
						Description: "POST a list of check strings; each passes iff the caller holds a grant satisfying it. Evaluated shapes: <resource>:<resourceName>:<verb>, the contextual form <ctxResource>:<ctxName>@<resource>:<resourceName>:<verb>, and an opaque scope (a 1-part string with no ':', which passes only for a caller holding exactly that scope). At most 256 checks of at most 512 bytes each are evaluated; the rest are reported in unsupported. Known limits: only the bearer scheme is evaluated, so a function that declares a requirement only under oauth2 refuses a JWT or session caller /-/check reports as passed, and a host-audience PAT too unless the function also declares an apiKey* scheme; on a function that is oauth2-protected and declares neither bearer nor apiKey*, an operation without a security block accepts only PATs bound to the function's RFC 8707 resource, so a host PAT is refused there while the same user's JWT may pass on the function grant; a function's own claimMappings are not applied, so /-/check can under-report what that function admits, never over-report; and an unauthenticated caller can learn which checks the host's anonymous entitlements satisfy.",
						OperationID: "check-post",
						RequestBody: &openapi.RequestBodyRef{
							Value: &openapi.RequestBody{
								Content: openapi.Content{
									"application/json": &openapi.MediaType{
										Schema: &openapi.SchemaRef{
											Value: &openapi.Schema{
												Properties: openapi.Schemas{
													"checks": &openapi.SchemaRef{
														Value: &openapi.Schema{
															Items: &openapi.SchemaRef{
																Value: &openapi.Schema{
																	Type: &openapi.Types{openapi.TypeString},
																},
															},
															Type: &openapi.Types{openapi.TypeArray},
														},
													},
												},
												Required: []string{"checks"},
												Type:     &openapi.Types{openapi.TypeObject},
											},
										},
									},
								},
								Description: "Check request body containing resource identifiers",
							},
						},
						Responses: openapi.NewResponses(
							openapi.WithName("200", &openapi.Response{
								Content: openapi.NewContentWithSchema(
									&openapi.Schema{
										Properties: openapi.Schemas{
											"passed": &openapi.SchemaRef{
												Value: &openapi.Schema{
													Items: &openapi.SchemaRef{
														Value: &openapi.Schema{
															Type: &openapi.Types{openapi.TypeString},
														},
													},
													Type: &openapi.Types{openapi.TypeArray},
												},
											},
											"unsupported": &openapi.SchemaRef{
												Value: &openapi.Schema{
													Description: "Check strings that could not be evaluated (an invalid 1-part string, a 2-part short form, malformed or non-canonical), as distinct from a deny. Also lists, unevaluated, every check after the 256th and every check longer than 512 bytes; such a string is truncated to its first 512 bytes (on a UTF-8 boundary). Omitted when empty.",
													Items: &openapi.SchemaRef{
														Value: &openapi.Schema{
															Type: &openapi.Types{openapi.TypeString},
														},
													},
													Type: &openapi.Types{openapi.TypeArray},
												},
											},
										},
										Type: &openapi.Types{openapi.TypeObject},
									},
									[]string{"application/json"},
								),
								Description: new("Check strings the caller holds (passed); strings that could not be evaluated are listed separately in unsupported."),
							}),
							openapi.WithStatus(400, &openapi.ResponseRef{
								Ref: ko.RespRefBadRequest,
							}),
							openapi.WithStatus(401, &openapi.ResponseRef{
								Ref: ko.RespRefUnauthorized,
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
						),
						Summary: "Check Entitlements",
						Tags:    []string{"system", "auth"},
					},
					Summary: "Check multiple entitlements",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)
}

func (hh *HostHandler) discoveryHandler(mux *http.ServeMux, registeredPaths map[string]ko.PathInfo) {
	if !hh.IsAuthEnabled() {
		return
	}

	const oauth2path = "/.well-known/oauth-authorization-server"
	mux.HandleFunc("GET "+oauth2path, func(w http.ResponseWriter, r *http.Request) {
		// One RLock over the whole body: the caching headers, serverAddress
		// (hh.scheme) and hh.authConfig are all rewritten by SetHost under the
		// write lock (#254). auth.DiscoveryHandler takes no hh.mu.
		hh.mu.RLock()
		defer hh.mu.RUnlock()
		if hh.applyCachingHeaders(w, r, hh.reconcileTime) {
			return
		}
		issuer := hh.serverAddress(r)
		regEndpoint := ""
		if hh.authConfig != nil && hh.authConfig.DCR.Enabled {
			regEndpoint = issuer + "/-/oauth/register"
		}
		auth.DiscoveryHandler(issuer, regEndpoint)(w, r)
	})
	registeredPaths[oauth2path] = ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: oauth2path,
			Paths: map[string]ko.PathItem{
				oauth2path: {
					Description: "Serve the OAuth 2.0 Authorization Server configuration",
					Get: &openapi.Operation{
						Description: "GET the OAuth 2.0 Authorization Server configuration",
						OperationID: "oauth2-authorization-server-get",
						Responses: openapi.NewResponses(
							openapi.WithName("200", &openapi.Response{
								Content: openapi.NewContentWithSchema(
									&openapi.Schema{
										Format: "json",
										Type:   &openapi.Types{openapi.TypeObject},
									},
									[]string{"application/json"},
								),
								Description: new("OpenID Configuration"),
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
						),
						Summary: "OAuth 2.0 Authorization Server configuration",
						Tags:    []string{"system", "oidc", "auth"},
					},
					Summary: "The OAuth 2.0 Authorization Server configuration",
				},
			},
		},
		Type: ko.SystemPathType,
	}

	const oidcPath = "/.well-known/openid-configuration"
	mux.HandleFunc("GET "+oidcPath, func(w http.ResponseWriter, r *http.Request) {
		// Under the RLock, as the oauth-authorization-server route (#254).
		hh.mu.RLock()
		defer hh.mu.RUnlock()
		if hh.applyCachingHeaders(w, r, hh.reconcileTime) {
			return
		}
		issuer := hh.serverAddress(r)
		regEndpoint := ""
		if hh.authConfig != nil && hh.authConfig.DCR.Enabled {
			regEndpoint = issuer + "/-/oauth/register"
		}
		auth.DiscoveryHandler(issuer, regEndpoint)(w, r)
	})
	registeredPaths[oidcPath] = ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: oidcPath,
			Paths: map[string]ko.PathItem{
				oidcPath: {
					Description: "Serve the OpenID configuration",
					Get: &openapi.Operation{
						Description: "GET the OpenID configuration",
						OperationID: "discovery-get",
						Responses: openapi.NewResponses(
							openapi.WithName("200", &openapi.Response{
								Content: openapi.NewContentWithSchema(
									&openapi.Schema{
										Format: "json",
										Type:   &openapi.Types{openapi.TypeObject},
									},
									[]string{"application/json"},
								),
								Description: new("OpenID Configuration"),
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
						),
						Summary: "OpenID Discovery",
						Tags:    []string{"system", "oidc", "auth"},
					},
					Summary: "The OpenID configuration",
				},
			},
		},
		Type: ko.SystemPathType,
	}
}

func (hh *HostHandler) faviconHandler(mux *http.ServeMux, registeredPaths map[string]ko.PathInfo) {
	const path = "/favicon.ico"
	mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
		// hh.favicon and the caching headers' fields are rewritten by
		// SetHost under the write lock (#254). FaviconHandler takes no hh.mu.
		hh.mu.RLock()
		defer hh.mu.RUnlock()
		if hh.applyCachingHeaders(w, r, hh.reconcileTime) {
			return
		}
		hh.favicon.FaviconHandler(w, r)
	})
	registeredPaths[path] = ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: path,
			Paths: map[string]ko.PathItem{
				path: {
					Description: "The favicon SVG resource",
					Get: &openapi.Operation{
						Description: "GET the favicon SVG",
						OperationID: "favicon-get",
						Responses: openapi.NewResponses(
							openapi.WithName("200", &openapi.Response{
								Content: openapi.NewContentWithSchema(
									&openapi.Schema{
										Format: "xml",
										Type:   &openapi.Types{openapi.TypeString},
									},
									[]string{"image/svg+xml"},
								),
								Description: new("SVG Favicon"),
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
						),
						Summary: "Favicon SVG",
						Tags:    []string{"system", "favicon"},
					},
					Summary: "Favicon SVG resource",
				},
			},
		},
		Type: ko.SystemPathType,
	}
}

func (hh *HostHandler) jwksHandler(mux *http.ServeMux, registeredPaths map[string]ko.PathInfo) {
	if !hh.IsAuthEnabled() {
		return
	}

	const path = "/.well-known/jwks.json"
	mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
		// hh.authConfig.KeyPairs and the caching headers' fields are
		// rewritten by SetHost under the write lock (#254). JWKSHandler takes
		// no hh.mu.
		hh.mu.RLock()
		defer hh.mu.RUnlock()
		if hh.applyCachingHeaders(w, r, hh.reconcileTime) {
			return
		}
		auth.JWKSHandler(hh.authConfig.KeyPairs)(w, r)
	})
	registeredPaths[path] = ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: path,
			Paths: map[string]ko.PathItem{
				path: {
					Description: "Serve the JWT key set",
					Get: &openapi.Operation{
						Description: "GET the JWT key set",
						OperationID: "jwks-get",
						Responses: openapi.NewResponses(
							openapi.WithName("200", &openapi.Response{
								Content: openapi.NewContentWithSchema(
									&openapi.Schema{
										Format: "json",
										Type:   &openapi.Types{openapi.TypeString},
									},
									[]string{"application/json"},
								),
								Description: new("JWKS"),
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
						),
						Summary: "The JWKS",
						Tags:    []string{"system", "jwks", "jwt", "auth"},
					},
					Summary: "The JWT key set",
				},
			},
		},
		Type: ko.SystemPathType,
	}
}

func (hh *HostHandler) loginHandler(mux *http.ServeMux, registeredPaths map[string]ko.PathInfo) {
	if !hh.IsAuthEnabled() {
		return
	}

	const loginPath = "/-/login"
	mux.Handle("GET "+loginPath, compressible(http.HandlerFunc(hh.LoginGet)))
	mux.HandleFunc("POST "+loginPath, hh.LoginPost)

	hh.registerPath(loginPath, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: loginPath,
			Paths: map[string]ko.PathItem{
				loginPath: {
					Description: "Provides the login experience",
					Get: &openapi.Operation{
						Description: "GET the login view",
						OperationID: "login-get",
						Parameters: openapi.Parameters{
							ko.QueryParam("return", "The URL to redirect to after successful login"),
						},
						Responses: openapi.NewResponses(
							openapi.WithName("200", &openapi.Response{
								Content: openapi.NewContentWithSchema(
									&openapi.Schema{
										Format: "html",
										Type:   &openapi.Types{openapi.TypeString},
									},
									[]string{"text/html"},
								),
								Description: new("HTML login page"),
							}),
							openapi.WithStatus(303, &openapi.ResponseRef{
								Ref: ko.RespRefSeeOther,
							}),
							openapi.WithStatus(400, &openapi.ResponseRef{
								Ref: ko.RespRefBadRequest,
							}),
							openapi.WithStatus(404, &openapi.ResponseRef{
								Ref: ko.RespRefNotFound,
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
						),
						Summary: "Get login experience",
						Tags:    []string{"system", "login", "auth"},
					},
					Post: &openapi.Operation{
						Description: "POST to login action",
						OperationID: "login-post",
						Responses: openapi.NewResponses(
							openapi.WithStatus(303, &openapi.ResponseRef{
								Ref: ko.RespRefSeeOther,
							}),
							openapi.WithStatus(400, &openapi.ResponseRef{
								Ref: ko.RespRefBadRequest,
							}),
						),
						Summary: "Login action",
						Tags:    []string{"system", "login", "auth"},
					},
					Summary: "Login experience",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)

	const loginClientRoutePath = "/-/login/{path...}"
	mux.Handle("GET "+loginClientRoutePath, compressible(http.HandlerFunc(hh.LoginGet)))

	hh.registerPath(loginClientRoutePath, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: loginClientRoutePath,
			Paths: map[string]ko.PathItem{
				loginClientRoutePath: {
					Description: "Serves the login page shell for any sub-path beneath /-/login, enabling client-side routing between login views following the @kdex/ui app router pattern.",
					Get: &openapi.Operation{
						Description: "GET the login shell for a client-side route. The captured path is not interpreted server-side; every sub-path returns the same shell and the client router selects the active view from the URL. Because the login page is mounted under the reserved /-/ prefix (the app router's default path separator), a client hosting a router here must configure a data-path-separator that does not contain /-/.",
						OperationID: "login-clientroute-get",
						Parameters: openapi.Parameters{
							ko.WildcardPathParam("path", "Client-side route sub-path (e.g. viewport/appId/appPath); consumed by the @kdex/ui app router, not the server"),
							ko.QueryParam("return", "The URL to redirect to after successful login"),
						},
						Responses: openapi.NewResponses(
							openapi.WithName("200", &openapi.Response{
								Content: openapi.NewContentWithSchema(
									&openapi.Schema{
										Format: "html",
										Type:   &openapi.Types{openapi.TypeString},
									},
									[]string{"text/html"},
								),
								Description: new("HTML login page shell"),
							}),
							openapi.WithStatus(303, &openapi.ResponseRef{
								Ref: ko.RespRefSeeOther,
							}),
							openapi.WithStatus(400, &openapi.ResponseRef{
								Ref: ko.RespRefBadRequest,
							}),
							openapi.WithStatus(404, &openapi.ResponseRef{
								Ref: ko.RespRefNotFound,
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
						),
						Summary: "Get login experience (client-side route)",
						Tags:    []string{"system", "login", "auth"},
					},
					Summary: "Login experience client-side routing",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)

	const logoutPath = "/-/logout"
	mux.HandleFunc("POST "+logoutPath, hh.LogoutPost)

	hh.registerPath(logoutPath, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: logoutPath,
			Paths: map[string]ko.PathItem{
				logoutPath: {
					Description: "Provides the logout experience",
					Post: &openapi.Operation{
						Description: "POST to logout action",
						OperationID: "logout-post",
						Responses: openapi.NewResponses(
							openapi.WithStatus(302, &openapi.ResponseRef{
								Ref: ko.RespRefFound,
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
						),
						Summary: "Logout action",
						Tags:    []string{"system", "logout", "auth"},
					},
					Summary: "Logout experience",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)
}

func (hh *HostHandler) navigationHandler(mux *http.ServeMux, registeredPaths map[string]ko.PathInfo) {
	const path = "/-/navigation/{navKey}/{l10n}/{basePathMinusLeadingSlash...}"
	mux.Handle("GET "+path, compressible(http.HandlerFunc(hh.NavigationGet)))

	hh.registerPath(path, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: path,
			Paths: map[string]ko.PathItem{
				path: {
					Description: "Dynamic HTML navigation components, supporting localization and breadcrumb contexts.",
					Get: &openapi.Operation{
						Description: "GET Dynamic HTML navigation",
						OperationID: "navigation-get",
						Parameters: openapi.Parameters{
							ko.WildcardPathParam("basePathMinusLeadingSlash", "The base path without the leading slash"),
							ko.PathParam("l10n", "The language tag"),
							ko.PathParam("navKey", "The navigation key"),
						},
						Responses: openapi.NewResponses(
							openapi.WithName("200", &openapi.Response{
								Content: openapi.NewContentWithSchema(
									&openapi.Schema{
										Format: "html",
										Type:   &openapi.Types{openapi.TypeString},
									},
									[]string{"text/html"},
								),
								Description: new("HTML navigation fragment"),
							}),
							openapi.WithStatus(400, &openapi.ResponseRef{
								Ref: ko.RespRefBadRequest,
							}),
							openapi.WithStatus(404, &openapi.ResponseRef{
								Ref: ko.RespRefNotFound,
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
						),
						Summary: "Dynamic HTML navigation",
						Tags:    []string{"system", "navigation"},
					},
					Summary: "Dynamic HTML navigation components",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)
}

// notReadyHandlerFunc returns the not-ready (announcement) handler bound to
// lang. Like pageHandlerFunc, the language is fixed at registration time by
// the literal path prefix (or the default, for the bare route) instead of
// resolved per-request from a {l10n} wildcard segment -- so this no longer
// calls GetLang, and the 400 it could return for an unsupported l10n segment
// is gone structurally.
func (hh *HostHandler) notReadyHandlerFunc(lang language.Tag) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		log := logf.FromContext(r.Context())

		hh.mu.RLock()
		defer hh.mu.RUnlock()

		l := lang

		// The language tag in the ETag gives en-CA and fr-CA announcement
		// renders distinct ETags (#43); the host render seed gives any
		// host-wide edit (a packages promotion's importmap, the brand) a
		// new one (#302).
		if hh.applyCachingHeadersWithSeed(w, r, nil, hh.reconcileTime, l.String(), hh.hostRenderSeedLocked()) {
			return
		}

		rendered := hh.renderUtilityPage(
			kdexv1alpha1.AnnouncementUtilityPageType,
			l,
			map[string]any{},
			&hh.Translations,
		)

		if rendered == "" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}

		hh.serveRendered(w, log, l, "announcement", rendered)
	}
}

func (hh *HostHandler) oauthHandler(mux *http.ServeMux, registeredPaths map[string]ko.PathInfo) {
	if !hh.authConfig.IsOIDCEnabled() {
		return
	}

	oauth2 := hh.newOAuth2()
	// Shared with the redirect_uri derivation in internal/auth: the provider
	// compares the registered URI exactly, so the path we serve and the path we
	// send must be the same string by construction.
	const path = auth.OAuthCallbackPath
	mux.HandleFunc("GET "+path, oauth2.OAuthGet)

	// Starts a browser login at the provider, bound to this browser (#234).
	const loginPath = auth.OAuthLoginPath
	mux.HandleFunc("GET "+loginPath, oauth2.OAuthLoginGet)

	hh.registerPath(loginPath, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: loginPath,
			Paths: map[string]ko.PathItem{
				loginPath: {
					Description: "Starts a browser login at the upstream OIDC provider",
					Get: &openapi.Operation{
						Description: "Redirects to the provider with a per-login state, PKCE challenge and nonce, bound to this browser by a cookie the callback requires",
						OperationID: "oauth-login-get",
						Parameters: openapi.Parameters{
							ko.QueryParam("return", "The same-origin path to return to after login"),
							ko.QueryParam("prompt", "OIDC prompt values to pass to the provider (login, consent, select_account)"),
							ko.QueryParam("login_hint", "The account to suggest to the provider"),
						},
						Responses: openapi.NewResponses(
							openapi.WithStatus(302, &openapi.ResponseRef{
								Ref: ko.RespRefFound,
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
						),
						Summary: "Start an OIDC login",
						Tags:    []string{"system", "oauth2", "auth"},
					},
					Summary: "OIDC login start",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)

	hh.registerPath(path, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: path,
			Paths: map[string]ko.PathItem{
				path: {
					Description: "The OAuth2 support endpoint",
					Get: &openapi.Operation{
						Description: "GET OAuth2 Callback",
						OperationID: "oauth-get",
						Parameters: openapi.Parameters{
							ko.QueryParam("code", "The authorization code"),
							ko.QueryParam("state", "The state parameter for CSRF protection"),
						},
						Responses: openapi.NewResponses(
							openapi.WithStatus(303, &openapi.ResponseRef{
								Ref: ko.RespRefSeeOther,
							}),
							openapi.WithStatus(400, &openapi.ResponseRef{
								Ref: ko.RespRefBadRequest,
							}),
							openapi.WithStatus(401, &openapi.ResponseRef{
								Ref: ko.RespRefUnauthorized,
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
						),
						Summary: "OAuth2 Callback",
						Tags:    []string{"system", "oauth2", "auth"},
					},
					Summary: "OAuth2 support",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)
}

func (hh *HostHandler) openapiHandler(mux *http.ServeMux, registeredPaths map[string]ko.PathInfo) {
	const path = "/-/openapi"

	// The document is large (hundreds of KB on a real tenant). DesignMiddleware
	// compresses it for clients that accept gzip or zstd, and adds
	// Vary: Accept-Encoding.
	mux.Handle("GET "+path, compressible(http.HandlerFunc(hh.OpenAPIGet)))

	// Register the path itself so it appears in the spec
	hh.registerPath(path, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: path,
			Paths: map[string]ko.PathItem{
				path: {
					Description: "Serves the generated OpenAPI 3.0 specification for this host.",
					Get: &openapi.Operation{
						Description: "GET OpenAPI 3.0 Spec",
						OperationID: "openapi-get",
						Parameters: openapi.Parameters{
							ko.ArrayQueryParam("path", "Filter by paths"),
							ko.ArrayQueryParam("tag", "Filter by tags"),
							ko.ArrayQueryParam("type", "Filter by path types"),
						},
						Responses: openapi.NewResponses(
							openapi.WithName("200", &openapi.Response{
								Content: openapi.NewContentWithSchema(
									&openapi.Schema{
										AdditionalProperties: openapi.AdditionalProperties{
											Has: new(true),
										},
										Type: &openapi.Types{openapi.TypeObject},
									},
									[]string{"application/json"},
								),
								Description: new("OpenAPI documentation"),
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
						),
						Summary: "OpenAPI 3.0 Spec",
						Tags:    []string{"system", "openapi"},
					},
					Summary: "Generated OpenAPI 3.0 specification",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)
}

func (hh *HostHandler) schemaHandler(mux *http.ServeMux, registeredPaths map[string]ko.PathInfo) {
	const listPath = "/-/schemas"
	mux.HandleFunc("GET "+listPath, hh.SchemaListGet)

	const path = "/-/schemas/{path...}"
	mux.HandleFunc("GET "+path, hh.SchemaGet)

	// Register the schemas list path so it appears in the spec
	hh.registerPath(listPath, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: listPath,
			Paths: map[string]ko.PathItem{
				listPath: {
					Description: "Lists all registered JSON schemas and their URLs.",
					Get: &openapi.Operation{
						Description: "List all schemas",
						OperationID: "schema-list",
						Responses: openapi.NewResponses(
							openapi.WithName("200", &openapi.Response{
								Content: openapi.NewContentWithSchema(
									&openapi.Schema{
										Properties: openapi.Schemas{
											"items": &openapi.SchemaRef{
												Value: &openapi.Schema{
													Items: &openapi.SchemaRef{
														Value: &openapi.Schema{
															Properties: openapi.Schemas{
																"name": &openapi.SchemaRef{
																	Value: &openapi.Schema{
																		Type: &openapi.Types{openapi.TypeString},
																	},
																},
																"urls": &openapi.SchemaRef{
																	Value: &openapi.Schema{
																		Items: openapi.NewSchemaRef("", openapi.NewStringSchema()),
																		Type:  &openapi.Types{openapi.TypeArray},
																	},
																},
															},
															Type: &openapi.Types{openapi.TypeObject},
														},
													},
													Type: &openapi.Types{openapi.TypeArray},
												},
											},
										},
										Type: &openapi.Types{openapi.TypeObject},
									},
									[]string{"application/json"},
								),
								Description: new("Schema list"),
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
						),
						Summary: "Schema List",
						Tags:    []string{"system", "jsonschema", "schema", "openapi"},
					},
					Summary: "List all schemas",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)

	// Register the path itself so it appears in the spec
	hh.registerPath(path, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: path,
			Paths: map[string]ko.PathItem{
				path: {
					Description: "Serves individual JSONschema from the registered OpenAPI specifications. The path should be in the format /-/schemas/{basePath}/{schemaName} (e.g., /-/schemas/v1/users/User) or simply /-/schemas/{schemaName} for a global lookup.",
					Get: &openapi.Operation{
						Description: "GET JSONschema",
						OperationID: "schema-get",
						Parameters: openapi.Parameters{
							ko.WildcardPathParam("path", "The schema path (e.g., v1/users/User or User)"),
						},
						Responses: openapi.NewResponses(
							openapi.WithName("200", &openapi.Response{
								Content: openapi.NewContentWithSchema(
									&openapi.Schema{
										Type: &openapi.Types{openapi.TypeObject},
									},
									[]string{"application/json"},
								),
								Description: new("JSONschema fragment"),
							}),
							openapi.WithStatus(404, &openapi.ResponseRef{
								Ref: ko.RespRefNotFound,
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
						),
						Summary: "JSONschema",
						Tags:    []string{"system", "jsonschema", "schema", "openapi"},
					},
					Summary: "JSONschema Provider",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)
}

// snifferDeprecationLink is the Link a Request Sniffer response carries to
// the issue that removes it in the next minor release.
const snifferDeprecationLink = `<https://github.com/kdex-tech/host-manager/issues/335>; rel="deprecation"`

// snifferDeprecationDate is the Deprecation header value: RFC 9745 (final)
// defines it as a Structured Field Date, "@" and Unix seconds, not the
// draft's "true". 1797984000 is 2026-12-23T00:00:00Z, when the sniffer was
// deprecated (#335).
const snifferDeprecationDate = "@1797984000"

// setSnifferDeprecationHeaders marks a Request Sniffer response deprecated
// (RFC 9745) and links the removal issue (#335).
func setSnifferDeprecationHeaders(h http.Header) {
	h.Set("Deprecation", snifferDeprecationDate)
	h.Add("Link", snifferDeprecationLink)
}

// snifferDeprecated marks every Request Sniffer response deprecated, in the
// RFC 9745 style: the headers are set before the handler runs, so a 304, a
// 404 and every format carry them (#335).
func snifferDeprecated(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		setSnifferDeprecationHeaders(w.Header())
		next(w, r)
	}
}

func (hh *HostHandler) snifferHandler(mux *http.ServeMux, registeredPaths map[string]ko.PathInfo) {
	if hh.sniffer != nil {
		const inspectPath = "/-/sniffer/inspect/{uuid}"
		mux.HandleFunc("GET "+inspectPath, snifferDeprecated(hh.InspectHandler))

		hh.registerPath(inspectPath, ko.PathInfo{
			API: ko.OpenAPI{
				BasePath: inspectPath,
				Paths: map[string]ko.PathItem{
					inspectPath: {
						Description: "Provides inspection dashboard for the Request Sniffer's computed results.",
						Get: &openapi.Operation{
							Description: "GET Sniffer dashboard",
							OperationID: "sniffer-dashboard-get",
							Parameters: openapi.Parameters{
								ko.QueryParam("format", "The output format (e.g., 'text' or 'html')"),
								ko.PathParam("uuid", "The request UUID"),
							},
							Responses: openapi.NewResponses(
								openapi.WithName("200", &openapi.Response{
									Description: new("Dashboard"),
									Content: openapi.NewContentWithSchema(
										&openapi.Schema{
											Format: "text",
											Type:   &openapi.Types{openapi.TypeString},
										},
										[]string{"text/plain"},
									),
								}),
								openapi.WithName("200", &openapi.Response{
									Description: new("Dashboard"),
									Content: openapi.NewContentWithSchema(
										&openapi.Schema{
											Format: "html",
											Type:   &openapi.Types{openapi.TypeString},
										},
										[]string{"text/html"},
									),
								}),
								openapi.WithStatus(404, &openapi.ResponseRef{
									Ref: ko.RespRefNotFound,
								}),
								openapi.WithStatus(500, &openapi.ResponseRef{
									Ref: ko.RespRefInternalServerError,
								}),
							),
							Summary: "Sniffer Dashboard",
							Tags:    []string{"system", "sniffer", "dashboard"},
						},
						Summary: "Provides inspection dashboard",
					},
				},
			},
			Type: ko.SystemPathType,
		}, registeredPaths)

		const docsPath = "/-/sniffer/docs"
		docs := hh.sniffer.DocsHandler
		mux.HandleFunc("GET "+docsPath, snifferDeprecated(func(w http.ResponseWriter, r *http.Request) {
			// The docs page is host HTML too (#253). The sniffer package
			// cannot reach hh, so the headers are set here, before
			// DocsHandler runs, which keeps them on its 304 as well.
			hh.mu.RLock()
			hh.setPageSecurityHeadersLocked(w)
			hh.mu.RUnlock()
			docs(w, r)
		}))

		hh.registerPath(docsPath, ko.PathInfo{
			API: ko.OpenAPI{
				BasePath: docsPath,
				Paths: map[string]ko.PathItem{
					docsPath: {
						Description: "Provides Markdown documentation for the Request Sniffer's supported headers and behaviors.",
						Get: &openapi.Operation{
							Description: "GET Sniffer Docs",
							OperationID: "sniffer-docs-get",
							Parameters:  openapi.Parameters{},
							Responses: openapi.NewResponses(
								openapi.WithName("200", &openapi.Response{
									Description: new("Markdown"),
									Content: openapi.NewContentWithSchema(
										&openapi.Schema{
											Format: "markdown",
											Type:   &openapi.Types{openapi.TypeString},
										},
										[]string{"text/markdown"},
									),
								}),
								openapi.WithStatus(500, &openapi.ResponseRef{
									Ref: ko.RespRefInternalServerError,
								}),
							),
							Summary: "Sniffer Docs",
							Tags:    []string{"system", "sniffer", "docs"},
						},
						Summary: "Request Sniffer Documentation",
					},
				},
			},
			Type: ko.SystemPathType,
		}, registeredPaths)
	}
}

func (hh *HostHandler) stateHandler(mux *http.ServeMux, registeredPaths map[string]ko.PathInfo) {
	const path = "/-/state/"
	mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
		authContext, ok := auth.GetAuthContext(r.Context())
		if !ok {
			// The purest Unauthenticated row there is: no credential was
			// presented at all. This answered a bare 401, which violates
			// RFC 7235 (a 401 MUST carry a challenge) and the contract's
			// own "every 401 carries a challenge" constraint.
			denial.Write(w, r, denial.Opts{
				Outcome: denial.Unauthenticated,
				Issuer:  hh.issuerAddress(),
			})
			return
		}

		log := logf.FromContext(r.Context())

		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(authContext); err != nil {
			log.Error(err, "failed to encode claims")
			http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		}
	})

	hh.registerPath(path, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: path,
			Paths: map[string]ko.PathItem{
				path: {
					Description: "Returns the current authenticated session state (claims) without requiring the client to parse the JWT.",
					Get: &openapi.Operation{
						Description: "GET authenticated session state",
						OperationID: "state-get",
						Responses: openapi.NewResponses(
							openapi.WithName("200", &openapi.Response{
								Content: openapi.NewContentWithSchema(
									&openapi.Schema{
										Format: "json",
										Type:   &openapi.Types{openapi.TypeObject},
									},
									[]string{"application/json"},
								),
								Description: new("Current session claims"),
							}),
							openapi.WithStatus(401, &openapi.ResponseRef{
								Ref: ko.RespRefUnauthorized,
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
						),
						Summary: "Authenticated session state",
						Tags:    []string{"system", "state", "auth"},
					},
					Summary: "The current authenticated session state (claims)",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)
}

func (hh *HostHandler) tokenHandler(mux *http.ServeMux, registeredPaths map[string]ko.PathInfo) {
	if !hh.IsAuthEnabled() {
		return
	}

	oauth2 := hh.newOAuth2()
	const path = crdsopenapi.TokenPath
	mux.HandleFunc("POST "+path, oauth2.OAuth2TokenHandler)
	hh.registerPath(path, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: path,
			Paths: map[string]ko.PathItem{
				path: {
					Description: "The OAuth2 token endpoint",
					Post: &openapi.Operation{
						Description: "POST to exchange credentials for a token",
						OperationID: "token-post",
						RequestBody: &openapi.RequestBodyRef{
							Value: &openapi.RequestBody{
								Content: openapi.Content{
									"application/x-www-form-urlencoded": &openapi.MediaType{
										Schema: &openapi.SchemaRef{
											Value: &openapi.Schema{
												Properties: openapi.Schemas{
													"client_id": &openapi.SchemaRef{
														Value: &openapi.Schema{
															Type: &openapi.Types{openapi.TypeString},
														},
													},
													"client_secret": &openapi.SchemaRef{
														Value: &openapi.Schema{
															Type: &openapi.Types{openapi.TypeString},
														},
													},
													"code": &openapi.SchemaRef{
														Value: &openapi.Schema{
															Type: &openapi.Types{openapi.TypeString},
														},
													},
													"grant_type": &openapi.SchemaRef{
														Value: &openapi.Schema{
															Type: &openapi.Types{openapi.TypeString},
														},
													},
													"password": &openapi.SchemaRef{
														Value: &openapi.Schema{
															Type: &openapi.Types{openapi.TypeString},
														},
													},
													"redirect_uri": &openapi.SchemaRef{
														Value: &openapi.Schema{
															Type: &openapi.Types{openapi.TypeString},
														},
													},
													"scope": &openapi.SchemaRef{
														Value: &openapi.Schema{
															Type: &openapi.Types{openapi.TypeString},
														},
													},
													"username": &openapi.SchemaRef{
														Value: &openapi.Schema{
															Type: &openapi.Types{openapi.TypeString},
														},
													},
												},
												Required: []string{"grant_type", "client_id"},
												Type:     &openapi.Types{openapi.TypeObject},
											},
										},
									},
								},
								Description: "Token request body",
							},
						},
						Responses: openapi.NewResponses(
							openapi.WithName("200", &openapi.Response{
								Content: openapi.NewContentWithSchema(
									&openapi.Schema{
										Format: "json",
										Type:   &openapi.Types{openapi.TypeObject},
									},
									[]string{"application/json"},
								),
								Description: new("Token Response"),
							}),
							openapi.WithStatus(400, &openapi.ResponseRef{
								Ref: ko.RespRefBadRequest,
							}),
							openapi.WithStatus(401, &openapi.ResponseRef{
								Ref: ko.RespRefUnauthorized,
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
						),
						Summary: "OAuth2 Token",
						Tags:    []string{"system", "oauth2", "auth"},
					},
					Summary: "The OAuth2 token endpoint",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)
}

func (hh *HostHandler) translationHandler(mux *http.ServeMux, registeredPaths map[string]ko.PathInfo) {
	const path = "/-/translation/{l10n}"
	mux.Handle("GET "+path, compressible(http.HandlerFunc(hh.TranslationGet)))

	hh.registerPath(path, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: path,
			Paths: map[string]ko.PathItem{
				path: {
					Description: "Provides localization keys and their translated values for a given language tag as JSON.",
					Get: &openapi.Operation{
						Description: "GET localization keys and their translated values",
						OperationID: "translation-get",
						Parameters: openapi.Parameters{
							ko.ArrayQueryParam("key", "Filter by specific translation keys"),
							ko.PathParam("l10n", "The language tag"),
						},
						Responses: openapi.NewResponses(
							openapi.WithName("200", &openapi.Response{
								Description: new("JSON translation map"),
								Content: openapi.NewContentWithSchema(
									&openapi.Schema{
										AdditionalProperties: openapi.AdditionalProperties{
											Has: new(true),
										},
										Type: &openapi.Types{openapi.TypeObject},
									},
									[]string{"application/json"},
								),
							}),
							openapi.WithStatus(400, &openapi.ResponseRef{
								Ref: ko.RespRefBadRequest,
							}),
							openapi.WithStatus(500, &openapi.ResponseRef{
								Ref: ko.RespRefInternalServerError,
							}),
						),
						Summary: "Localization keys and their translated values",
						Tags:    []string{"system", "translation", "localization"},
					},
					Summary: "Localization keys and their translated values",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)
}
