package host

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/go-logr/logr"
	entitlements "github.com/kdex-tech/entitlements/go"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/host/ico"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
	"github.com/kdex-tech/host-manager/internal/page"
	"github.com/kdex-tech/host-manager/internal/sniffer"
	"golang.org/x/sync/singleflight"
	"golang.org/x/text/language"
	"golang.org/x/text/message/catalog"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	kdexUIMetaTemplate = `<meta
	name="kdex-ui"
	data-navigation-endpoint="/-/navigation/{name}/{l10n}/{basePathMinusLeadingSlash...}"
	data-openapi-endpoint="/-/openapi"
	data-page-basepath="%s"
	data-path-check="/-/check"
	data-path-login="/-/login"
	data-path-logout="/-/logout"
	data-path-patternpath="%s"
	data-path-state="/-/state"
	data-path-separator="/-/"
	data-path-translations="/-/translation/{l10n}"
	/>
	`
)

// PageDenialMode selects how the page gate renders FORBIDDEN to a browser.
// It governs the HTML rendering ONLY -- a non-HTML caller gets 403 in every
// mode, because the knob is about presentation, not about the contract.
type PageDenialMode string

const (
	// PageDenialDiscover sends a browser to the first page it can reach,
	// carrying ?denied=<path>. Preserves the behaviour that predates the
	// denial contract. Default.
	PageDenialDiscover PageDenialMode = "discover"
	// PageDenialForbid renders the 403 error page instead.
	PageDenialForbid PageDenialMode = "forbid"
)

// PageDenialModes is every value --page-denial-mode accepts.
var PageDenialModes = []PageDenialMode{PageDenialDiscover, PageDenialForbid}

// IsValid reports whether m is a recognised mode. Callers that ACCEPT a mode
// from an operator must check this and refuse to start otherwise:
// SetPageDenialMode's coercion resolves an unrecognised value to the LESS
// strict mode, so a typo would otherwise buy the opposite of what was asked
// for with no diagnostic anywhere.
func (m PageDenialMode) IsValid() bool {
	return slices.Contains(PageDenialModes, m)
}

// ProxyTimeouts holds the http.Transport timeout knobs used when proxying
// to KDexFunction backends. Zero-value fields fall back to defaults at
// transport-construction time (see newProxyTransport in proxy.go), so
// callers can leave any subset unset.
type ProxyTimeouts struct {
	// DialTimeout caps the connection-establishment phase (TCP + TLS).
	DialTimeout time.Duration
	// ResponseHeaderTimeout caps the wait between sending the request and
	// receiving the first response byte from the backend. This is the knob
	// that matters for scale-from-zero Knative cold starts.
	ResponseHeaderTimeout time.Duration
	// IdleConnTimeout caps how long an unused keep-alive connection lingers
	// in the transport's pool before being closed.
	IdleConnTimeout time.Duration
}

type HostHandler struct {
	Mux          *http.ServeMux
	Name         string
	Namespace    string
	Pages        *page.PageStore
	Translations Translations

	analysisCache *AnalysisCache
	authChecker   interface {
		CalculateRequirements(string, string, []kdexv1alpha1.SecurityRequirement, ...string) ([]kdexv1alpha1.SecurityRequirement, error)
		CheckAccess(context.Context, string, string, []kdexv1alpha1.SecurityRequirement, ...string) (bool, error)
		BindRequirements(entitlements.ParsedRequirements, entitlements.Binding) (entitlements.ParsedRequirements, error)
		GetParsedEntitlements(context.Context) entitlements.ParsedEntitlements
		HeldForDominance(context.Context) []string
		HoldsScope(context.Context, string) bool
		HoldsScopeParsed(entitlements.ParsedEntitlements, string) bool
		ParseRequirements([]kdexv1alpha1.SecurityRequirement) entitlements.ParsedRequirements
		VerifyResourceParsedEntitlements(string, string, entitlements.ParsedEntitlements, entitlements.ParsedRequirements, ...string) (bool, error)
	}
	authConfig       *auth.Config
	authExchanger    *auth.Exchanger
	cacheManager     cache.CacheManager
	checksum         string
	client           client.Client
	defaultLanguage  string
	favicon          *ico.Ico
	functions        []kdexv1alpha1.KDexFunction
	fnCache          *functionCache
	functionHandlers map[string]*KDexFunctionHandler
	host             *kdexv1alpha1.KDexHostSpec
	// renderDigest and textDigest are hostRenderInputs' digests; see there.
	// refreshRenderDigestsLocked publishes them under hh.mu.Lock.
	renderDigest string
	textDigest   string
	// migrationStarted, when set (tests only), runs at the start of each
	// migrateInBackground goroutine, before it takes hh.mu.RLock.
	migrationStarted           func()
	hostScopePackageReferences []kdexv1alpha1.PackageReference
	hstsValue                  string
	importmap                  string
	log                        logr.Logger
	mu                         sync.RWMutex
	openapiBuilder             ko.Builder
	pageDenialMode             PageDenialMode
	pathsCollectedInReconcile  map[string]ko.PathInfo
	proxyTimeouts              ProxyTimeouts
	reconcileTime              time.Time
	// roleBindingsMu guards roleBindingsDigest and roleBindingsSince: the
	// binding table digest /-/rolebindings last served and when it first did
	// (roleBindingsLastModified).
	roleBindingsMu     sync.Mutex
	roleBindingsDigest string
	roleBindingsSince  time.Time
	// registeredPaths is what /-/openapi, the catalog and the names route
	// serve. Replace it ONLY via publishRegisteredPathsLocked and never
	// mutate it in place: published is derived from it there, once per
	// generation, and an edit that bypasses publish is never seen by the
	// catalog or the listing index.
	registeredPaths map[string]ko.PathInfo
	// registeredPathsGen counts publishRegisteredPathsLocked calls, and
	// published is everything derived from that generation (publishedSet).
	// Both are guarded by hh.mu.
	registeredPathsGen  uint64
	published           *publishedSet
	registerLimiter     *registerLimiter
	registerLimiterOnce sync.Once
	scheme              string
	scripts             []kdexv1alpha1.ScriptDef
	sniffer             interface {
		Analyze(*http.Request) (*sniffer.AnalysisResult, error)
		DocsHandler(http.ResponseWriter, *http.Request)
	}
	// pageSetDigest is computePageSetDigest over tree, and tree is the page
	// index every page tree is built from. RebuildMux publishes both
	// together under hh.mu.Lock, so a tree always matches the digest a
	// render's cache key carries. A render that reads the whole page tree
	// (a text page's .PageMap, a navigation fragment) folds the digest into
	// its cache key and ETag (treeSeed), so adding, removing, relabeling,
	// re-parenting or gating ANY page invalidates it: the host checksum the
	// caches cycle on does not move for a page change (#283).
	pageSetDigest string
	tree          pageIndex
	// pageRenders coalesces concurrent cache-miss renders of one page cache
	// key into one render, and pageMigrations makes at most one background
	// stale-entry migration run per key (#285). Zero values are ready.
	pageRenders          singleflight.Group
	pageMigrations       sync.Map
	routeCollisions      []RouteCollision
	unbindablePages      []string
	unbindableHostLevel  bool
	status               *kdexv1alpha1.KDexObjectStatus
	themeAssets          []kdexv1alpha1.Asset
	translationResources map[string]kdexv1alpha1.KDexTranslationSpec
	translationOrder     []string
	utilityPages         map[kdexv1alpha1.KDexUtilityPageType]page.PageHandler

	// Mux rebuild state (#325).
	//
	// rebuilds debounces the store setters' mux rebuilds and retries a
	// failed one. NewHostHandler always sets it; a HostHandler literal in a
	// test has none, and its nil-safe methods then do nothing.
	rebuilds *rebuildScheduler
	// translationsVersion counts changes to translationResources; with the
	// default language and translationOrder it keys builtTranslations, the
	// catalog the last rebuild built. pageRequirementsCache is each page's
	// parse from the last rebuild. Both are read by the rebuild snapshot
	// and replaced only by its publish (rebuildMuxNow).
	translationsVersion   uint64
	builtTranslations     *builtTranslations
	pageRequirementsCache map[string]pageRequirementsEntry
	// onParseFunctionOps and onNewTranslations, when set (tests only), run
	// on every parseFunctionOps call and every translation catalog build,
	// so a test can count them.
	onParseFunctionOps func(*kdexv1alpha1.KDexFunction)
	onNewTranslations  func()
}

// FunctionRouteOwnerPrefix prefixes a KDexFunction's name when it is a
// RouteCollision's WinnerName or LoserName, telling it apart from a page.
const FunctionRouteOwnerPrefix = "KDexFunction/"

// RouteCollision records a page registration refused during the most recent
// RebuildMux because a DIFFERENT, earlier-claimed page already owns the
// literal "METHOD /path" ServeMux pattern it wanted.
//
// This is the enumerated-per-language-prefix collision class: replacing the
// old "/{l10n}" wildcard with one literal route per supported language means
// a page whose basePath equals "/<lang>" (or "/<lang>/...") produces the
// SAME pattern as another, independently-authored page's own language-
// prefixed route. E.g. with "en" (default) and "fr" supported, the home page
// (basePath "/") registers "GET /fr/{$}" as its French route, and a page at
// basePath "/fr" registers its bare route at "GET /fr" but its legacy slash
// redirect at that same "GET /fr/{$}" pattern, which collides.
//
// The winner is whichever page registration-time ordering (basePath-sorted,
// see rebuildMuxSnapshot) processes first; the loser's route is refused
// outright rather than silently served or silently dropped -- see
// RouteCollisions.
//
// A KDexFunction route is refused the same way (see registerFunctionRoutes):
// functions register after every page, so a function pattern that ServeMux
// reports as conflicting with an already-registered route loses. ServeMux
// conflicts are not exact-pattern equality (e.g. "/x/v1/" conflicts with
// "GET /x/{path...}"), so such a collision also carries ConflictingPattern.
// Function owners are named FunctionRouteOwnerPrefix + the function's name.
type RouteCollision struct {
	// Pattern is the ServeMux pattern whose registration was refused: the
	// "METHOD /path" pattern both pages wanted, or the function's pattern.
	Pattern string
	// ConflictingPattern is the already-registered pattern a refused
	// function pattern conflicts with, when the build tracked it. Empty for a
	// page-vs-page collision (the pattern is Pattern itself) and when the
	// conflicting route is untracked (a built-in system route), in which case
	// WinnerName is empty too.
	ConflictingPattern string
	// WinnerName / WinnerBasePath identify the page (or function) that keeps
	// the route.
	WinnerName     string
	WinnerBasePath string
	// LoserName / LoserBasePath identify the page (or function) whose
	// registration for Pattern was refused.
	LoserName     string
	LoserBasePath string
}

// RouteCollisions returns the route collisions (page-vs-page, and refused
// KDexFunction routes) detected by the most recent RebuildMux. Empty when
// none were found. Callers (e.g. the
// KDexInternalHost reconciler) use this to surface a Degraded status
// condition -- registration itself never silently serves or drops a
// colliding route without recording it here.
func (hh *HostHandler) RouteCollisions() []RouteCollision {
	hh.mu.RLock()
	defer hh.mu.RUnlock()
	return slices.Clone(hh.routeCollisions)
}

// UnbindablePages returns, from the most recent RebuildMux, the pages whose
// own security requirement declares a {placeholder} a page cannot bind, in
// name order, and whether the host-level requirement (the fallback of every
// page without its own) does. Each such page still denies every caller (the
// fail-closed deny is unchanged); the KDexInternalHost reconciler reports
// them on the Degraded condition (#196).
func (hh *HostHandler) UnbindablePages() (pages []string, hostLevel bool) {
	hh.mu.RLock()
	defer hh.mu.RUnlock()
	return slices.Clone(hh.unbindablePages), hh.unbindableHostLevel
}

type HostStatus string

const (
	HostStatusInitializing HostStatus = "Initializing"
	HostStatusReady        HostStatus = "Ready"
	HostStatusDegraded     HostStatus = "Degraded"
	HostStatusProgressing  HostStatus = "Progressing"
)

func NewHostHandler(c client.Client, name string, namespace string, log logr.Logger, cacheManager cache.CacheManager) *HostHandler {
	return newHostHandler(c, name, namespace, log, cacheManager, realRebuildClock{})
}

// newHostHandler is NewHostHandler with the rebuild scheduler on clock;
// tests pass a fake one.
func newHostHandler(c client.Client, name string, namespace string, log logr.Logger, cacheManager cache.CacheManager, clock rebuildClock) *HostHandler {
	hh := &HostHandler{
		Mux:          nil,
		Name:         name,
		Namespace:    namespace,
		Pages:        nil,
		Translations: Translations{},

		analysisCache:              NewAnalysisCache(),
		authConfig:                 nil,
		authExchanger:              nil,
		cacheManager:               cacheManager,
		client:                     c,
		defaultLanguage:            "en",
		favicon:                    nil,
		functions:                  []kdexv1alpha1.KDexFunction{},
		functionHandlers:           map[string]*KDexFunctionHandler{},
		host:                       nil,
		hostScopePackageReferences: []kdexv1alpha1.PackageReference{},
		importmap:                  "",
		log:                        log,
		pathsCollectedInReconcile:  map[string]ko.PathInfo{},
		reconcileTime:              time.Now(),
		registeredPaths:            map[string]ko.PathInfo{},
		scheme:                     "",
		scripts:                    []kdexv1alpha1.ScriptDef{},
		themeAssets:                []kdexv1alpha1.Asset{},
		translationResources:       map[string]kdexv1alpha1.KDexTranslationSpec{},
		utilityPages:               map[kdexv1alpha1.KDexUtilityPageType]page.PageHandler{},
	}

	translations, err := NewTranslations(hh.defaultLanguage, map[string]kdexv1alpha1.KDexTranslationSpec{}, nil)
	if err != nil {
		panic(err)
	}

	hh.Translations = *translations
	hh.rebuilds = hh.schedulerOn(clock)
	hh.Pages = page.NewPageStore(
		name,
		hh.storeChanged,
		hh.log.WithName("pages"),
	)
	hh.RebuildMux()
	return hh
}

// SetProxyTimeouts replaces the HostHandler's proxy transport timeouts.
// Method-chain return makes it composable with NewHostHandler. Zero-valued
// fields fall back to defaults inside newProxyTransport.
func (hh *HostHandler) SetProxyTimeouts(t ProxyTimeouts) *HostHandler {
	hh.proxyTimeouts = t
	return hh
}

// SetPageDenialMode replaces the HostHandler's page-denial rendering mode.
// An empty or unrecognised value resolves to PageDenialDiscover.
//
// This coercion is a SAFETY NET, not the validation. It resolves to the LESS
// strict mode, so an operator typo reaching here would silently buy the
// opposite of what was asked for -- which is why cmd/main.go refuses to start
// on anything that is not exactly "discover" or "forbid", and why a coercion
// that does happen is logged at V(0): reaching it means something bypassed
// that check.
func (hh *HostHandler) SetPageDenialMode(m PageDenialMode) *HostHandler {
	if m != PageDenialForbid && m != PageDenialDiscover {
		hh.log.V(0).Info("unrecognised page denial mode; coercing to the default",
			"value", string(m), "coercedTo", string(PageDenialDiscover))
	}
	if m != PageDenialForbid {
		m = PageDenialDiscover
	}
	hh.pageDenialMode = m
	return hh
}

type Translations struct {
	catalog *catalog.Builder
	// digest is a hash of the catalog's sources (NewTranslations' inputs):
	// it moves with any language or string the catalog serves.
	digest  string
	keys    []string
	skipped []SkippedTranslationValue
}

// SkippedTranslationValue is a translation value NewTranslations left out of
// the catalog because it does not compile (e.g. "Price: ${").
type SkippedTranslationValue struct {
	Translation string
	Lang        string
	Key         string
	Err         error
}

func (t *Translations) Catalog() *catalog.Builder {
	return t.catalog
}

// Digest identifies the catalog's contents; see hostRenderInputs.
func (t *Translations) Digest() string {
	return t.digest
}

func (t *Translations) Keys() []string {
	return t.keys
}

// Skipped returns the values left out of the catalog because they do not
// compile; each key falls back as if that value were absent.
func (t *Translations) Skipped() []SkippedTranslationValue {
	return t.skipped
}

func (t *Translations) Languages() []language.Tag {
	return t.catalog.Languages()
}

type functionHandler struct {
	// name is the KDexFunction's name, carried into a RouteCollision (as
	// "KDexFunction/<name>") when one of its routes is refused.
	name     string
	basePath string
	handler  http.Handler
}

type KDexFunctionHandler struct {
	Function           *kdexv1alpha1.KDexFunction
	Handler            http.Handler
	parsedRequirements map[string]entitlements.ParsedRequirements
	// bindingSpecs holds each route's x-entitlement-binding declaration, keyed
	// identically to parsedRequirements (method + " " + pattern). Parsed once at
	// mux-build, not per request. A route with no declaration is absent, and its
	// placeholders (if any) bind by path identity match.
	bindingSpecs map[string]bindingSpec
	// invalidBindings holds the routes whose binding is refused at build:
	// a malformed x-entitlement-binding, or a placeholder used in both a
	// contextual and a 3-segment requirement. Such a route binds nothing:
	// falling back to the same-named path parameter would bind a source the
	// author did not declare. The value is the build-time cause, logged
	// again with each request's 500.
	invalidBindings map[string]bindingFault
	// contextualKeys holds, per route (keyed like parsedRequirements), the
	// placeholder keys its requirements use in a contextual requirement.
	// Those bind canonically encoded (canonicalizeContextual, #277). A route
	// with none is absent.
	contextualKeys map[string]map[string]struct{}
	// declaredOps is every operation the spec explicitly declares, keyed
	// method + " " + pattern, whether or not it declares security. It is the
	// source of truth for what is declared; parsedRequirements holds only the
	// secured subset. See operationKey.
	declaredOps map[string]struct{}
	// declaredMethods maps a declared pattern to every method a request may
	// use on it: each one operationKey resolves (so HEAD wherever GET is
	// declared). A request whose pattern is in this map but whose method is
	// not is a route the function never declared: there are no requirements
	// to apply to it, so it is REFUSED (405) rather than admitted under the
	// empty-requirements fall-through, which gated it on identity alone. A
	// request matching no declared pattern never gets this far: it is
	// answered 404 before the lookup (#293).
	declaredMethods map[string][]string
	patternMux      *http.ServeMux
	// secured is set at handler-build time when the function declares at
	// least one operation, with or without a security block: the gate checks
	// every declared operation, one with no security block against the
	// function-level grant. It opts the per-function handler into the
	// PASETO->authContext bridge for a PAT presented on the Authorization
	// header (`bearer` is the scheme for every host-issued credential), so a
	// PAT there is bridged wherever the gate runs, whatever schemes the
	// function declares (#331). Only a request carrying a PAT-looking
	// credential pays a PASETO validation, so the global hot path and
	// JWT/cookie callers pay none (#103).
	secured bool
	// acceptsAPIKey is set at handler-build time when at least one operation
	// on the function's API declares an apiKey* security scheme (apiKeyCookie /
	// apiKeyHeader / apiKeyQuery). It is the opt-in for the OTHER PAT
	// locations -- the X-API-TOKEN cookie and header and the api_token query --
	// which the bridge reads only then, and it admits the host audience. It
	// also lets a host-audience PAT satisfy oauth2-only alternatives
	// (mirrorsOAuth2). See kdex-tech/host-manager#103.
	acceptsAPIKey bool
	// acceptsBearer is set at handler-build time when at least one operation
	// declares the bearer scheme. On an oauth2-protected function it admits
	// the host audience beside the resource audience, for the bearer
	// alternatives only; a function that is not oauth2-protected admits the
	// host audience either way (patAudiences).
	acceptsBearer bool
	// oauth2Protected is set at handler-build time when this function declares the
	// built-in "oauth2" security scheme on any operation. A PAT is then
	// validated first against the function's RESOURCE audience (oauth2Resource),
	// enforcing RFC 8707 audience binding at the gate; the host audience is
	// admitted too only when the function also declares bearer or apiKey*.
	oauth2Protected bool
	// oauth2Resource is the RFC 8707 resource URI (issuer + basePath) a PAT must
	// be bound to for this oauth2-protected function. Empty when not protected.
	oauth2Resource string
	// validatorOverride, when set, replaces the TokenManager the bridge
	// validates PATs with. Tests only, to count the validations a request
	// costs; nil in production, where the bridge uses
	// authConfig.TokenManager.
	validatorOverride patValidator
	// oauth2Scopes is the de-duplicated union of the oauth2 scheme's scopes
	// across this function's operations -- the same union
	// oauth2ProtectedResources() already computes. Named in an
	// insufficient_scope challenge so a client can step up rather than
	// dead-end. Empty when the function is not oauth2-protected.
	oauth2Scopes []string
	// issuer is the host's issuer address, captured at handler-build time.
	issuer string
	// asToolsEnabled opts this (oauth2-protected) MCP function into the AS tool
	// augmentation: a tools/call for an AS-provided tool is answered locally and
	// never forwarded, and tools/list responses gain that tool's descriptor.
	//
	// It currently covers BOTH mint_token and whoami (see whoami.go), and is
	// still driven by spec.auth.mintToken.enabled -- so disabling mint_token
	// also removes whoami. That coupling is deliberate for now (they are peers
	// on one interception path and share one splice) but it is NOT obvious from
	// the CR field name, so an operator turning mint_token off should expect
	// whoami to disappear with it.
	asToolsEnabled bool
}

func (h *KDexFunctionHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.Handler.ServeHTTP(w, r)
}

type pageRender struct {
	ph page.PageHandler
	// rewrite / rewriteFound carry a rewrite-mode page's target as resolved
	// for this snapshot (#217); zero for every other page.
	rewrite      rewriteTarget
	rewriteFound bool
}
