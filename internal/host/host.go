package host

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	openapi "github.com/getkin/kin-openapi/openapi3"
	entitlements "github.com/kdex-tech/entitlements/go"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/host/ico"
	kdexhttp "github.com/kdex-tech/host-manager/internal/http"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
	"github.com/kdex-tech/host-manager/internal/page"
	"github.com/kdex-tech/host-manager/internal/sniffer"
	"github.com/kdex-tech/host-manager/internal/utils"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	"kdex.dev/crds/render"
)

func (hh *HostHandler) AddOrUpdateTranslation(name string, translation *kdexv1alpha1.KDexTranslationSpec) {
	if translation == nil {
		return
	}
	hh.log.V(3).Info("add or update translation", "translation", name)

	hh.mu.Lock()
	// A reconcile woken by a KDexInternalHost status write hands back the
	// spec already stored: nothing to rebuild (#325).
	if old, ok := hh.translationResources[name]; ok && reflect.DeepEqual(old, *translation) {
		hh.mu.Unlock()
		return
	}
	hh.translationResources[name] = *translation
	hh.translationsVersion++
	hh.mu.Unlock()
	hh.requestRebuild()
}

// SetTranslationOrder records the catalog write order nexus publishes in
// KDexInternalHost.spec.internalTranslationRefs (lowest precedence first). It
// does not rebuild: it is set immediately before SetHost, which rebuilds.
func (hh *HostHandler) SetTranslationOrder(order []string) {
	hh.mu.Lock()
	defer hh.mu.Unlock()
	hh.translationOrder = slices.Clone(order)
}

func (hh *HostHandler) AddOrUpdateUtilityPage(ph page.PageHandler) {
	if ph.UtilityPage == nil {
		return
	}
	hh.log.V(3).Info("add or update utility page", "name", ph.Name, "type", ph.UtilityPage.Type)
	hh.mu.Lock()
	// Unchanged (see PageHandler.SameInput): keep the stored handler and
	// skip the rebuild (#325).
	old, ok := hh.utilityPages[ph.UtilityPage.Type]
	if ok && old.SameInput(ph) {
		hh.mu.Unlock()
		return
	}
	hh.utilityPages[ph.UtilityPage.Type] = ph
	hh.mu.Unlock()
	hh.storeChanged(ok && old.NarrowsAccess(ph))
}

func (hh *HostHandler) FootScriptToHTML(handler page.PageHandler) string {
	var buffer bytes.Buffer
	separator := ""

	for _, script := range hh.scripts {
		buffer.WriteString(separator)
		buffer.WriteString(script.ToFootTag())
		separator = "\n"
	}
	for _, script := range handler.Scripts {
		buffer.WriteString(separator)
		buffer.WriteString(script.ToFootTag())
		separator = "\n"
	}

	return buffer.String()
}

func (hh *HostHandler) GetCacheManager() cache.CacheManager {
	return hh.cacheManager
}

// GetOpenAPIBuilder returns the host's OpenAPI builder. It takes hh.mu.RLock,
// so it is for callers that do NOT hold hh.mu (the controllers); a handler
// already holding the RLock uses openAPIBuilderLocked instead.
func (hh *HostHandler) GetOpenAPIBuilder() *ko.Builder {
	hh.mu.RLock()
	defer hh.mu.RUnlock()

	return hh.openAPIBuilderLocked()
}

// openAPIBuilderLocked is GetOpenAPIBuilder for a caller that already holds
// hh.mu (read or write). It never takes the lock: a recursive RLock deadlocks
// against a queued writer.
func (hh *HostHandler) openAPIBuilderLocked() *ko.Builder {
	return &hh.openapiBuilder
}

func (hh *HostHandler) Checksum() string {
	if hh.checksum != "" {
		return hh.checksum
	}

	// Generate a checksum based on the hh.status
	// This is used to invalidate the cache when the host changes
	// We use the hh.status to ensure that the cache is invalidated when the host changes

	if hh.status == nil {
		return ""
	}

	// 1. Extract the keys
	keys := make([]string, 0, len(hh.status.Attributes))
	for k := range hh.status.Attributes {
		keys = append(keys, k)
	}

	// 2. Sort the keys alphabetically
	sort.Strings(keys)

	// 3. Create a hash object
	h := sha256.New()

	// 4. Write the status.ObservedGeneration
	h.Write([]byte(strconv.FormatInt(hh.status.ObservedGeneration, 10)))

	// 5. Write key-value pairs in the sorted order
	for _, k := range keys {
		h.Write([]byte(k))
		h.Write([]byte(hh.status.Attributes[k]))
	}

	return fmt.Sprintf("%x", h.Sum(nil))
}

// pageKeyAndSeedLocked returns a page render's cache key and ETag seed:
// the page's own state (ph.CacheKey / ph.Checksum, which move only with that
// page's observed state, #44), the page-set digest for a body that reads the
// whole page tree (#283), and the host render digest the body is rendered
// from (hostRenderInputs; the text digest for a text-mime page, which renders
// no head). The host digest is what makes a host-wide edit miss every page's
// previous render instead of serving it as a stale hit under a new ETag
// (#302). It serves pages and utility pages alike. Caller holds hh.mu.RLock.
func (hh *HostHandler) pageKeyAndSeedLocked(ph page.PageHandler, l language.Tag) (cacheKey, seed string) {
	digest := hh.renderDigest
	if pageModeOf(ph.Page) == render.PageTypeText {
		digest = hh.textDigest
	}
	cacheKey, seed = ph.CacheKey(l), ph.Checksum()
	if readsPageTree(ph) {
		cacheKey += ":" + hh.pageSetDigest
		seed = hh.treeSeed(seed)
	}
	return cacheKey + ":" + digest, seed + ":" + digest
}

// renderCacheKeyLocked is pageKeyAndSeedLocked's cache key. Caller holds
// hh.mu.RLock.
func (hh *HostHandler) renderCacheKeyLocked(ph page.PageHandler, l language.Tag) string {
	cacheKey, _ := hh.pageKeyAndSeedLocked(ph, l)
	return cacheKey
}

// hostRenderSeedLocked is the ETag seed of a utility render served on its
// own route (login, the not-ready announcement): the host render digest, so
// a host-wide edit moves the ETag even when the reconcile time does not.
// Caller holds hh.mu.RLock.
func (hh *HostHandler) hostRenderSeedLocked() string {
	return hh.renderDigest
}

// hostRenderInputs are the host-wide values a page, utility page or text
// page renders from (l10nRenderer, L10nRender, MetaToString,
// headScriptToHTMLLocked, FootScriptToHTML, ThemeAssetsToString). Their
// digests ride every render's cache key and ETag (pageKeyAndSeedLocked), so
// an edit to any of them misses every previous render.
//
// Any new host-wide input read while rendering a page must be added here.
//
// Deliberately absent: the reconcile time (.LastModified), which moves on
// every SetHost -- keying on it would re-render every page on every
// reconcile, and it is already in every ETag through Last-Modified.
type hostRenderInputs struct {
	// Text inputs: read by every render, text-mime pages included.
	BrandName       string
	Organization    string
	DefaultLanguage string
	// Translations is Translations.Digest(): the catalog's sources, so the
	// language list (.Languages) and every l10n string.
	Translations string

	// Head inputs: read only by an HTML render's head, meta and theme.
	Importmap                  string
	HostScopePackageReferences []kdexv1alpha1.PackageReference
	Scripts                    []kdexv1alpha1.ScriptDef
	ThemeAssets                []kdexv1alpha1.Asset
	HostAssets                 kdexv1alpha1.Assets
}

// digests returns the text digest (the text inputs) and the render digest
// (the text digest plus the head inputs). Both are a hash of a JSON
// encoding: fields in declaration order, map keys sorted, so the digest is
// deterministic.
func (in hostRenderInputs) digests() (text, html string) {
	sum := func(v any) string {
		h := sha256.New()
		// Encoding plain spec structs into a hash does not fail.
		_ = json.NewEncoder(h).Encode(v)
		return fmt.Sprintf("%x", h.Sum(nil))[:16]
	}
	text = sum([]string{in.BrandName, in.Organization, in.DefaultLanguage, in.Translations})
	html = sum(struct {
		Text                       string
		Importmap                  string
		HostScopePackageReferences []kdexv1alpha1.PackageReference
		Scripts                    []kdexv1alpha1.ScriptDef
		ThemeAssets                []kdexv1alpha1.Asset
		HostAssets                 kdexv1alpha1.Assets
	}{text, in.Importmap, in.HostScopePackageReferences, in.Scripts, in.ThemeAssets, in.HostAssets})
	return text, html
}

// refreshRenderDigestsLocked recomputes hh.textDigest and hh.renderDigest
// from the current hh.* state. SetHost calls it after publishing its inputs;
// RebuildMux computes the same digests for its new translations
// (renderInputsLocked) before it publishes anything. Caller holds
// hh.mu.Lock.
func (hh *HostHandler) refreshRenderDigestsLocked() {
	hh.textDigest, hh.renderDigest = hh.renderInputsLocked(&hh.Translations).digests()
}

// renderInputsLocked is hostRenderInputs for the current hh.* state with
// translations as the catalog. Caller holds hh.mu.
func (hh *HostHandler) renderInputsLocked(translations *Translations) hostRenderInputs {
	in := hostRenderInputs{
		BrandName:                  hh.getBrandName(),
		Organization:               hh.getOrganization(),
		DefaultLanguage:            hh.defaultLanguage,
		Translations:               translations.Digest(),
		Importmap:                  hh.importmap,
		HostScopePackageReferences: hh.hostScopePackageReferences,
		Scripts:                    hh.scripts,
		ThemeAssets:                hh.themeAssets,
	}
	if hh.host != nil {
		in.HostAssets = hh.host.Assets
	}
	return in
}

func (hh *HostHandler) GetStatus() HostStatus {
	hh.mu.RLock()
	defer hh.mu.RUnlock()

	if hh.status != nil {
		if hh.status.Conditions == nil {
			return HostStatusDegraded
		}

		if meta.IsStatusConditionTrue(hh.status.Conditions, string(kdexv1alpha1.ConditionTypeReady)) {
			return HostStatusReady
		}
		if meta.IsStatusConditionTrue(hh.status.Conditions, string(kdexv1alpha1.ConditionTypeProgressing)) {
			return HostStatusProgressing
		}
		if meta.IsStatusConditionTrue(hh.status.Conditions, string(kdexv1alpha1.ConditionTypeDegraded)) {
			return HostStatusDegraded
		}
	}

	return HostStatusInitializing
}

// SetStatus publishes the host status the reconcile settled on. It keeps a
// copy, as SetHost does: the reconciler goes on editing its own
// internalHost.Status, and the handler reads its status under hh.mu from
// the readiness probe and every request. Sharing the pointer was a data
// race, and let GetStatus see Ready before the reconcile had finished
// (#325).
func (hh *HostHandler) SetStatus(status *kdexv1alpha1.KDexObjectStatus) {
	copied := status.DeepCopy()
	hh.mu.Lock()
	defer hh.mu.Unlock()
	hh.status = copied
}

// HasHost reports whether SetHost has installed a host yet. The
// KDexInternalHost reconciler's warmupRequeue retries fast only until it
// does.
func (hh *HostHandler) HasHost() bool {
	hh.mu.RLock()
	defer hh.mu.RUnlock()
	return hh.host != nil
}

func (hh *HostHandler) GetUtilityPageHandler(name kdexv1alpha1.KDexUtilityPageType) page.PageHandler {
	hh.mu.RLock()
	defer hh.mu.RUnlock()

	ph, ok := hh.utilityPages[name]
	if !ok {
		return page.PageHandler{}
	}
	return ph
}

// HeadScriptToHTML is headScriptToHTMLLocked for a caller that does NOT hold
// hh.mu (the controller envtest reads a page's head through it). It takes
// hh.mu.RLock, so a caller already holding the lock must use
// headScriptToHTMLLocked: a recursive RLock deadlocks against a queued writer.
func (hh *HostHandler) HeadScriptToHTML(handler page.PageHandler) string {
	hh.mu.RLock()
	defer hh.mu.RUnlock()
	return hh.headScriptToHTMLLocked(handler)
}

// headScriptToHTMLLocked renders a page's head script slot. The caller MUST
// hold hh.mu.RLock: it reads hh.hostScopePackageReferences, hh.importmap and
// hh.scripts, which SetHost rewrites under the write lock.
func (hh *HostHandler) headScriptToHTMLLocked(handler page.PageHandler) string {
	// A page imports only what its own CRs declare (the page handler's refs)
	// plus the host-scope refs (theme and host scriptLibraryRef). The host's
	// full package aggregate is deliberately not used here; it feeds the
	// packages image and the importmap only (#246). The page wins over the
	// host scope on a shared name, and a name is imported once.
	byName := make(map[string]kdexv1alpha1.PackageReference, len(hh.hostScopePackageReferences)+len(handler.PackageReferences))
	for _, pr := range hh.hostScopePackageReferences {
		byName[pr.Name] = pr
	}
	for _, pr := range handler.PackageReferences {
		byName[pr.Name] = pr
	}

	var parts []string

	// The importmap is host-wide and stays on every page that has one, even a
	// page that imports nothing: its inline module scripts may use bare
	// specifiers (#246).
	if hh.importmap != "" {
		parts = append(parts, "<script type=\"importmap\">\n"+hh.importmap+"\n</script>")
	}

	if len(byName) > 0 {
		statements := make([]string, 0, len(byName))
		for _, name := range slices.Sorted(maps.Keys(byName)) {
			pr := byName[name]
			statements = append(statements, pr.ToImportStatement())
		}
		parts = append(parts, "<script type=\"module\">\n"+strings.Join(statements, "\n")+"\n</script>")
	}

	for _, script := range hh.scripts {
		parts = append(parts, script.ToHeadTag())
	}
	for _, script := range handler.Scripts {
		parts = append(parts, script.ToHeadTag())
	}

	return strings.Join(parts, "\n")
}

// AuthExchanger is the Exchanger the last SetHost installed, nil before it.
func (hh *HostHandler) AuthExchanger() *auth.Exchanger {
	hh.mu.RLock()
	defer hh.mu.RUnlock()
	return hh.authExchanger
}

func (hh *HostHandler) IsAuthEnabled() bool {
	return hh.authConfig != nil && hh.authConfig.IsAuthEnabled()
}

// l10nRenderer builds the render.Renderer fields shared by every l10n render
// path. The [[ ]]-delimited template's translation FuncMap (render.go's
// funcs["l10n"]) is driven by MessagePrinter, and every render -- whether it
// produces a full archetype-wrapped HTML page (L10nRender) or a bare page
// body (L10nRenderText) -- needs the same language details behind it plus
// the same base host/page details.
//
// Chrome-specific fields (Theme, Contents, Footer, Header, Navigations,
// TemplateContent, FootScript, HeadScript, Meta) are deliberately NOT set
// here: L10nRender adds those on top for the HTML path. L10nRenderText
// leaves them at their zero value, so TemplateData() renders each as an
// empty string instead of pulling a header/footer/nav/theme template into a
// text page's output.
func (hh *HostHandler) l10nRenderer(
	handler page.PageHandler,
	pageMap map[string]any,
	l language.Tag,
	extraTemplateData map[string]any,
	translations *Translations,
) render.Renderer {
	// make sure everything passed to the renderer is mutation safe (i.e. copy it)

	return render.Renderer{
		Extra:   maps.Clone(extraTemplateData),
		PageMap: maps.Clone(pageMap),

		// language details
		DefaultLanguage: hh.defaultLanguage,
		Language:        l.String(),
		Languages:       hh.availableLanguages(translations),
		MessagePrinter:  hh.messagePrinter(translations, l),

		// host details
		BrandName:    hh.getBrandName(),
		LastModified: hh.reconcileTime,
		Organization: hh.getOrganization(),

		// page details
		BasePath:     handler.BasePath(),
		PatternPath:  handler.PatternPath(),
		TemplateName: handler.Name,
		Title:        handler.Label(),
	}
}

// rendersScriptless reports whether handler renders with its head and foot
// script slots and its navigations (each a fetch script) empty, whatever the
// archetype prints: a Consent utility page does, since no script but
// host-manager's own may run on the consent page. It is a rule of the type,
// so no caller can forget it.
func rendersScriptless(handler page.PageHandler) bool {
	return handler.UtilityPage != nil && handler.UtilityPage.Type == kdexv1alpha1.ConsentUtilityPageType
}

func (hh *HostHandler) L10nRender(
	handler page.PageHandler,
	pageMap map[string]any,
	l language.Tag,
	extraTemplateData map[string]any,
	translations *Translations,
) (string, error) {
	renderer := hh.l10nRenderer(handler, pageMap, l, extraTemplateData, translations)

	// chrome: only the full-HTML render assembles the archetype's
	// header/footer/navigation/theme/head+foot script slots.
	renderer.Theme = hh.ThemeAssetsToString()
	renderer.Contents = handler.ContentToHTMLMap()
	renderer.Footer = handler.Footer
	renderer.Header = handler.Header
	renderer.TemplateContent = handler.MainTemplate
	renderer.Meta = hh.MetaToString(handler, l)
	if !rendersScriptless(handler) {
		renderer.Navigations = handler.NavigationToHTMLMap()
		renderer.FootScript = hh.FootScriptToHTML(handler)
		renderer.HeadScript = hh.headScriptToHTMLLocked(handler)
	}

	return renderer.RenderPage()
}

// L10nRenderText renders a text-mime KDexPage's body (ph.Page.Body) through
// the same [[ ]]-delimited Go-template + l10n translation pipeline
// L10nRender uses -- same FuncMap, same MessagePrinter, built by the shared
// l10nRenderer -- but executes ONLY the body as the top-level template, with
// none of L10nRender's archetype/header/footer/navigation chrome assembled
// around it. TemplateData() still runs (it renders the untouched chrome
// fields to empty strings), which is what keeps this a thin wrapper around
// the same pipeline rather than a parallel one.
//
// Unlike L10nRender, this uses render.Renderer.RenderOneText (text/template)
// rather than RenderOne (html/template): text-mime bodies (text/plain, json,
// yaml, markdown, xml) are not HTML, so an interpolated [[ l10n "key" ]]
// value must come through verbatim -- html/template's auto-escaping would
// corrupt any &, <, >, or " in a translation or template value.
//
// .PageMap is the host's page tree as an ANONYMOUS caller sees it, whoever
// asks (#283). A text page is a public document (sitemap.xml, llms.txt,
// robots.txt): it should list what an anonymous crawler can reach, not what
// the caller fetching it happens to be entitled to. It is also what keeps
// the text-page cache key (pageKeyAndSeedLocked) correct: the body depends
// on no caller, so every caller shares one cached copy. A per-caller tree
// here would need getUserHash in that key, as the nav cache has. The key
// also carries hh.pageSetDigest, because the tree depends on every page and
// not only this one. A body that never
// mentions PageMap cannot read it, so the tree is not built for it. Caller
// holds hh.mu.RLock.
func (hh *HostHandler) L10nRenderText(
	ph page.PageHandler,
	lang language.Tag,
	translations *Translations,
) (string, error) {
	var pageMap map[string]any
	if readsPageTree(ph) {
		pageMap = hh.pageMap(context.Background(), lang)
	}
	renderer := hh.l10nRenderer(ph, pageMap, lang, map[string]any{}, translations)

	templateData, err := renderer.TemplateData()
	if err != nil {
		return "", err
	}

	var body string
	if ph.Page != nil {
		body = ph.Page.Body
	}

	return renderer.RenderOneText(ph.Name+"-body", body, templateData)
}

func (hh *HostHandler) MetaToString(handler page.PageHandler, l language.Tag) string {
	var buffer bytes.Buffer

	if hh.host != nil && len(hh.host.Assets) > 0 {
		buffer.WriteString(hh.host.Assets.String())
		buffer.WriteRune('\n')
	}

	basePath := handler.BasePath()
	if l.String() != hh.defaultLanguage {
		basePath = "/" + l.String() + basePath
	}
	patternPath := handler.PatternPath()
	if l.String() != hh.defaultLanguage {
		patternPath = "/" + l.String() + patternPath
	}

	fmt.Fprintf(
		&buffer,
		kdexUIMetaTemplate,
		basePath,
		patternPath,
	)

	return buffer.String()
}

// rebuildSnapshot carries the fully-assembled mux + state from the read
// phase of RebuildMux to the commit phase. Decoupling the two phases lets
// both lock acquisitions use defer'd unlocks so a panic in either phase
// (e.g. ParseRequirements on a corrupted SecurityRequirements slice header,
// kdex-tech/host-manager#26) auto-releases the lock instead of orphaning
// it and deadlocking subsequent reconciles.
type rebuildSnapshot struct {
	translations *Translations
	// builtTranslations and pageRequirements are what the next rebuild
	// reuses: the catalog with the inputs it was built from, and each
	// page's parse with its inputs. Published with everything else.
	builtTranslations *builtTranslations
	pageRequirements  map[string]pageRequirementsEntry
	registeredPaths   map[string]ko.PathInfo
	mux               *http.ServeMux
	functionHandlers  map[string]*KDexFunctionHandler
	// hasFunctionHandlers distinguishes the empty-set case (overwrite
	// hh.functionHandlers with the empty map) from the not-ready case
	// (don't touch hh.functionHandlers at all).
	hasFunctionHandlers bool
	// routeCollisions is this build's route collisions, page-vs-page and
	// refused function routes (see RouteCollision). Always assigned
	// (possibly nil/empty) on every successful build, so a rebuild that no
	// longer collides clears a previously-recorded collision instead of
	// leaving it stale.
	routeCollisions []RouteCollision
	// unbindablePages and unbindableHostLevel are this build's pages whose
	// own security requirement declares a {placeholder} a page cannot bind,
	// and whether the host-level one does (see UnbindablePages). Always
	// assigned, like routeCollisions, so a fix clears them.
	unbindablePages     []string
	unbindableHostLevel bool
	// tree and pageSetDigest are published together; see
	// HostHandler.pageSetDigest.
	tree          pageIndex
	pageSetDigest string
}

// pageIndex is one rebuild's pages, with requirements parsed, as every page
// tree reads them: in name order, and by name and by basePath.
type pageIndex struct {
	pages      []page.PageHandler
	byName     map[string]page.PageHandler
	byBasePath map[string]page.PageHandler
}

func newPageIndex(pages []page.PageHandler) pageIndex {
	idx := pageIndex{
		pages:      slices.Clone(pages),
		byName:     make(map[string]page.PageHandler, len(pages)),
		byBasePath: make(map[string]page.PageHandler, len(pages)),
	}
	slices.SortFunc(idx.pages, func(a, b page.PageHandler) int { return strings.Compare(a.Name, b.Name) })
	for _, ph := range idx.pages {
		idx.byName[ph.Name] = ph
		idx.byBasePath[ph.Page.BasePath] = ph
	}
	return idx
}

// errNoHostYet is rebuildMuxSnapshot's answer before the first SetHost:
// nothing to build, which is not a failed rebuild.
var errNoHostYet = errors.New("no host set yet")

// requestRebuild asks for a debounced mux rebuild (rebuildScheduler, #325).
// It is what a store setter calls for a change that adds or re-renders: a
// page, utility page or translation change reaches the mux within
// rebuildQuiet of the last change, at most rebuildMaxWait after the first,
// instead of each change running its own full rebuild. A change that can
// narrow access calls RebuildMux instead (storeChanged).
func (hh *HostHandler) requestRebuild() {
	hh.rebuilds.Request()
}

// storeChanged is what a store setter calls once it has changed what it
// stores, with hh.mu released. A change that can narrow access (immediate)
// publishes before the setter returns: a removed page, utility page or
// translation, or a page whose security, basePath or mode moved, must not
// keep serving its old route or gate for the debounce window (#325 quad).
// Anything else is debounced.
func (hh *HostHandler) storeChanged(immediate bool) {
	if immediate {
		hh.RebuildMux()
		return
	}
	hh.requestRebuild()
}

// FlushRebuild runs a pending debounced rebuild now, so the mux reflects
// every store change made so far. Tests use it after a store setter, where
// they used to rely on the setter rebuilding synchronously. A test that
// assigns hh fields directly has nothing pending: it uses RebuildMux, which
// always rebuilds.
func (hh *HostHandler) FlushRebuild() {
	hh.rebuilds.Flush()
}

// rebuildSettled reports that no mux rebuild is pending or running, and the
// last one did not fail.
func (hh *HostHandler) rebuildSettled() bool {
	return hh.rebuilds.Settled()
}

// StopRebuilds stops the rebuild scheduler: a pending debounced rebuild is
// dropped, and none runs after the manager has stopped.
func (hh *HostHandler) StopRebuilds() {
	hh.rebuilds.Stop()
}

// schedulerOn builds hh's rebuild scheduler on clock. A panic recovered from
// a debounced rebuild and every failed rebuild are logged at Error, the
// latter with the running failure count; the scheduler retries it.
func (hh *HostHandler) schedulerOn(clock rebuildClock) *rebuildScheduler {
	s := newRebuildScheduler(clock, hh.rebuildMuxNow)
	s.onPanic = func(r any) {
		hh.log.Error(fmt.Errorf("%v", r), "debounced mux rebuild panicked; the mux keeps its previous routes")
	}
	s.onFailure = func(failures uint64, retryIn time.Duration) {
		hh.log.Error(nil, "mux rebuild failed; the mux keeps its previous routes until a retry succeeds",
			"failures", failures, "retryIn", retryIn.String())
	}
	return s
}

// RebuildMux rebuilds the mux now, synchronously, covering any pending
// debounced request and waiting for a rebuild already running. SetHost
// calls it: the host-level publish must be on the mux when SetHost returns,
// because the reconcile reads RouteCollisions right after and readiness
// (#290, #325) and #323 depend on it. So does every store change that can
// narrow access (storeChanged).
func (hh *HostHandler) RebuildMux() {
	hh.rebuilds.RunNow()
}

// rebuildMuxNow is the rebuild itself; only the scheduler calls it. It
// reports false when it could not build a snapshot although a host is set,
// so the scheduler retries. Before the first SetHost there is nothing to
// build, which is not a failure.
//
// Everything is computed before anything is assigned (#325 quad): a panic
// part-way through the publish would otherwise leave, say, new translations
// paired with the old mux.
func (hh *HostHandler) rebuildMuxNow() bool {
	hh.log.V(3).Info("rebuilding mux")

	snap, err := hh.rebuildMuxSnapshot()
	if err != nil {
		return errors.Is(err, errNoHostYet)
	}

	hh.mu.Lock()
	defer hh.mu.Unlock()
	textDigest, renderDigest := hh.renderInputsLocked(snap.translations).digests()
	paths := hh.prepareRegisteredPathsLocked(snap.registeredPaths)

	hh.Translations = *snap.translations
	hh.builtTranslations = snap.builtTranslations
	hh.pageRequirementsCache = snap.pageRequirements
	hh.textDigest, hh.renderDigest = textDigest, renderDigest
	hh.applyRegisteredPathsLocked(paths)
	hh.Mux = snap.mux
	hh.routeCollisions = snap.routeCollisions
	hh.unbindablePages = snap.unbindablePages
	hh.unbindableHostLevel = snap.unbindableHostLevel
	hh.pageSetDigest = snap.pageSetDigest
	hh.tree = snap.tree
	if snap.hasFunctionHandlers {
		hh.functionHandlers = snap.functionHandlers
	}
	return true
}

// publishRegisteredPathsLocked publishes a rebuild's registered paths. It and
// rebuildMuxNow (through prepare and apply) are the only places
// hh.registeredPaths is replaced in production, so prepare is where
// everything derived from them (publishedSet: the catalog's declared set and
// the listing index) is computed, once, for the new generation. Caller holds
// hh.mu.Lock.
func (hh *HostHandler) publishRegisteredPathsLocked(paths map[string]ko.PathInfo) {
	hh.applyRegisteredPathsLocked(hh.prepareRegisteredPathsLocked(paths))
}

// registeredPathsPublish is a generation of registered paths with what is
// derived from them, computed but not yet published.
type registeredPathsPublish struct {
	paths     map[string]ko.PathInfo
	gen       uint64
	published *publishedSet
}

// prepareRegisteredPathsLocked derives the next generation from paths
// without publishing it. Caller holds hh.mu.
func (hh *HostHandler) prepareRegisteredPathsLocked(paths map[string]ko.PathInfo) registeredPathsPublish {
	gen := hh.registeredPathsGen + 1
	return registeredPathsPublish{paths: paths, gen: gen, published: derivePublished(paths, gen)}
}

// applyRegisteredPathsLocked publishes a prepared generation. It only
// assigns. Caller holds hh.mu.Lock.
func (hh *HostHandler) applyRegisteredPathsLocked(p registeredPathsPublish) {
	hh.registeredPaths = p.paths
	hh.registeredPathsGen = p.gen
	hh.published = p.published
}

// routeOwner identifies the page that claimed a route pattern: name is the
// page's unique key in the PageStore, basePath is its configured basePath --
// both are carried into a RouteCollision so an operator (and a log line) can
// tell the two pages apart.
type routeOwner struct {
	name     string
	basePath string
}

// routeRegistry tracks, within one rebuildMuxSnapshot pass, which page owns
// each registered "METHOD /path" mux pattern. It lets addHandlerAndRegister
// tell a page re-registering its OWN pattern (idempotent -- e.g. its
// patternPath happens to equal its regPath) apart from a DIFFERENT page's
// pattern already claiming the slot -- a genuine collision, and not
// something the pre-existing patternRegistered probe alone can distinguish.
type routeRegistry struct {
	owners     map[string]routeOwner
	collisions []RouteCollision
}

func newRouteRegistry() *routeRegistry {
	return &routeRegistry{owners: map[string]routeOwner{}}
}

// claimedBy reports the owner of pattern and whether it has one yet.
func (rr *routeRegistry) claimedBy(pattern string) (routeOwner, bool) {
	owner, ok := rr.owners[pattern]
	return owner, ok
}

// claim records pattern as newly owned by owner. Callers must only call this
// after confirming (via claimedBy) that pattern is not already owned by a
// DIFFERENT page -- claim itself does not check, so a collision must be
// detected and recorded (see recordCollision) before this is reached.
func (rr *routeRegistry) claim(pattern string, owner routeOwner) {
	rr.owners[pattern] = owner
}

// recordCollision appends a RouteCollision for pattern between the existing
// owner (winner -- it registered first and keeps the route) and loser (the
// page whose registration was refused).
func (rr *routeRegistry) recordCollision(pattern string, winner routeOwner, loser routeOwner) {
	rr.collisions = append(rr.collisions, RouteCollision{
		Pattern:        pattern,
		WinnerName:     winner.name,
		WinnerBasePath: winner.basePath,
		LoserName:      loser.name,
		LoserBasePath:  loser.basePath,
	})
}

// recordConflict records a refused registration of pattern (by loser) that
// ServeMux reported as conflicting with conflictingPattern, owned by winner.
// Both are zero when the conflicting route is not tracked by rr.
func (rr *routeRegistry) recordConflict(pattern, conflictingPattern string, winner, loser routeOwner) {
	rr.collisions = append(rr.collisions, RouteCollision{
		Pattern:            pattern,
		ConflictingPattern: conflictingPattern,
		WinnerName:         winner.name,
		WinnerBasePath:     winner.basePath,
		LoserName:          loser.name,
		LoserBasePath:      loser.basePath,
	})
}

// conflictWith finds the tracked pattern that pattern conflicts with in
// ServeMux's sense, which is not exact equality, so the owners map cannot be
// indexed by pattern. Each candidate is tried against pattern on a scratch
// ServeMux, in sorted order so the answer is deterministic. It runs only
// after a registration was refused, so the scan is off the hot path. ok is
// false when no tracked pattern conflicts: the route in the way is a built-in
// system route (muxWithDefaultsLocked), which rr does not track.
func (rr *routeRegistry) conflictWith(pattern string) (string, routeOwner, bool) {
	for _, candidate := range slices.Sorted(maps.Keys(rr.owners)) {
		if muxPatternsConflict(candidate, pattern) {
			return candidate, rr.owners[candidate], true
		}
	}
	return "", routeOwner{}, false
}

// muxPatternsConflict reports whether ServeMux refuses to register b once a
// is registered. It never panics: an a that ServeMux cannot register at all
// (e.g. a patternPath with a duplicate wildcard; nothing validates
// patternPath) conflicts with nothing, and only b's refusal is a conflict.
// A panic here would escape rebuildMuxSnapshot -- the stale-mux failure
// registerFunctionRoutes exists to prevent.
func muxPatternsConflict(a, b string) bool {
	scratch := http.NewServeMux()
	if handleRecovered(scratch, a, http.NotFoundHandler()) != nil {
		return false
	}
	return handleRecovered(scratch, b, http.NotFoundHandler()) != nil
}

// registerFunctionRoutes registers a function's exact path and its prefix
// path (with trailing slash, so every sub-path reaches the function's handler,
// which proxies only the paths the function declares and answers 404 for the
// rest -- #293).
//
// Function routes are not method-scoped, so ServeMux panics when one
// conflicts with a page route (any-method "/x/v1/" vs "GET /x/{path...}":
// neither is more specific). Unguarded, that panic escaped rebuildMuxSnapshot
// and RebuildMux never swapped in a new mux, so the host served a stale
// snapshot and every later rebuild panicked again. Each pattern is instead
// registered on its own, and a conflicting one is refused -- logged at Error
// and recorded on routes for the Degraded/RouteCollision condition -- while
// the function's other pattern still registers. Pages register first, so
// they keep the route, exactly as before.
//
// ServeMux checks for a conflict before it mutates anything, so a recovered
// registration leaves mux unchanged.
func (hh *HostHandler) registerFunctionRoutes(mux *http.ServeMux, fh functionHandler, routes *routeRegistry) {
	owner := routeOwner{name: FunctionRouteOwnerPrefix + fh.name, basePath: fh.basePath}
	patterns := []string{fh.basePath}
	if !strings.HasSuffix(fh.basePath, "/") {
		patterns = append(patterns, fh.basePath+"/")
	}
	for _, pattern := range patterns {
		if err := handleRecovered(mux, pattern, fh.handler); err != nil {
			conflictingPattern, winner, known := routes.conflictWith(pattern)
			routes.recordConflict(pattern, conflictingPattern, winner, owner)
			hh.log.Error(err,
				"route conflict: refusing to register function's route because it conflicts with an existing route",
				"function", fh.name, "basePath", fh.basePath, "pattern", pattern,
				"conflictingPattern", conflictingPattern, "conflictingOwner", winner.name,
				"conflictingOwnerKnown", known,
			)
			continue
		}
		routes.claim(pattern, owner)
	}
}

// handleRecovered is mux.Handle, returning its panic as an error.
func handleRecovered(mux *http.ServeMux, pattern string, handler http.Handler) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	mux.Handle(pattern, handler)
	return nil
}

// rebuildMuxSnapshot performs all reads and assembles the new mux under a
// single defer'd RLock. A panic anywhere inside (most plausibly inside
// authChecker.ParseRequirements) unwinds through the defer and releases
// the lock cleanly. See kdex-tech/host-manager#26.
//
// errNoHostYet means there is nothing to build before the first SetHost;
// any other error is a failed build.
func (hh *HostHandler) rebuildMuxSnapshot() (rebuildSnapshot, error) {
	hh.mu.RLock()
	defer hh.mu.RUnlock()

	if hh.host == nil {
		return rebuildSnapshot{}, errNoHostYet
	}

	defaultLanguageResource := hh.defaultLanguage
	built, err := hh.translationsLocked()
	if err != nil {
		hh.log.Error(err, "failed to rebuild translations")
		return rebuildSnapshot{}, err
	}
	newTranslations := built.translations

	registeredPaths := map[string]ko.PathInfo{}
	maps.Copy(registeredPaths, hh.pathsCollectedInReconcile)
	mux := hh.muxWithDefaultsLocked(registeredPaths)

	pageHandlers := hh.Pages.List()
	if len(pageHandlers) == 0 && len(hh.functions) == 0 {
		// One literal prefix per supported language, replacing the /{l10n}
		// wildcard -- same enumerated-prefix treatment as page routes in
		// addHandlerAndRegister. newTranslations (not hh.Translations,
		// which this snapshot has not been swapped into yet) is the source
		// of truth for this build's supported languages.
		for _, lang := range newTranslations.Languages() {
			// The announcement is a utility render: compressible.
			handler := compressible(hh.notReadyHandlerFunc(lang))
			if lang.String() == defaultLanguageResource {
				mux.Handle("GET /{$}", handler)
				continue
			}
			mux.Handle("GET /"+lang.String()+"/{$}", handler)
		}
		return rebuildSnapshot{
			translations:      newTranslations,
			builtTranslations: built,
			registeredPaths:   registeredPaths,
			mux:               mux,
		}, nil
	}

	renderedPages := map[string]pageRender{}
	treePages := make([]page.PageHandler, 0, len(pageHandlers))
	// Each page's requirements are parsed only when they, or the checker,
	// changed since the last rebuild (pageRequirementsEntry); the parses
	// that changed go back to the store in one lock hold.
	checker := authCheckerToken(hh.authChecker)
	pageReqs := make(map[string]pageRequirementsEntry, len(pageHandlers))
	parsedUpdates := map[string]*entitlements.ParsedRequirements{}
	// unbindablePages (in name order, as pageHandlers is sorted below) and
	// unbindableHostLevel are what UnbindablePages reports (#196).
	var unbindablePages []string
	unbindableHostLevel := false
	// Name order, so that when two pages claim one basePath the same one
	// wins on every rebuild and every replica, and the tree describes the
	// page the route serves. Pages.List() iterates a map.
	slices.SortFunc(pageHandlers, func(a, b page.PageHandler) int { return strings.Compare(a.Name, b.Name) })
	for _, ph := range pageHandlers {
		basePath := ph.BasePath()

		if basePath == "" {
			hh.log.V(1).Info("somehow page has empty basePath, skipping", "page", ph.Name)
			continue
		}
		if winner, taken := renderedPages[basePath]; taken {
			hh.log.Error(nil, "two pages share a basePath; only the first by name is served",
				"basePath", basePath, "served", winner.ph.Name, "dropped", ph.Name)
			continue
		}

		// Pre-parse requirements for Power API. authChecker.ParseRequirements
		// has its own defensive recover (#26), but the snapshot's defer'd
		// RLock-release is the last line of defense if recovery is bypassed.
		if hh.authChecker != nil {
			reqs := hh.pageRequirements(&ph)
			entry, ok := hh.pageRequirementsCache[ph.Name]
			if !ok || !entry.parsedFrom(checker, reqs) {
				parsed, unbindable := hh.parsePageRequirementsFailClosed(reqs, ph.Name, basePath)
				entry = pageRequirementsEntry{checker: checker, reqs: cloneSecurityRequirements(reqs), parsed: &parsed, unbindable: unbindable}
			}
			pageReqs[ph.Name] = entry
			// A page without its own security falls back to the host's: an
			// unbindable one there is reported once, as host-level, not
			// for every page that inherits it.
			if entry.unbindable {
				if ph.Page.Security == nil {
					unbindableHostLevel = true
				} else {
					unbindablePages = append(unbindablePages, ph.Name)
				}
			}
			if ph.ParsedRequirements != entry.parsed {
				parsedUpdates[ph.Name] = entry.parsed
			}
			ph.ParsedRequirements = entry.parsed // Also update the local copy used for rendering
		}

		renderedPages[basePath] = pageRender{ph: ph}
		treePages = append(treePages, ph)
	}
	hh.Pages.UpdateParsedRequirementsBatch(parsedUpdates)
	tree := newPageIndex(treePages)
	hh.logLabelCollisions(tree)

	// Resolve each rewrite page's target against THIS snapshot's pages and
	// functions (#217), so a target that moved, vanished, or changed mode is
	// reflected on the very rebuild that observed it.
	for bp, pr := range renderedPages {
		if pageModeOf(pr.ph.Page) == render.PageTypeRewrite {
			// tree.byName, the same index the page tree resolves alias
			// targets against, so a route and its tree entry agree.
			pr.rewrite, pr.rewriteFound = resolveRewriteTarget(pr.ph.Page.Rewrite.TargetRef, tree.byName, hh.functions)
			renderedPages[bp] = pr
		}
	}

	functionHandlers := []functionHandler{}
	actualHandlers := map[string]*KDexFunctionHandler{}
	// reverseProxyHandler dereferences hh.authConfig.ActivePair to construct
	// the signing key for FAT minting; without a fully built authConfig the
	// call panics. Skip the function loop entirely when auth isn't set up
	// (envtest fixtures with empty spec.auth, or pre-SetHost startup).
	if hh.issuerAddressLocked() != "" && hh.authConfig != nil && hh.authConfig.ActivePair != nil {
		for _, f := range hh.functions {
			if f.Status.State != kdexv1alpha1.KDexFunctionStateReady {
				continue
			}
			// internal functions are not exposed through the host mux;
			// in-cluster callers reach them at the cluster-local Knative URL
			// (e.g. auth.HTTPLookup credential checks). See kdex-tech/kdex-crds#6.
			if f.Spec.Internal {
				continue
			}
			h := hh.reverseProxyHandler(&f, hh.issuerAddressLocked())
			// reverseProxyHandler returns a plain error handler when it cannot
			// build the proxy -- an unparseable function URL, an invalid
			// ClaimMappings mapper, or a FAT signer it was refused. Assert
			// rather than panic: leaving the route unregistered 404s it, which
			// is the fail-closed outcome, where the unchecked assertion took
			// the whole reconcile down.
			fh, ok := h.(*KDexFunctionHandler)
			if !ok {
				hh.log.Error(nil, "function handler could not be built; route not registered",
					"function", f.Name, "basePath", f.Spec.API.BasePath)
				continue
			}
			actualHandlers[f.Spec.API.BasePath] = fh
			functionHandlers = append(functionHandlers, functionHandler{
				name:     f.Name,
				basePath: f.Spec.API.BasePath,
				handler:  fh,
			})
		}
	}

	// Deterministic registration order: sort by basePath before registering,
	// so a page-vs-page route collision (see RouteCollision) always resolves
	// to the SAME winner across reconciles instead of flipping with Go's
	// randomized map iteration order over renderedPages (and, upstream,
	// hh.Pages.List()). The loser is not silently served or silently
	// dropped -- routeRegistry records it below and rebuildSnapshot carries
	// it out to hh.RouteCollisions() for the reconciler to surface.
	sortedBasePaths := make([]string, 0, len(renderedPages))
	for basePath := range renderedPages {
		sortedBasePaths = append(sortedBasePaths, basePath)
	}
	sort.Strings(sortedBasePaths)

	// Mux mutations happen on local objects (mux + registeredPaths) — no hh
	// state is touched here, so this can stay under the read lock.
	routes := newRouteRegistry()
	for _, basePath := range sortedBasePaths {
		pr := renderedPages[basePath]
		if err := hh.addHandlerAndRegister(mux, pr, registeredPaths, newTranslations, routes); err != nil {
			hh.log.Error(err, "skipping")
		}
	}
	for _, fh := range functionHandlers {
		hh.registerFunctionRoutes(mux, fh, routes)
	}

	return rebuildSnapshot{
		translations:        newTranslations,
		builtTranslations:   built,
		pageRequirements:    pageReqs,
		registeredPaths:     registeredPaths,
		mux:                 mux,
		functionHandlers:    actualHandlers,
		hasFunctionHandlers: true,
		routeCollisions:     routes.collisions,
		unbindablePages:     unbindablePages,
		unbindableHostLevel: unbindableHostLevel,
		tree:                tree,
		pageSetDigest:       hh.computePageSetDigest(tree),
	}, nil
}

// logLabelCollisions logs, once per rebuild, each set of sibling pages that
// share a label: a page tree keys entries by label, so only the one whose
// name sorts first is listed (#286).
func (hh *HostHandler) logLabelCollisions(tree pageIndex) {
	type slot struct{ parent, label string }
	first := map[slot]string{}
	for _, ph := range tree.pages {
		s := slot{label: ph.Page.Label}
		if ph.Page.ParentPageRef != nil {
			s.parent = ph.Page.ParentPageRef.Name
		}
		if kept, taken := first[s]; taken {
			hh.log.V(1).Info("page tree label collision; page left out of every tree",
				"label", s.label, "parent", s.parent, "kept", kept, "dropped", ph.Name)
			continue
		}
		first[s] = ph.Name
	}
}

// computePageSetDigest hashes what a page tree reads, and nothing else, so it
// moves exactly when some tree could (#283):
//   - each page's tree fields, in name order: basePath, patternPath, label,
//     parentPageRef, tags, navigationHints, localized, mimeType, rewrite and
//     security. Content and body are not hashed: an edit to them changes no
//     tree, and the page's own checksum covers its own render;
//   - whether each page's requirements are parsed (the tree hides an
//     unparsed page);
//   - the host's security (pageRequirements falls back to it), whether auth
//     is on, the anonymous entitlements, and the default language;
//   - the name, basePath, internal flag and state of each function an alias
//     targets (rewriteEntry resolves its Href against them).
//
// Caller holds hh.mu.RLock. See HostHandler.pageSetDigest.
func (hh *HostHandler) computePageSetDigest(tree pageIndex) string {
	type treeFields struct {
		Name            string                              `json:"n"`
		BasePath        string                              `json:"b"`
		PatternPath     string                              `json:"p,omitempty"`
		Label           string                              `json:"l"`
		ParentPageRef   *corev1.LocalObjectReference        `json:"pr,omitempty"`
		Tags            []kdexv1alpha1.Tag                  `json:"t,omitempty"`
		NavigationHints *kdexv1alpha1.NavigationHints       `json:"nh,omitempty"`
		Localized       *bool                               `json:"lo,omitempty"`
		MimeType        string                              `json:"m,omitempty"`
		Rewrite         *kdexv1alpha1.RewriteSpec           `json:"r,omitempty"`
		Security        *[]kdexv1alpha1.SecurityRequirement `json:"s,omitempty"`
		Parsed          bool                                `json:"ps"`
	}
	type functionFields struct {
		Name     string `json:"n"`
		BasePath string `json:"b"`
		Internal bool   `json:"i"`
		State    string `json:"s"`
	}
	digest := struct {
		Pages        []treeFields                        `json:"p"`
		HostSecurity *[]kdexv1alpha1.SecurityRequirement `json:"hs,omitempty"`
		AuthEnabled  bool                                `json:"a"`
		Anonymous    []string                            `json:"an,omitempty"`
		DefaultLang  string                              `json:"d"`
		Functions    []functionFields                    `json:"f,omitempty"`
	}{
		AuthEnabled: hh.IsAuthEnabled(),
		DefaultLang: hh.defaultLanguage,
	}
	if hh.host != nil {
		digest.HostSecurity = hh.host.Security
	}
	if hh.authConfig != nil {
		digest.Anonymous = hh.authConfig.AnonymousEntitlements
	}
	targeted := map[string]bool{}
	for _, ph := range tree.pages {
		spec := ph.Page
		digest.Pages = append(digest.Pages, treeFields{
			Name:            ph.Name,
			BasePath:        spec.BasePath,
			PatternPath:     spec.PatternPath,
			Label:           spec.Label,
			ParentPageRef:   spec.ParentPageRef,
			Tags:            spec.Tags,
			NavigationHints: spec.NavigationHints,
			Localized:       spec.Localized,
			MimeType:        spec.MimeType,
			Rewrite:         spec.Rewrite,
			Security:        spec.Security,
			Parsed:          ph.ParsedRequirements != nil,
		})
		if spec.Rewrite != nil && spec.Rewrite.TargetRef.Kind == "KDexFunction" {
			targeted[spec.Rewrite.TargetRef.Name] = true
		}
	}
	for _, fn := range hh.functions {
		if targeted[fn.Name] {
			digest.Functions = append(digest.Functions, functionFields{
				Name: fn.Name, BasePath: fn.Spec.API.BasePath, Internal: fn.Spec.Internal, State: string(fn.Status.State),
			})
		}
	}
	slices.SortFunc(digest.Functions, func(a, b functionFields) int { return strings.Compare(a.Name, b.Name) })
	sum, err := json.Marshal(digest)
	if err != nil {
		// Not expected from these types; hash the error so the digest still
		// moves with the inputs.
		sum = []byte(err.Error())
	}
	h := sha256.Sum256(sum)
	return hex.EncodeToString(h[:8])
}

// RemovePage drops a page, and rebuilds at once when it was there: a removed
// page must stop serving before the reconcile returns (#325 quad). The page
// controller calls it, so the delete is logged here, as its siblings log
// theirs. Do not hold hh.mu while calling it: the rebuild takes hh.mu.
func (hh *HostHandler) RemovePage(name string) {
	hh.log.V(1).Info("delete page", "name", name)
	hh.Pages.Delete(name)
}

// RemoveTranslation drops a translation, and rebuilds at once when it was
// there, so every removal publishes the same way (#325 quad).
func (hh *HostHandler) RemoveTranslation(name string) {
	hh.log.V(1).Info("delete translation", "translation", name)
	hh.mu.Lock()
	_, ok := hh.translationResources[name]
	if ok {
		delete(hh.translationResources, name)
		hh.translationsVersion++
	}
	hh.mu.Unlock()
	if ok {
		hh.storeChanged(true)
	}
}

// RemoveUtilityPage drops a utility page, and rebuilds at once when it was
// there (#325 quad).
func (hh *HostHandler) RemoveUtilityPage(name string) {
	hh.log.V(1).Info("delete utility page", "name", name)
	hh.mu.Lock()
	removed := false
	for t, ph := range hh.utilityPages {
		if ph.Name == name {
			delete(hh.utilityPages, t)
			removed = true
			break
		}
	}
	hh.mu.Unlock()
	if removed {
		hh.storeChanged(true)
	}
}

// oauthFlowScopes is the scope map advertised for every OAuth flow in the
// generated document. The three flows advertise the same set, so it is built
// once -- three verbatim copies could drift a description without anything
// noticing.
func oauthFlowScopes() map[string]string {
	return map[string]string{
		"openid":  "standard oidc scope",
		"profile": "user profile info",
	}
}

func (hh *HostHandler) SecuritySchemes() *openapi.SecuritySchemes {
	req := &openapi.SecuritySchemes{}

	if !hh.IsAuthEnabled() {
		return req
	}

	(*req)["apiKeyCookie"] = &openapi.SecuritySchemeRef{
		Value: &openapi.SecurityScheme{
			Description: "Stateless API Token in '" + apiTokenName + "' cookie",
			Type:        "apiKey",
			In:          "cookie",
			Name:        apiTokenName,
		},
	}

	(*req)["apiKeyHeader"] = &openapi.SecuritySchemeRef{
		Value: &openapi.SecurityScheme{
			Description: "Stateless API Token in '" + apiTokenName + "' header",
			Type:        "apiKey",
			In:          "header",
			Name:        apiTokenName,
		},
	}

	(*req)["apiKeyQuery"] = &openapi.SecuritySchemeRef{
		Value: &openapi.SecurityScheme{
			Description: "Stateless API Token in '" + apiTokenQueryParam + "' query parameter",
			Type:        "apiKey",
			In:          "query",
			Name:        apiTokenQueryParam,
		},
	}

	(*req)[auth.SchemeBearer] = &openapi.SecuritySchemeRef{
		Value: &openapi.SecurityScheme{
			Description: "Bearer token on the Authorization header - the default scheme. Admits every host-issued credential: a host JWT or a PASETO API token (PAT)",
			Type:        "http",
			Scheme:      "bearer",
			// A hint only (OpenAPI 3: free-form): the credential is either
			// token type, so a client must not insist on a JWT.
			BearerFormat: "JWT or PASETO",
		},
	}

	(*req)[auth.SchemeOAuth2] = &openapi.SecuritySchemeRef{
		Value: &openapi.SecurityScheme{
			Description: "OAuth2 authentication using Password, Authorization Code, or Client Credentials Flow",
			Flows: &openapi.OAuthFlows{
				AuthorizationCode: &openapi.OAuthFlow{
					AuthorizationURL: auth.OAuthAuthorizePath,
					Scopes:           oauthFlowScopes(),
					TokenURL:         "/-/token",
				},
				ClientCredentials: &openapi.OAuthFlow{
					Scopes:   oauthFlowScopes(),
					TokenURL: "/-/token",
				},
				Password: &openapi.OAuthFlow{
					Scopes:   oauthFlowScopes(),
					TokenURL: "/-/token",
				},
			},
			Type: "oauth2",
		},
	}

	(*req)["oidc"] = &openapi.SecuritySchemeRef{
		Value: &openapi.SecurityScheme{
			Description:      "OpenID Connect discovery",
			OpenIdConnectUrl: "/.well-known/openid-configuration",
			Type:             "openIdConnect",
		},
	}

	return req
}

func (hh *HostHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Snapshot every field this method dereferences under one RLock.
	// Pre-#88 only hh.Mux was captured; hh.authConfig and
	// hh.authExchanger were read at line 591 with no lock, racing
	// SetHost's writes under Lock. Race detector tripped; an unlucky
	// torn-interface read of hh.authConfig could nil-deref the
	// method-table pointer mid-call.
	hh.mu.RLock()
	mux := hh.Mux
	authConfig := hh.authConfig
	authExchanger := hh.authExchanger
	hh.mu.RUnlock()

	// While the host is initializing we still need to honor the contracts of
	// system endpoints (`/.well-known/*`, `/-/*`, favicon): downstream
	// consumers fetch JWKS, OIDC discovery, OAuth, etc. as part of pod
	// startup and expect JSON, not the HTML announcement page. The
	// announcement only applies to page paths. See kdex-tech/host-manager#33.
	if hh.GetStatus() == HostStatusInitializing && !isSystemPath(r.URL.Path) {
		// Unlike the registered not-ready routes (one literal prefix per
		// supported language -- see rebuildMuxSnapshot), this fires for
		// ANY request path while the host is still initializing, before
		// mux dispatch even applies. There is no literal prefix to read
		// the language from here, so it still resolves per-request via
		// GetLang (Accept-Language / ?l10n= fallback), same as before.
		hh.mu.RLock()
		l, err := kdexhttp.GetLang(r, hh.defaultLanguage, hh.Translations.Languages())
		hh.mu.RUnlock()
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		hh.notReadyHandlerFunc(l)(w, r)
		return
	}

	if mux == nil {
		hh.serveError(w, r, http.StatusNotFound, "not found")
		return
	}

	// The sniffer (DesignMiddleware) inspects authenticated identity to decide
	// whether the caller may auto-generate KDexFunctions, so authentication must
	// resolve first and place the AuthContext on the request context.
	wrappedMux := hh.DesignMiddleware(mux)
	wrappedMux = authConfig.AddAuthentication(wrappedMux, authExchanger)
	wrappedMux.ServeHTTP(w, r)
}

// SetHost installs a reconciled host. hostScopePackageReferences are only the
// package references declared at host scope (the theme's and the host's
// scriptLibraryRef): every page imports them. They are NOT the host-wide
// aggregate of all pages' packages, which the controller keeps for the
// packages image and importmap (#246).
//
// TODO: add individual cache configurations
func (hh *HostHandler) SetHost(
	ctx context.Context,
	host *kdexv1alpha1.KDexHostSpec,
	status *kdexv1alpha1.KDexObjectStatus,
	hostScopePackageReferences []kdexv1alpha1.PackageReference,
	themeAssets []kdexv1alpha1.Asset,
	scripts []kdexv1alpha1.ScriptDef,
	importmap string,
	paths map[string]ko.PathInfo,
	functions []kdexv1alpha1.KDexFunction,
	authExchanger *auth.Exchanger,
	authConfig *auth.Config,
	scheme string,
	snif *sniffer.RequestSniffer,
	reconcileTime time.Time,
) {
	hh.log.V(3).Info("[SetHost] about to lock")

	hh.mu.Lock()
	defer func() {
		hh.mu.Unlock()
		hh.RebuildMux()
	}()

	hh.log.V(3).Info("[SetHost] obtained lock")

	hh.checksum = ""
	// Canonicalize once, here, at the single point hh.defaultLanguage is
	// set. Every comparison against it (addHandlerAndRegister's and
	// rebuildMuxSnapshot's `lang.String() == hh.defaultLanguage`, plus the
	// pre-existing ones in page.go) compares to a language.Tag.String(),
	// which is always BCP-47-canonicalized (e.g. "en-ca" -> "en-CA"). A
	// valid-but-non-canonical host.DefaultLang (the platform ships
	// region-qualified tags like "en-CA") left raw would never equal any
	// lang.String(), so the bare (unprefixed) route would never register --
	// a full site-root outage. See kdex-tech/host-manager review Fix 1.
	if host.DefaultLang != "" {
		hh.defaultLanguage = language.Make(host.DefaultLang).String()
	} else {
		hh.defaultLanguage = language.Make("en").String()
	}
	hh.functions = functions
	hh.host = host
	hh.importmap = importmap
	hh.hostScopePackageReferences = hostScopePackageReferences
	hh.pathsCollectedInReconcile = paths
	hh.reconcileTime = reconcileTime
	hh.scheme = scheme
	hh.hstsValue = hstsHeaderValue(scheme, host.Routing.HSTS)
	hh.scripts = scripts
	// A copy, never the caller's pointer: the reconcile goes on editing its
	// internalHost.Status outside hh.mu, and publishes the status it settles
	// on with SetStatus (#325).
	hh.status = status.DeepCopy()
	hh.themeAssets = themeAssets
	hh.refreshRenderDigestsLocked()
	// Parse the functions' OpenAPI here, once, now that hh.functions,
	// hh.host and hh.scheme (the issuer) are published: every rebuild until
	// the next SetHost reads this parse instead of re-decoding it (#325).
	hh.fnCache = hh.buildFunctionCacheLocked(hh.fnCache)

	// force=false: rotate cycled caches (rendered pages, navigation,
	// importmap) with a prevPrefix transition window for graceful cutover.
	// Uncycled caches (sessions, revocations, registered clients) are in the
	// surviving scope, which no cycle moves (kdex-tech/host-manager#42,
	// #245); force=true would still drop the cycled caches' transition
	// window on every CR apply.
	if err := hh.cacheManager.Cycle(hh.Checksum(), false); err != nil {
		hh.log.Error(err, "failed to cycle cache manager")
	}

	favicon := ico.NewICO(host.FaviconSVGTemplate, render.TemplateData{
		BrandName:       host.BrandName,
		DefaultLanguage: host.DefaultLang,
		Organization:    host.Organization,
	})
	hh.favicon = favicon

	if snif != nil {
		hh.sniffer = snif
	} else {
		hh.sniffer = nil
	}

	hh.log.V(3).Info("[SetHost] authConfig has been set")

	if authConfig != nil {
		hh.authConfig = authConfig
		hh.authChecker = auth.NewAuthorizationChecker(authConfig.AnonymousEntitlements, hh.log.WithName("authChecker"))
		hh.authExchanger = authExchanger

		// Hand the middleware the map it needs to name a resource in the 401
		// bearer challenge (#180). It must be computed here: hh.functions was
		// set above, and the middleware wraps the whole mux with no way to
		// resolve a path to a function on its own.
		//
		// INSIDE this block deliberately. authConfig is freshly built per
		// reconcile (ConfigBuilder.Build always returns a new *Config, and the
		// exchanger takes a copy rather than the pointer), so nothing can be
		// reading it yet, and both the publication above and this write happen
		// under hh.mu while ServeHTTP takes the pointer under RLock. Hoisting
		// this out to also cover a nil authConfig would mean writing a field of
		// a Config that in-flight requests are already reading — an unsynchronized
		// write for a caller that does not exist today.
		hh.authConfig.OAuth2ResourceMetadata = hh.oauth2ResourceMetadataLocked()
	}

	openapiBuilder := ko.Builder{
		SecuritySchemes: hh.SecuritySchemes(),
		TypesToInclude: utils.MapSlice(host.OpenAPI.TypesToInclude, func(i kdexv1alpha1.TypeToInclude) ko.PathType {
			switch i {
			case kdexv1alpha1.TypeBACKEND:
				return ko.BackendPathType
			case kdexv1alpha1.TypeFUNCTION:
				return ko.FunctionPathType
			case kdexv1alpha1.TypePAGE:
				return ko.PagePathType
			default:
				return ko.SystemPathType
			}
		}),
	}

	hh.openapiBuilder = openapiBuilder

	hh.log.V(3).Info("[SetHost] end")
}

func (hh *HostHandler) ThemeAssetsToString() string {
	var buffer bytes.Buffer

	for _, asset := range hh.themeAssets {
		buffer.WriteString(asset.ToTag())
		buffer.WriteRune('\n')
	}

	return buffer.String()
}

func (hh *HostHandler) availableLanguages(translations *Translations) []string {
	availableLangs := make([]string, 0, len(translations.Languages()))

	for _, tag := range translations.Languages() {
		availableLangs = append(availableLangs, tag.String())
	}

	return availableLangs
}

func (hh *HostHandler) getBrandName() string {
	if hh.host == nil {
		return ""
	}
	return hh.host.BrandName
}

func (hh *HostHandler) getOrganization() string {
	if hh.host == nil {
		return ""
	}
	return hh.host.Organization
}

func (hh *HostHandler) isSecure() bool {
	return hh.scheme == schemeHTTPS
}

// issuerAddress reads hh.host and hh.scheme under hh.mu.RLock. Both are
// rewritten on every reconcile under hh.mu.Lock (SetHost), and hh.scheme is a
// string -- a two-word value the Go memory model permits to tear -- so an
// unsynchronised read is a genuine data race, not a stale-value nit.
//
// Call this ONLY from a path that holds no lock (an HTTP handler before it
// takes its own RLock, typically). A caller already holding hh.mu must call
// issuerAddressLocked instead: Go's RWMutex prohibits recursive read locking,
// and a writer queued between the two RLocks deadlocks the host. That is the
// exact shape of kdex-tech/host-manager#26 and #51, which is also why the fix
// here is a split rather than a lock inside the shared body.
func (hh *HostHandler) issuerAddress() string {
	hh.mu.RLock()
	defer hh.mu.RUnlock()
	return hh.issuerAddressLocked()
}

// issuerAddressLocked is issuerAddress for callers that already hold hh.mu
// (read or write). Caller must hold hh.mu.
func (hh *HostHandler) issuerAddressLocked() string {
	if hh.host == nil || len(hh.host.Routing.Domains) == 0 {
		return ""
	}
	return fmt.Sprintf("%s://%s", hh.scheme, hh.host.Routing.Domains[0])
}

func (hh *HostHandler) messagePrinter(translations *Translations, tag language.Tag) *message.Printer {
	return message.NewPrinter(
		tag,
		message.Catalog(translations.Catalog()),
	)
}

func (hh *HostHandler) muxWithDefaultsLocked(registeredPaths map[string]ko.PathInfo) *http.ServeMux {
	mux := http.NewServeMux()

	hh.apitokensHandler(mux, registeredPaths)
	hh.capabilitiesHandler(mux, registeredPaths)
	hh.transferHandler(mux, registeredPaths)
	hh.authorizeHandler(mux, registeredPaths)
	hh.checkHandler(mux, registeredPaths)
	hh.discoveryHandler(mux, registeredPaths)
	hh.entitlementCatalogHandler(mux, registeredPaths)
	hh.faviconHandler(mux, registeredPaths)
	hh.jwksHandler(mux, registeredPaths)
	hh.kdexRolesHandler(mux, registeredPaths)
	hh.roleBindingsHandler(mux, registeredPaths)
	hh.loginHandler(mux, registeredPaths)
	hh.navigationHandler(mux, registeredPaths)
	hh.oauthHandler(mux, registeredPaths)
	hh.openapiHandler(mux, registeredPaths)
	hh.protectedResourceHandler(mux, registeredPaths)
	hh.registerHandler(mux, registeredPaths)
	hh.resourceNamesHandler(mux, registeredPaths)
	hh.schemaHandler(mux, registeredPaths)
	hh.snifferHandler(mux, registeredPaths)
	hh.stateHandler(mux, registeredPaths)
	hh.tokenHandler(mux, registeredPaths)
	hh.translationHandler(mux, registeredPaths)

	return mux
}

// unbindablePageDenyScheme is a security scheme no caller is ever granted:
// GetParsedEntitlements only ever populates the bearer/oauth2/oidc buckets, and
// base/anonymous patterns apply only under the default "bearer" scheme. A
// requirement published under it is therefore unsatisfiable for EVERY caller --
// including a wildcard (vector_stores::all) or super-wildcard (*:*:*) holder --
// because satisfaction is evaluated per scheme and this scheme is absent from
// every caller's entitlement map. It is the only fail-closed requirement value
// available in non-strict mode, where a held wildcard matches any literal
// resourceName. Reserved; must not collide with a real securityScheme name.
const unbindablePageDenyScheme = "__kdex_unbindable_placeholder_deny__"

// unbindablePageDenyRequirements is the requirement set substituted for a page
// whose security block declares a {placeholder} the page layer cannot bind. Its
// single requirement lives under unbindablePageDenyScheme, so verification
// denies every caller.
var unbindablePageDenyRequirements = []kdexv1alpha1.SecurityRequirement{
	{unbindablePageDenyScheme: {unbindablePageDenyScheme + ":deny:deny"}},
}

// parsePageRequirementsFailClosed parses a page's security requirements and
// fails closed on an unbindable {placeholder}.
//
// A page (or host-level) security requirement may reference an instance-scoped
// resource via a {placeholder}, e.g. `vector_stores:{vector_store_id}:read`.
// Unlike a KDexFunction operation, a page has NO per-request store identity and
// NO x-entitlement-binding, so the three page readers (page render,
// navigation, /-/check) never bind it -- the placeholder would verify as the
// LITERAL resourceName "{vector_store_id}", which a held wildcard
// (vector_stores::all) matches, silently admitting every wildcard holder with
// no error and no log.
//
// So probe the parsed set with an empty binding: a placeholder-free set is a
// no-op (err == nil); a placeholder-bearing one errors. On ANY bind error,
// substitute an unsatisfiable requirement so all three readers deny at one
// site. The guard is err != nil rather than errors.Is(ErrUnboundPlaceholder)
// so the future strict flip -- which makes BindRequirements also return
// ErrWildcardRequirement here -- stays fail-closed instead of falling through.
//
// The bool reports the substitution, so the rebuild can name the page and
// the controller can mark the host Degraded (#196).
func (hh *HostHandler) parsePageRequirementsFailClosed(
	reqs []kdexv1alpha1.SecurityRequirement,
	pageName string,
	basePath string,
) (entitlements.ParsedRequirements, bool) {
	parsed := hh.authChecker.ParseRequirements(reqs)
	if _, err := hh.authChecker.BindRequirements(parsed, nil); err != nil {
		hh.log.Error(err, "page security requirement declares an unbindable {placeholder}; denying all access to this page",
			"page", pageName, "basePath", basePath)
		return hh.authChecker.ParseRequirements(unbindablePageDenyRequirements), true
	}
	return parsed, false
}

func (hh *HostHandler) pageRequirements(ph *page.PageHandler) []kdexv1alpha1.SecurityRequirement {
	var requirements []kdexv1alpha1.SecurityRequirement
	if hh.host.Security != nil {
		requirements = *hh.host.Security
	}
	if ph.Page.Security != nil {
		requirements = *ph.Page.Security
	}
	return requirements
}

func (hh *HostHandler) registerPath(path string, info ko.PathInfo, m map[string]ko.PathInfo) {
	current, ok := m[path]
	if !ok {
		if info.API.BasePath == "" {
			info.API.BasePath = path
		}
		m[path] = info
		return
	}

	ko.MergeOperations(&current.API, &info.API)

	if current.API.BasePath == "" {
		current.API.BasePath = path
	}

	m[path] = current
}

func (hh *HostHandler) renderUtilityPage(utilityType kdexv1alpha1.KDexUtilityPageType, l language.Tag, extraTemplateData map[string]any, translations *Translations) string {
	ph, ok := hh.utilityPages[utilityType]
	if !ok {
		return ""
	}

	utilityCache := hh.cacheManager.GetCache(utilityCacheClass, cache.CacheOptions{})
	cacheKey := hh.renderCacheKeyLocked(ph, l)

	// Only attempt cache logic for the plain render: the cache key does not
	// carry dynamic extra data. (Scriptless rendering is a property of the
	// page's type, so every entry for a page renders the same way.)
	cacheable := len(extraTemplateData) == 0
	if cacheable {
		rendered, ok, isCurrent, err := utilityCache.Get(context.Background(), cacheKey)
		if err == nil && ok {
			if isCurrent {
				return rendered // Perfect hit
			}

			// Stale Hit (vN-1): serve fast, re-render in the background
			// under hh.mu.RLock (#73), once per key at a time (#285).
			hh.log.Info("stale cache hit, triggering background migration", "key", cacheKey)
			hh.migrateInBackground(utilityCacheClass+"\x00"+cacheKey, func() {
				// A SetHost or utility-page update since the hit may have
				// moved the page or the host render inputs: this render
				// would not match its key (#302). Re-read the page and the
				// translations under the lock rather than the caller's.
				current, ok := hh.utilityPages[utilityType]
				if !ok || hh.renderCacheKeyLocked(current, l) != cacheKey {
					return
				}
				bgCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if fresh, err := hh.L10nRender(current, map[string]any{}, l, nil, &hh.Translations); err == nil {
					_ = utilityCache.Set(bgCtx, cacheKey, fresh)
				}
			})
			return rendered
		}
	}

	// Standard Render Path (Cache Miss or Extra Data)
	rendered, err := hh.L10nRender(ph, map[string]any{}, l, extraTemplateData, translations)
	if err != nil {
		hh.log.Error(err, "failed to render utility page", "page", ph.Name, "language", l)
		return ""
	}

	if cacheable {
		if err := utilityCache.Set(context.Background(), cacheKey, rendered); err != nil {
			hh.log.Error(err, "failed to set utility cache", "page", ph.Name, "language", l)
		}
	}

	return rendered
}

func (hh *HostHandler) serveError(w http.ResponseWriter, r *http.Request, code int, msg string) {
	// Defer RUnlock so a panic anywhere on the render path (template
	// execution, cache backend, anything) releases the lock instead of
	// orphaning a reader and silently wedging every subsequent reconcile
	// on hh.mu. Same shape as the RebuildMux bug closed in #26, different
	// site. See kdex-tech/host-manager#51.
	hh.mu.RLock()
	defer hh.mu.RUnlock()

	// Set here, after unwrap's header wipe, so the wipe cannot drop them.
	hh.setPageSecurityHeadersLocked(w)
	// The error page's language comes from Accept-Language (and ?l10n=,
	// which is in the URL), so a cache must key on it. unwrap's wipe
	// restores only Accept-Encoding, so this is added here too.
	addVary(w.Header(), "Accept-Language")

	l, err := kdexhttp.GetLang(r, hh.defaultLanguage, hh.Translations.Languages())
	if err != nil {
		l = language.Make(hh.defaultLanguage)
	}

	hh.log.V(2).Info(
		"generating error page",
		"requestURI", r.URL.Path,
		"code", code,
		"msg", msg,
		"language", l,
	)

	rendered := hh.renderUtilityPage(
		kdexv1alpha1.ErrorUtilityPageType,
		l,
		map[string]any{"ErrorCode": code, "ErrorCodeString": http.StatusText(code), "ErrorMessage": msg},
		&hh.Translations,
	)

	if rendered == "" {
		// Fallback to standard http error if no custom error page
		http.Error(w, msg, code)
		return
	}

	w.Header().Set("Content-Type", "text/html")
	w.Header().Set("Content-Language", l.String())
	w.WriteHeader(code)
	_, _ = w.Write([]byte(rendered))
}

func (hh *HostHandler) serverAddress(r *http.Request) string {
	return fmt.Sprintf("%s://%s", hh.scheme, r.Host)
}

// toFinalPath returns the ServeMux pattern path for a page basePath.
//
// A basePath ending in "/" gets the "{$}" anchor appended: a ServeMux pattern
// ending in "/" (notably "/") is a subtree catch-all, so without the anchor
// the home page would answer every unknown URL (the bug 53a08f0 fixed). A
// basePath with no trailing slash is returned unchanged: in Go 1.22+ such a
// pattern is already an exact match, so no anchor (and no 307 to a slash
// form) is needed (#220).
func toFinalPath(path string) string {
	if strings.HasSuffix(path, "/") {
		return path + "{$}"
	}
	return path
}

// isSystemPath reports whether p is served by a built-in host-manager handler
// rather than a user-defined KDexPage / KDexFunction. System endpoints are
// always-on contracts (JWKS for JWT validation, OIDC/OAuth discovery, login,
// favicon, etc.) and must keep serving even when the host has no Ready pages.
// See kdex-tech/host-manager#33.
func isSystemPath(p string) bool {
	return p == "/favicon.ico" ||
		strings.HasPrefix(p, "/.well-known/") ||
		strings.HasPrefix(p, "/-/")
}
