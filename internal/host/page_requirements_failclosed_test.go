package host

import (
	"testing"

	"github.com/go-logr/logr"
	entitlements "github.com/kdex-tech/entitlements/go"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/page"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// A page (or host-level) security block has no per-request store identity and
// no x-entitlement-binding, so a {placeholder} requirement can never be bound
// at the page layer. Left as the literal resourceName "{vector_store_id}", it
// is matched by a held wildcard (vector_stores::all) -- silently admitting
// every wildcard holder. parsePageRequirementsFailClosed must detect the
// unbindable placeholder and substitute an unsatisfiable requirement so all
// three page readers (render, navigation, /-/check) deny.
func TestParsePageRequirements_UnbindablePlaceholderDeniesWildcardHolder(t *testing.T) {
	cacheManager, err := cache.NewCacheManager("", "foo", nil)
	require.NoError(t, err)

	hh := NewHostHandler(nil, "test-host", "default", logr.Discard(), cacheManager)
	realChecker := auth.NewAuthorizationChecker(nil, logr.Discard())
	hh.authChecker = realChecker

	const basePath = "/store"
	reqs := []kdexv1alpha1.SecurityRequirement{
		{"bearer": {"vector_stores:{vector_store_id}:read"}},
	}

	parsed, unbindable := hh.parsePageRequirementsFailClosed(reqs, "store-page", basePath)
	assert.True(t, unbindable, "an unbindable placeholder is reported")

	// A wildcard holder: has the page identity AND a wildcard vector_stores
	// grant that satisfies any single store. Under the pre-fix behaviour the
	// placeholder verifies as a literal that this wildcard matches.
	held := realChecker.ParseEntitlements(entitlements.Entitlements{
		"bearer": {"pages:" + basePath + ":read", "vector_stores:*:read"},
	})

	authorized, err := realChecker.VerifyResourceParsedEntitlements(
		"pages", basePath, held, parsed)
	require.NoError(t, err)
	assert.False(t, authorized,
		"a wildcard vector_stores holder must NOT be admitted to a page whose requirement carries an unbindable {placeholder}")
}

// Control: a page whose requirement names a concrete store must keep admitting
// the holder of that exact grant -- the fail-closed substitution must fire only
// on an unbindable placeholder, never on an ordinary requirement.
func TestParsePageRequirements_ConcreteRequirementAdmitsMatchingHolder(t *testing.T) {
	cacheManager, err := cache.NewCacheManager("", "foo", nil)
	require.NoError(t, err)

	hh := NewHostHandler(nil, "test-host", "default", logr.Discard(), cacheManager)
	realChecker := auth.NewAuthorizationChecker(nil, logr.Discard())
	hh.authChecker = realChecker

	const basePath = "/store"
	reqs := []kdexv1alpha1.SecurityRequirement{
		{"bearer": {"vector_stores:vs_alice:read"}},
	}

	parsed, unbindable := hh.parsePageRequirementsFailClosed(reqs, "store-page", basePath)
	assert.False(t, unbindable, "a concrete requirement is not unbindable")

	held := realChecker.ParseEntitlements(entitlements.Entitlements{
		"bearer": {"pages:" + basePath + ":read", "vector_stores:vs_alice:read"},
	})

	authorized, err := realChecker.VerifyResourceParsedEntitlements(
		"pages", basePath, held, parsed)
	require.NoError(t, err)
	assert.True(t, authorized,
		"a concrete-store holder must still be admitted to a page requiring that exact store")
}

// unbindablePage is storePage(name) with a security requirement whose
// {placeholder} a page cannot bind.
func unbindablePage(name string) page.PageHandler {
	ph := storePage(name)
	ph.Page.Security = &[]kdexv1alpha1.SecurityRequirement{{"bearer": {"vector_stores:{vector_store_id}:read"}}}
	return ph
}

// The fail-closed deny is kept, and the page is also reported, so the
// controller can mark the host Degraded (#196). A concrete requirement is
// not reported.
func TestUnbindablePages_NamesAPageWithAnUnbindablePlaceholder(t *testing.T) {
	hh, _, _ := fakeRebuildHost(t)
	checker := newCountingChecker()
	useChecker(hh, checker)

	concrete := storePage("concrete")
	concrete.Page.Security = &[]kdexv1alpha1.SecurityRequirement{{"bearer": {"vector_stores:vs_alice:read"}}}
	hh.Pages.Set(concrete)
	hh.Pages.Set(storePage("open"))
	hh.FlushRebuild()
	pages, hostLevel := hh.UnbindablePages()
	assert.Empty(t, pages, "a concrete requirement is not unbindable")
	assert.False(t, hostLevel)

	hh.Pages.Set(unbindablePage("store-b"))
	hh.Pages.Set(unbindablePage("store-a"))
	hh.FlushRebuild()
	pages, hostLevel = hh.UnbindablePages()
	assert.Equal(t, []string{"store-a", "store-b"}, pages, "each unbindable page is named, in name order")
	assert.False(t, hostLevel)

	got, ok := hh.Pages.Get("store-a")
	require.True(t, ok)
	require.NotNil(t, got.ParsedRequirements)
	assert.Equal(t, checker.AuthorizationChecker.ParseRequirements(unbindablePageDenyRequirements), *got.ParsedRequirements,
		"the fail-closed deny is kept")

	hh.Pages.Set(storePage("store-a"))
	hh.FlushRebuild()
	pages, _ = hh.UnbindablePages()
	assert.Equal(t, []string{"store-b"}, pages, "a fixed page is no longer named")
}

// The pageRequirementsCache skips the parse when a page's requirements and
// the checker are unchanged, so the flag must come from the cached entry: a
// second rebuild through the memoized path still names the page.
func TestUnbindablePages_MemoizedRebuildStillNamesThePage(t *testing.T) {
	hh, _, _ := fakeRebuildHost(t)
	checker := newCountingChecker()
	useChecker(hh, checker)

	hh.Pages.Set(unbindablePage("store"))
	hh.FlushRebuild()
	parses := checker.count()
	pages, _ := hh.UnbindablePages()
	require.Equal(t, []string{"store"}, pages)

	hh.RebuildMux()
	hh.RebuildMux()
	require.Equal(t, parses, checker.count(), "the rebuilds took the memoized path")
	pages, _ = hh.UnbindablePages()
	assert.Equal(t, []string{"store"}, pages, "the memoized entry still names the page")
}

// A host-level requirement is the fallback of every page without its own,
// so an unbindable one is reported once, as host-level, not page by page. A
// page with its own unbindable requirement is still named.
func TestUnbindablePages_HostLevelIsReportedOnce(t *testing.T) {
	hh, _, _ := fakeRebuildHost(t)
	useChecker(hh, newCountingChecker())

	hh.Pages.Set(storePage("a"))
	hh.Pages.Set(storePage("b"))
	own := storePage("own")
	own.Page.Security = &[]kdexv1alpha1.SecurityRequirement{{"bearer": {"pages:/own:read"}}}
	hh.Pages.Set(own)
	hh.Pages.Set(unbindablePage("store"))
	hh.FlushRebuild()

	hh.mu.Lock()
	hh.host = &kdexv1alpha1.KDexHostSpec{Security: &[]kdexv1alpha1.SecurityRequirement{{"bearer": {"vector_stores:{vector_store_id}:read"}}}}
	hh.mu.Unlock()
	hh.RebuildMux()

	pages, hostLevel := hh.UnbindablePages()
	assert.True(t, hostLevel, "the host-level requirement is reported")
	assert.Equal(t, []string{"store"}, pages, "pages that inherit it are not listed; a page with its own is")

	hh.RebuildMux()
	pages, hostLevel = hh.UnbindablePages()
	assert.True(t, hostLevel, "still reported through the memoized path")
	assert.Equal(t, []string{"store"}, pages)

	hh.mu.Lock()
	hh.host = &kdexv1alpha1.KDexHostSpec{}
	hh.mu.Unlock()
	hh.RebuildMux()
	_, hostLevel = hh.UnbindablePages()
	assert.False(t, hostLevel, "a fixed host-level requirement is no longer reported")
}
