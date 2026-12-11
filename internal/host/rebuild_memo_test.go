package host

import (
	"sync"
	"testing"

	"github.com/go-logr/logr"
	entitlements "github.com/kdex-tech/entitlements/go"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// countNewTranslations counts the translation catalog builds a rebuild makes,
// through the onNewTranslations seam.
func countNewTranslations(hh *HostHandler) func() int {
	var mu sync.Mutex
	n := 0
	hh.mu.Lock()
	hh.onNewTranslations = func() {
		mu.Lock()
		n++
		mu.Unlock()
	}
	hh.mu.Unlock()
	return func() int {
		mu.Lock()
		defer mu.Unlock()
		return n
	}
}

func translationSpec(value string) *kdexv1alpha1.KDexTranslationSpec {
	return &kdexv1alpha1.KDexTranslationSpec{
		Translations: []kdexv1alpha1.Translation{{Lang: "en", KeysAndValues: map[string]string{"k": value}}},
	}
}

// Every rebuild recompiled the whole translation catalog, 18 ms for 6000
// values, whatever changed (#325 quad, perf P1). The built catalog is now
// reused while the default language, the order and the stored translations
// are unchanged.
func TestRebuild_TranslationsBuiltOnlyWhenTheirInputsChange(t *testing.T) {
	hh, _, _ := fakeRebuildHost(t)
	builds := countNewTranslations(hh)

	hh.AddOrUpdateTranslation("tr", translationSpec("v1"))
	hh.FlushRebuild()
	require.Equal(t, 1, builds())
	digest := hh.Translations.Digest()

	hh.Pages.Set(storePage("a"))
	hh.FlushRebuild()
	hh.RebuildMux()
	assert.Equal(t, 1, builds(), "a page-only rebuild reuses the built translations")
	assert.Equal(t, digest, hh.Translations.Digest())

	hh.AddOrUpdateTranslation("tr", translationSpec("v2"))
	hh.FlushRebuild()
	assert.Equal(t, 2, builds(), "a changed translation is rebuilt")
	assert.NotEqual(t, digest, hh.Translations.Digest())

	hh.SetTranslationOrder([]string{"tr"})
	hh.RebuildMux()
	assert.Equal(t, 3, builds(), "a new order is rebuilt")

	hh.mu.Lock()
	hh.defaultLanguage = "fr"
	hh.mu.Unlock()
	hh.RebuildMux()
	assert.Equal(t, 4, builds(), "a new default language is rebuilt")

	hh.RemoveTranslation("tr")
	assert.Equal(t, 5, builds(), "a removed translation is rebuilt")
}

// countingChecker is a real AuthorizationChecker that counts its
// ParseRequirements calls. It is a fresh pointer per instance, as SetHost's
// checker is.
type countingChecker struct {
	*auth.AuthorizationChecker
	mu     sync.Mutex
	parses int
}

func newCountingChecker() *countingChecker {
	return &countingChecker{AuthorizationChecker: auth.NewAuthorizationChecker(nil, logr.Discard())}
}

func (c *countingChecker) ParseRequirements(reqs []kdexv1alpha1.SecurityRequirement) entitlements.ParsedRequirements {
	c.mu.Lock()
	c.parses++
	c.mu.Unlock()
	return c.AuthorizationChecker.ParseRequirements(reqs)
}

func (c *countingChecker) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.parses
}

func useChecker(hh *HostHandler, c *countingChecker) {
	hh.mu.Lock()
	hh.authChecker = c
	hh.mu.Unlock()
}

// Every rebuild re-parsed every page's requirements (#325 quad, perf P2). A
// page's parse is now reused while its requirements and the checker are
// unchanged. A security change re-parses that page; a new checker (each
// SetHost builds one) or a new host security re-parses them all.
func TestRebuild_PageRequirementsParsedOnlyWhenTheirInputsChange(t *testing.T) {
	hh, _, _ := fakeRebuildHost(t)
	first := newCountingChecker()
	useChecker(hh, first)

	hh.Pages.Set(storePage("a"))
	hh.Pages.Set(storePage("b"))
	hh.FlushRebuild()
	require.Equal(t, 2, first.count())

	hh.RebuildMux()
	hh.RebuildMux()
	assert.Equal(t, 2, first.count(), "an unchanged rebuild does not re-parse")
	for _, name := range []string{"a", "b"} {
		got, ok := hh.Pages.Get(name)
		require.True(t, ok)
		assert.NotNil(t, got.ParsedRequirements, "the store keeps %s's parse", name)
	}

	gated := storePage("a")
	gated.Page.Security = &[]kdexv1alpha1.SecurityRequirement{{"bearer": {"pages:/a:read"}}}
	hh.Pages.Set(gated)
	hh.FlushRebuild()
	assert.Equal(t, 3, first.count(), "a security change re-parses that page alone")

	second := newCountingChecker()
	useChecker(hh, second)
	hh.RebuildMux()
	assert.Equal(t, 2, second.count(), "a new checker re-parses every page")

	hh.mu.Lock()
	hh.host = &kdexv1alpha1.KDexHostSpec{Security: &[]kdexv1alpha1.SecurityRequirement{{"bearer": {"members:read"}}}}
	hh.mu.Unlock()
	hh.RebuildMux()
	assert.Equal(t, 3, second.count(), "a new host security re-parses the page that falls back to it")
}
