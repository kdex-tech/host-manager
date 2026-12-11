package page

import (
	"reflect"
	"testing"

	"github.com/go-logr/logr"
	entitlements "github.com/kdex-tech/entitlements/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

func storeHandler(conditionReason string) PageHandler {
	return PageHandler{
		Name:         "home",
		MainTemplate: "<html></html>",
		Page:         &kdexv1alpha1.KDexPageSpec{Label: "Home", Paths: kdexv1alpha1.Paths{BasePath: "/"}},
		Status: &kdexv1alpha1.KDexObjectStatus{
			ObservedGeneration: 3,
			Attributes:         map[string]string{"archetype.generation": "1"},
			Conditions:         []metav1.Condition{{Type: "Ready", Status: metav1.ConditionTrue, Reason: conditionReason}},
		},
	}
}

// A page reconcile woken by a host status write hands the store the handler
// it already holds. The store keeps its own (with the parsed requirements
// the last mux rebuild wrote) and does not ask for a rebuild
// (#325).
func TestPageStore_SetSkipsAnUnchangedHandler(t *testing.T) {
	updates := 0
	s := NewPageStore("h", func(bool) { updates++ }, logr.Discard())

	s.Set(storeHandler("First"))
	require.Equal(t, 1, updates)
	s.UpdateParsedRequirementsBatch(map[string]*entitlements.ParsedRequirements{"home": {}})

	// Same input; only the conditions moved, which feed no route or render.
	s.Set(storeHandler("Second"))
	assert.Equal(t, 1, updates, "an unchanged handler must not ask for a rebuild")
	got, _ := s.Get("home")
	assert.NotNil(t, got.ParsedRequirements, "the stored handler, parsed requirements and all, is kept")

	changed := storeHandler("Second")
	changed.Status.Attributes["archetype.generation"] = "2"
	s.Set(changed)
	assert.Equal(t, 2, updates, "a moved reference generation is a change")

	changed = storeHandler("Second")
	changed.Status.Attributes["archetype.generation"] = "2"
	changed.Header = "<header/>"
	s.Set(changed)
	assert.Equal(t, 3, updates, "a changed header is a change")
}

func TestPageHandler_SameInput(t *testing.T) {
	a := storeHandler("A")
	assert.True(t, a.SameInput(storeHandler("B")))

	b := storeHandler("A")
	b.Page.Label = "Other"
	assert.False(t, a.SameInput(b), "a spec change")

	c := storeHandler("A")
	c.Status = nil
	assert.False(t, a.SameInput(c), "a status appearing or vanishing")
}

// SameInput compares PageHandler field by field, less the fields it
// deliberately skips, and NarrowsAccess names the fields that gate access.
// A new field must be weighed for both: should it rebuild the mux, and can
// it narrow access? This count trips when a field is added or removed, so
// that question gets asked (#325 quad).
func TestPageHandler_FieldsAreAccountedFor(t *testing.T) {
	assert.Equal(t, 14, reflect.TypeFor[PageHandler]().NumField(),
		"PageHandler gained or lost a field: weigh it in SameInput and NarrowsAccess, then update this count")
}

func TestPageHandler_NarrowsAccess(t *testing.T) {
	base := storeHandler("A")
	assert.False(t, base.NarrowsAccess(storeHandler("B")), "same access, other conditions")

	content := storeHandler("A")
	content.MainTemplate = "<html>changed</html>"
	assert.False(t, base.NarrowsAccess(content), "a content change")

	for name, edit := range map[string]func(*PageHandler){
		"security":    func(p *PageHandler) { p.Page.Security = &[]kdexv1alpha1.SecurityRequirement{{"bearer": {"x:read"}}} },
		"basePath":    func(p *PageHandler) { p.Page.BasePath = "/moved" },
		"patternPath": func(p *PageHandler) { p.Page.PatternPath = "/moved/{id}" },
		"mime type":   func(p *PageHandler) { p.Page.MimeType = "text/plain" },
		"rewrite":     func(p *PageHandler) { p.Page.Rewrite = &kdexv1alpha1.RewriteSpec{} },
		"no spec":     func(p *PageHandler) { p.Page = nil },
	} {
		changed := storeHandler("A")
		edit(&changed)
		assert.True(t, base.NarrowsAccess(changed), name)
	}
}

// Delete always asks for an immediate rebuild: a removed page must stop
// serving at once. Set asks for one only when the change narrows access; an
// addition or a content change is debounced (#325 quad).
func TestPageStore_ReportsNarrowingChanges(t *testing.T) {
	var got []bool
	s := NewPageStore("h", func(immediate bool) { got = append(got, immediate) }, logr.Discard())

	s.Set(storeHandler("First"))
	content := storeHandler("First")
	content.Header = "<header/>"
	s.Set(content)
	gated := storeHandler("First")
	gated.Header = "<header/>"
	gated.Page.Security = &[]kdexv1alpha1.SecurityRequirement{{"bearer": {"x:read"}}}
	s.Set(gated)
	s.Delete("home")
	s.Delete("home")

	assert.Equal(t, []bool{false, false, true, true}, got,
		"addition and content change debounced; security change and removal immediate; absent removal silent")
}

// The rebuild writes every page's parse back in one lock hold.
func TestPageStore_UpdateParsedRequirementsBatch(t *testing.T) {
	s := NewPageStore("h", nil, logr.Discard())
	s.Set(storeHandler("First"))
	parsed := &entitlements.ParsedRequirements{}
	s.UpdateParsedRequirementsBatch(map[string]*entitlements.ParsedRequirements{"home": parsed, "absent": parsed})

	got, ok := s.Get("home")
	require.True(t, ok)
	assert.Same(t, parsed, got.ParsedRequirements)
	_, ok = s.Get("absent")
	assert.False(t, ok, "a page the store does not hold is not created")
}
