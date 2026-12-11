package page

import (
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
// (kdex-tech/host-manager#325).
func TestPageStore_SetSkipsAnUnchangedHandler(t *testing.T) {
	updates := 0
	s := NewPageStore("h", func() { updates++ }, logr.Discard())

	s.Set(storeHandler("First"))
	require.Equal(t, 1, updates)
	s.UpdateParsedRequirements("home", entitlements.ParsedRequirements{})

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
