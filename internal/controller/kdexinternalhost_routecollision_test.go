/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package controller

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/go-logr/logr"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"

	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/host"
	"github.com/kdex-tech/host-manager/internal/page"
)

// TestRouteCollisionCause pins the Degraded(RouteCollision) message for a
// page-vs-page collision (unchanged) and for a refused KDexFunction route,
// whose conflicting route is either a tracked page/function or an untracked
// built-in route. The entries are sorted, so the message is byte-stable
// whatever order the HostHandler recorded them in.
func TestRouteCollisionCause(t *testing.T) {
	collisions := []host.RouteCollision{
		{Pattern: "GET /fr/{$}", WinnerName: "home", WinnerBasePath: "/", LoserName: "fr-page", LoserBasePath: "/fr"},
		{Pattern: "/x/v1/", ConflictingPattern: "GET /x/{path...}", WinnerName: "catchall", WinnerBasePath: "/x", LoserName: "KDexFunction/api", LoserBasePath: "/x/v1"},
		{Pattern: "/api", ConflictingPattern: "/api", WinnerName: "KDexFunction/a", WinnerBasePath: "/api", LoserName: "KDexFunction/b", LoserBasePath: "/api"},
		{Pattern: "/-/x", LoserName: "KDexFunction/sys", LoserBasePath: "/-/x"},
	}
	want := `4 route collision(s) detected; each refused route is unreachable for its loser: ` +
		`/-/x conflicts with an existing route, refused for function "sys" (basePath "/-/x"); ` +
		`/api conflicts with /api claimed by function "a" (basePath "/api"), refused for function "b" (basePath "/api"); ` +
		`/x/v1/ conflicts with GET /x/{path...} claimed by page "catchall" (basePath "/x"), refused for function "api" (basePath "/x/v1"); ` +
		`GET /fr/{$} claimed by page "home" (basePath "/"), refused for page "fr-page" (basePath "/fr")`
	if got := routeCollisionCause(collisions).message(); got != want {
		t.Fatalf("routeCollisionCause:\n got: %s\nwant: %s", got, want)
	}
	slices.Reverse(collisions)
	if got := routeCollisionCause(collisions).message(); got != want {
		t.Fatalf("routeCollisionCause, reversed input:\n got: %s\nwant: %s", got, want)
	}
}

// TestDegradedCauseNamesCap: a cause lists at most 10 names, sorted, then
// "and N more"; the count in its summary is the full count.
func TestDegradedCauseNamesCap(t *testing.T) {
	names := make([]string, 25)
	for i := range names {
		names[i] = fmt.Sprintf("KDexPage/ns/p%02d", 24-i)
	}
	var conds []metav1.Condition
	setDegradedCauses(&conds, []degradedCause{{reason: "UnbindablePageRequirement", summary: "%d page(s) denied", names: names}})
	c := meta.FindStatusCondition(conds, string(kdexv1alpha1.ConditionTypeDegraded))
	if c == nil || c.Reason != "UnbindablePageRequirement" {
		t.Fatalf("cause: %+v", c)
	}
	want := "25 page(s) denied: KDexPage/ns/p00; KDexPage/ns/p01; KDexPage/ns/p02; KDexPage/ns/p03; KDexPage/ns/p04; " +
		"KDexPage/ns/p05; KDexPage/ns/p06; KDexPage/ns/p07; KDexPage/ns/p08; KDexPage/ns/p09; and 15 more"
	if c.Message != want {
		t.Fatalf("message:\n got: %s\nwant: %s", c.Message, want)
	}
}

// TestDegradedMessageCap: the whole Degraded message stays within 4096
// bytes, on a rune boundary, however long the names are.
func TestDegradedMessageCap(t *testing.T) {
	long := func(prefix string) []string {
		out := make([]string, 10)
		for i := range out {
			out[i] = fmt.Sprintf("%s%02d-%s", prefix, i, strings.Repeat("é", 400))
		}
		return out
	}
	var conds []metav1.Condition
	setDegradedCauses(&conds, []degradedCause{
		{reason: routeCollisionConditionReason, summary: "%d route collision(s)", names: long("a")},
		{reason: emptyIngressPathConditionReason, summary: "%d backend(s)", names: long("b")},
	})
	c := meta.FindStatusCondition(conds, string(kdexv1alpha1.ConditionTypeDegraded))
	if c == nil || c.Reason != "Multiple" {
		t.Fatalf("cause: %+v", c)
	}
	if len(c.Message) > 4096 {
		t.Fatalf("message is %d bytes, cap is 4096", len(c.Message))
	}
	if !utf8.ValidString(c.Message) {
		t.Fatal("message was cut inside a rune")
	}
	if !strings.HasPrefix(c.Message, "RouteCollision: 10 route collision(s): a00-") {
		t.Fatalf("message prefix: %.80s", c.Message)
	}
}

// TestDegradedMessageCap_EveryReasonSurvives: with three long causes, each
// gets an equal share of the 4096-byte budget, so every reason label and
// summary stays in the message, rather than the tail ones being cut off.
func TestDegradedMessageCap_EveryReasonSurvives(t *testing.T) {
	long := func(prefix string) []string {
		out := make([]string, 10)
		for i := range out {
			out[i] = fmt.Sprintf("%s%02d-%s", prefix, i, strings.Repeat("x", 600))
		}
		return out
	}
	var conds []metav1.Condition
	setDegradedCauses(&conds, []degradedCause{
		{reason: routeCollisionConditionReason, summary: "%d route collision(s)", names: long("a")},
		{reason: emptyIngressPathConditionReason, summary: "%d backend(s)", names: long("b")},
		{reason: unbindablePageConditionReason, summary: "%d page(s) denied", names: long("c")},
	})
	c := meta.FindStatusCondition(conds, string(kdexv1alpha1.ConditionTypeDegraded))
	if c == nil || c.Reason != "Multiple" {
		t.Fatalf("cause: %+v", c)
	}
	if len(c.Message) > 4096 {
		t.Fatalf("message is %d bytes, cap is 4096", len(c.Message))
	}
	for _, part := range []string{
		"RouteCollision: 10 route collision(s): a00-",
		"EmptyIngressPath: 10 backend(s): b00-",
		"UnbindablePageRequirement: 10 page(s) denied: c00-",
	} {
		if !strings.Contains(c.Message, part) {
			t.Fatalf("message lacks %q:\n%s", part, c.Message)
		}
	}
}

// TestDegradedNameCap: one name is at most 256 bytes, cut on a rune
// boundary and marked with "…".
func TestDegradedNameCap(t *testing.T) {
	// "ab" then two-byte runes: byte 253 falls inside a rune.
	name := "ab" + strings.Repeat("é", 300)
	var conds []metav1.Condition
	setDegradedCauses(&conds, []degradedCause{{reason: emptyIngressPathConditionReason, summary: "%d backend(s)", names: []string{name}}})
	c := meta.FindStatusCondition(conds, string(kdexv1alpha1.ConditionTypeDegraded))
	if c == nil {
		t.Fatal("no Degraded condition")
	}
	got, ok := strings.CutPrefix(c.Message, "1 backend(s): ")
	if !ok {
		t.Fatalf("message: %.80s", c.Message)
	}
	if len(got) > 256 {
		t.Fatalf("name is %d bytes, cap is 256", len(got))
	}
	if !strings.HasSuffix(got, "…") || !strings.HasPrefix(got, "abé") {
		t.Fatalf("name not marked as cut: %q", got)
	}
	if !utf8.ValidString(got) {
		t.Fatal("name was cut inside a rune")
	}
}

// TestSetDegradedCausesMergesReason: two causes with the same reason are one
// cause (its reason, not Multiple), their names merged and counted together.
func TestSetDegradedCausesMergesReason(t *testing.T) {
	var conds []metav1.Condition
	setDegradedCauses(&conds, []degradedCause{
		{reason: emptyIngressPathConditionReason, summary: "%d backend(s) skipped", names: []string{"KDexTheme/ns/b"}},
		{reason: emptyIngressPathConditionReason, summary: "%d backend(s) skipped", names: []string{"KDexApp/ns/a"}},
	})
	c := meta.FindStatusCondition(conds, string(kdexv1alpha1.ConditionTypeDegraded))
	if c == nil || c.Reason != "EmptyIngressPath" {
		t.Fatalf("cause: %+v", c)
	}
	if want := "2 backend(s) skipped: KDexApp/ns/a; KDexTheme/ns/b"; c.Message != want {
		t.Fatalf("message:\n got: %s\nwant: %s", c.Message, want)
	}
}

// TestSetDegradedCauses pins the host's single Degraded computation (#187):
// no cause is Degraded=False; one cause keeps its own reason and message;
// several render into one condition with reason Multiple, naming each.
func TestSetDegradedCauses(t *testing.T) {
	var conds []metav1.Condition
	setDegradedCauses(&conds, nil)
	c := meta.FindStatusCondition(conds, string(kdexv1alpha1.ConditionTypeDegraded))
	if c == nil || c.Status != metav1.ConditionFalse || c.Message != "no degraded causes" {
		t.Fatalf("no causes: %+v", c)
	}

	empty := emptyIngressPathCauses([]resolvedBackend{
		{Kind: "KDexScriptLibrary", Namespace: "ns", Name: "lib", Backend: kdexv1alpha1.Backend{StaticImage: "example.test/lib:1"}},
		{Kind: "KDexClusterTheme", Name: "theme", Backend: kdexv1alpha1.Backend{StaticImage: "example.test/theme:1"}},
	})
	if len(empty) != 1 {
		t.Fatalf("one EmptyIngressPath cause for every skipped backend, got %d", len(empty))
	}
	setDegradedCauses(&conds, empty)
	c = meta.FindStatusCondition(conds, string(kdexv1alpha1.ConditionTypeDegraded))
	if c == nil || c.Status != metav1.ConditionTrue || c.Reason != "EmptyIngressPath" {
		t.Fatalf("one cause: %+v", c)
	}
	for _, name := range []string{"KDexScriptLibrary/ns/lib", "KDexClusterTheme/theme"} {
		if !strings.Contains(c.Message, name) {
			t.Fatalf("message %q does not name %s", c.Message, name)
		}
	}

	collision := degradedCause{reason: routeCollisionConditionReason, summary: "1 route collision(s) detected"}
	setDegradedCauses(&conds, append([]degradedCause{collision}, empty...))
	c = meta.FindStatusCondition(conds, string(kdexv1alpha1.ConditionTypeDegraded))
	if c == nil || c.Status != metav1.ConditionTrue || c.Reason != "Multiple" {
		t.Fatalf("two causes: %+v", c)
	}
	for _, part := range []string{"RouteCollision: 1 route collision(s) detected", "EmptyIngressPath: ", "KDexScriptLibrary/ns/lib"} {
		if !strings.Contains(c.Message, part) {
			t.Fatalf("message %q lacks %q", c.Message, part)
		}
	}

	if got := emptyIngressPathCauses(nil); got != nil {
		t.Fatalf("no skipped backends, no cause: %+v", got)
	}
}

// TestSplitEmptyIngressPaths: only a configured backend with an empty
// ingressPath is skipped; the CRD owns the ingressPath pattern (#187).
func TestSplitEmptyIngressPaths(t *testing.T) {
	good := resolvedBackend{Name: "good", Backend: kdexv1alpha1.Backend{IngressPath: "/-/good", StaticImage: "example.test/good:1"}}
	empty := resolvedBackend{Name: "empty", Backend: kdexv1alpha1.Backend{StaticImage: "example.test/empty:1"}}
	emptyServer := resolvedBackend{Name: "empty-server", Backend: kdexv1alpha1.Backend{ServerImage: "example.test/server:1"}}
	kept, skipped := splitEmptyIngressPaths([]resolvedBackend{good, empty, emptyServer}, "example.test/default:1")
	if len(kept) != 1 || kept[0].Name != "good" {
		t.Fatalf("kept: %+v", kept)
	}
	if len(skipped) != 2 || skipped[0].Name != "empty" || skipped[1].Name != "empty-server" {
		t.Fatalf("skipped: %+v", skipped)
	}
}

// TestUnbindablePageCauses: one UnbindablePageRequirement cause naming each
// page, at most 10 then "and N more"; a host-level requirement is reported
// once; none is no cause (#196).
func TestUnbindablePageCauses(t *testing.T) {
	if got := unbindablePageCauses(nil, false); got != nil {
		t.Fatalf("nothing unbindable, no cause: %+v", got)
	}

	pages := make([]string, 12)
	for i := range pages {
		pages[i] = fmt.Sprintf("p%02d", i)
	}
	var conds []metav1.Condition
	setDegradedCauses(&conds, unbindablePageCauses(pages, false))
	c := meta.FindStatusCondition(conds, string(kdexv1alpha1.ConditionTypeDegraded))
	if c == nil || c.Status != metav1.ConditionTrue || c.Reason != "UnbindablePageRequirement" {
		t.Fatalf("pages: %+v", c)
	}
	for _, part := range []string{"12 page(s)", `page "p00"`, `page "p09"`, "and 2 more"} {
		if !strings.Contains(c.Message, part) {
			t.Fatalf("message %q lacks %q", c.Message, part)
		}
	}
	if strings.Contains(c.Message, `page "p10"`) {
		t.Fatalf("message %q lists more than 10 pages", c.Message)
	}

	setDegradedCauses(&conds, unbindablePageCauses(nil, true))
	c = meta.FindStatusCondition(conds, string(kdexv1alpha1.ConditionTypeDegraded))
	if c == nil || c.Reason != "UnbindablePageRequirement" || !strings.Contains(c.Message, "host-level") || strings.Contains(c.Message, "page \"") {
		t.Fatalf("host-level only: %+v", c)
	}

	setDegradedCauses(&conds, unbindablePageCauses([]string{"store"}, true))
	c = meta.FindStatusCondition(conds, string(kdexv1alpha1.ConditionTypeDegraded))
	if c == nil || c.Reason != "UnbindablePageRequirement" || !strings.Contains(c.Message, "host-level") ||
		!strings.Contains(c.Message, `1 page(s)`) || !strings.Contains(c.Message, `page "store"`) {
		t.Fatalf("host-level and a page: %+v", c)
	}
}

// unbindableHostHandler is a HostHandler whose one page, "store", declares
// a security requirement with a {placeholder} a page cannot bind.
func unbindableHostHandler(t *testing.T) *host.HostHandler {
	t.Helper()
	cm, err := cache.NewCacheManager("", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	hh := host.NewHostHandler(nil, "test-host", "default", logr.Discard(), cm)
	hh.SetHost(
		context.Background(),
		&kdexv1alpha1.KDexHostSpec{DefaultLang: "en"},
		nil, nil, nil, nil, "", nil, nil,
		&auth.Exchanger{}, &auth.Config{}, "http", nil, time.Now(),
	)
	hh.Pages.Set(page.PageHandler{
		Name:         "store",
		MainTemplate: "<html><body>store</body></html>",
		Page: &kdexv1alpha1.KDexPageSpec{
			Label:    "store",
			Paths:    kdexv1alpha1.Paths{BasePath: "/store"},
			Security: &[]kdexv1alpha1.SecurityRequirement{{"bearer": {"vector_stores:{vector_store_id}:read"}}},
		},
		Status: &kdexv1alpha1.KDexObjectStatus{ObservedGeneration: 1, Attributes: map[string]string{"archetype.generation": "1"}},
	})
	hh.FlushRebuild()
	return hh
}

// TestSetDegradedCondition_UnbindablePage: the host's single Degraded
// computation reads the HostHandler's unbindable pages: alone, reason
// UnbindablePageRequirement naming the page; with an empty-ingressPath
// backend, reason Multiple and both messages (#196).
func TestSetDegradedCondition_UnbindablePage(t *testing.T) {
	r := &KDexInternalHostReconciler{HostHandler: unbindableHostHandler(t)}

	ih := &kdexv1alpha1.KDexInternalHost{}
	r.setDegradedCondition(ih, nil)
	c := meta.FindStatusCondition(ih.Status.Conditions, string(kdexv1alpha1.ConditionTypeDegraded))
	if c == nil || c.Status != metav1.ConditionTrue || c.Reason != "UnbindablePageRequirement" || !strings.Contains(c.Message, `page "store"`) {
		t.Fatalf("unbindable page alone: %+v", c)
	}

	ih = &kdexv1alpha1.KDexInternalHost{}
	r.setDegradedCondition(ih, emptyIngressPathCauses([]resolvedBackend{
		{Kind: "KDexScriptLibrary", Namespace: "default", Name: "empty-lib", Backend: kdexv1alpha1.Backend{StaticImage: "example.test/lib:1"}},
	}))
	c = meta.FindStatusCondition(ih.Status.Conditions, string(kdexv1alpha1.ConditionTypeDegraded))
	if c == nil || c.Status != metav1.ConditionTrue || c.Reason != "Multiple" {
		t.Fatalf("with an empty ingressPath: %+v", c)
	}
	for _, part := range []string{"UnbindablePageRequirement: ", `page "store"`, "EmptyIngressPath: ", "KDexScriptLibrary/default/empty-lib"} {
		if !strings.Contains(c.Message, part) {
			t.Fatalf("message %q lacks %q", c.Message, part)
		}
	}
}
