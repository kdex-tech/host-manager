/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package controller

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"

	"github.com/kdex-tech/host-manager/internal/host"
)

// TestFormatRouteCollisions pins the Degraded(RouteCollision) message for a
// page-vs-page collision (unchanged) and for a refused KDexFunction route,
// whose conflicting route is either a tracked page/function or an untracked
// built-in route. The entries are sorted, so the message is byte-stable
// whatever order the HostHandler recorded them in.
func TestFormatRouteCollisions(t *testing.T) {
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
	if got := formatRouteCollisions(collisions); got != want {
		t.Fatalf("formatRouteCollisions:\n got: %s\nwant: %s", got, want)
	}
	slices.Reverse(collisions)
	if got := formatRouteCollisions(collisions); got != want {
		t.Fatalf("formatRouteCollisions, reversed input:\n got: %s\nwant: %s", got, want)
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
	if c == nil || c.Status != metav1.ConditionFalse {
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
