/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package controller

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"

	"github.com/kdex-tech/host-manager/internal/host"
)

// TestFormatRouteCollisions pins the Degraded(RouteCollision) message for a
// page-vs-page collision (unchanged) and for a refused KDexFunction route,
// whose conflicting route is either a tracked page/function or an untracked
// built-in route.
func TestFormatRouteCollisions(t *testing.T) {
	got := formatRouteCollisions([]host.RouteCollision{
		{Pattern: "GET /fr/{$}", WinnerName: "home", WinnerBasePath: "/", LoserName: "fr-page", LoserBasePath: "/fr"},
		{Pattern: "/x/v1/", ConflictingPattern: "GET /x/{path...}", WinnerName: "catchall", WinnerBasePath: "/x", LoserName: "KDexFunction/api", LoserBasePath: "/x/v1"},
		{Pattern: "/api", ConflictingPattern: "/api", WinnerName: "KDexFunction/a", WinnerBasePath: "/api", LoserName: "KDexFunction/b", LoserBasePath: "/api"},
		{Pattern: "/-/x", LoserName: "KDexFunction/sys", LoserBasePath: "/-/x"},
	})
	want := `4 route collision(s) detected; each refused route is unreachable for its loser: ` +
		`GET /fr/{$} claimed by page "home" (basePath "/"), refused for page "fr-page" (basePath "/fr"); ` +
		`/x/v1/ conflicts with GET /x/{path...} claimed by page "catchall" (basePath "/x"), refused for function "api" (basePath "/x/v1"); ` +
		`/api conflicts with /api claimed by function "a" (basePath "/api"), refused for function "b" (basePath "/api"); ` +
		`/-/x conflicts with an existing route, refused for function "sys" (basePath "/-/x")`
	if got != want {
		t.Fatalf("formatRouteCollisions:\n got: %s\nwant: %s", got, want)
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

	collision := degradedCause{reason: routeCollisionConditionReason, message: "1 route collision(s) detected"}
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
