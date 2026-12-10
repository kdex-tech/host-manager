package host

import (
	"context"
	"testing"

	"github.com/kdex-tech/host-manager/internal/page"
	"github.com/stretchr/testify/require"
	"golang.org/x/text/language"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// navAliasFixture is sitemapFixture plus aliases of a public page, a gated
// page, a missing page and a function, so an alias entry's Href depends on
// its target's visibility.
func navAliasFixture(t *testing.T) *HostHandler {
	t.Helper()
	hh := sitemapFixture(t,
		aliasPH("docs-alias", "/d", "", kdexv1alpha1.RewriteSpec{TargetRef: pageRef("docs"), Canonical: true}),
		aliasPH("intro-alias", "/i", "", kdexv1alpha1.RewriteSpec{TargetRef: pageRef("docs"), Path: "intro"}),
		aliasPH("admin-alias", "/a", "", kdexv1alpha1.RewriteSpec{TargetRef: pageRef("admin")}),
		aliasPH("ghost-alias", "/g", "", kdexv1alpha1.RewriteSpec{TargetRef: pageRef("ghost")}),
		aliasPH("billing-alias", "/b", "", kdexv1alpha1.RewriteSpec{
			TargetRef: kdexv1alpha1.KDexObjectReference{Kind: "KDexFunction", Name: "billing"}}),
	)
	hh.mu.Lock()
	hh.functions = []kdexv1alpha1.KDexFunction{{
		ObjectMeta: metav1ObjectMeta("billing"),
		Spec:       kdexv1alpha1.KDexFunctionSpec{API: kdexv1alpha1.API{BasePath: "/api/billing"}},
		Status:     kdexv1alpha1.KDexFunctionStatus{State: kdexv1alpha1.KDexFunctionStateReady},
	}}
	hh.mu.Unlock()
	return hh
}

func aliasesOf(hh *HostHandler) []page.PageHandler {
	var out []page.PageHandler
	for _, ph := range hh.tree.pages {
		if ph.Page.Rewrite != nil {
			out = append(out, ph)
		}
	}
	return out
}

// An alias's target visibility comes from the build's own per-page
// decisions, so a tree build costs one check per page (P), not one more per
// rewrite alias (P+A). Proof of reuse: after the build, the target's
// requirements are made unparsed, which visibleInTree would hide; the
// recorded decision still lists the target's path.
func TestRewriteEntry_ReusesTheBuildsVisibility(t *testing.T) {
	hh := navAliasFixture(t)
	en := language.Make("en")
	hh.mu.Lock()
	defer hh.mu.Unlock()

	ents := hh.treeEntitlements(entitledSitemapReq().Context())
	vis := hh.visibleChildren(ents)
	admin, ok := hh.tree.byName["admin"]
	require.True(t, ok)
	admin.ParsedRequirements = nil
	hh.tree.byName["admin"] = admin
	require.False(t, hh.visibleInTree(admin, ents), "re-checked, the doctored target would be hidden")

	alias := hh.tree.byName["admin-alias"]
	require.Equal(t, "/admin", hh.rewriteEntry(alias, &en, ents, vis).Href, "the build's decision is reused")
	require.Empty(t, hh.rewriteEntry(alias, &en, ents, treeVisibility{}).Href,
		"without a recorded decision it falls back to visibleInTree")
}

// Reusing the decisions changes no entry: for every caller, language and
// alias, rewriteEntry with the build's decisions answers exactly as with a
// fresh visibleInTree per target.
func TestRewriteEntry_RecordedVisibilityIsEquivalent(t *testing.T) {
	hh := navAliasFixture(t)
	hh.mu.RLock()
	defer hh.mu.RUnlock()

	for _, ctx := range []context.Context{context.Background(), entitledSitemapReq().Context()} {
		ents := hh.treeEntitlements(ctx)
		vis := hh.visibleChildren(ents)
		for _, l := range []language.Tag{language.Make("en"), language.Make("fr")} {
			for _, alias := range aliasesOf(hh) {
				require.Equal(t, hh.rewriteEntry(alias, &l, ents, treeVisibility{}), hh.rewriteEntry(alias, &l, ents, vis),
					"alias %s, lang %s", alias.Name, l)
			}
		}
	}
	require.Len(t, aliasesOf(hh), 6, "the fixture's tools alias plus five")
}
