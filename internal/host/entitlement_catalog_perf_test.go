package host

import (
	"fmt"
	"math/rand/v2"
	"net/http"
	"slices"
	"strings"
	"testing"

	openapi "github.com/getkin/kin-openapi/openapi3"
	"github.com/go-logr/logr"
	entitlements "github.com/kdex-tech/entitlements/go"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// legacyCatalogFrom is catalogFrom as of a25e34f, before the held set was
// indexed once per call (#277 quad, perf P2 / DRY F5), with its contextual
// split read through parseShape (splitContextualLeaf, its old wrapper, is
// gone). It is kept as the oracle for TestCatalogFrom_EquivalentToLegacy: the
// index is a pure optimization and must not change a single offer. Remove it,
// and that test, when entitlements#11's parse-once API lands and catalogFrom
// is rebuilt on it.
func legacyCatalogFrom(pairs map[string]map[string]struct{}, scopes map[string]struct{}, held []string) entitlementCatalog {
	clamp := held != nil
	cat := entitlementCatalog{Resources: []catalogResource{}, Scopes: []string{}}
	for _, resource := range sortedKeys(pairs) {
		res := catalogResource{Resource: resource}
		for _, verb := range sortedKeys(pairs[resource]) {
			if !clamp {
				res.Verbs = append(res.Verbs, catalogVerbChoice{Verb: verb})
				continue
			}
			all, names, contexts := legacyGrantable(held, resource, verb)
			if !all && len(names) == 0 && len(contexts) == 0 {
				continue
			}
			choice := catalogVerbChoice{Verb: verb, All: new(all), Contexts: contexts}
			if !all {
				choice.Names = names
			}
			res.Verbs = append(res.Verbs, choice)
		}
		if len(res.Verbs) > 0 {
			cat.Resources = append(cat.Resources, res)
		}
	}
	for _, scope := range sortedKeys(scopes) {
		if !clamp || slices.Contains(held, scope) {
			cat.Scopes = append(cat.Scopes, scope)
		}
	}
	return cat
}

func legacyGrantable(held []string, resource, verb string) (bool, []string, []catalogContextChoice) {
	var names, contextless []string
	for _, h := range held {
		parts := strings.Split(h, ":")
		if len(parts) < 2 || len(parts) > 3 || parts[0] != resource {
			continue
		}
		if entitlements.Dominates(h, resource+":*:"+verb) {
			return true, nil, nil
		}
		contextless = append(contextless, h)
		if len(parts) == 3 && entitlements.Dominates(h, resource+":"+parts[1]+":"+verb) &&
			!slices.Contains(names, parts[1]) {
			names = append(names, parts[1])
		}
	}
	slices.Sort(names)
	return false, names, legacyGrantableContexts(held, contextless, resource, verb)
}

func legacyGrantableContexts(held, contextless []string, resource, verb string) []catalogContextChoice {
	covered := func(candidate string) bool {
		for _, c := range contextless {
			if entitlements.Dominates(c, candidate) {
				return true
			}
		}
		return false
	}
	byChain := map[string]*catalogContextChoice{}
	at := func(chain string) *catalogContextChoice {
		c := byChain[chain]
		if c == nil {
			c = &catalogContextChoice{Context: chain}
			byChain[chain] = c
		}
		return c
	}
	for _, h := range held {
		sh := parseShape(h)
		if sh.kind != shapeContextual || sh.resource != resource {
			continue
		}
		chain, name := sh.chain, sh.name
		prefix := chain + "@" + resource + ":"
		if entitlements.Dominates(h, prefix+"*:"+verb) {
			at(chain).All = true
			continue
		}
		candidate := prefix + name + ":" + verb
		if entitlements.Dominates(h, candidate) && !covered(candidate) {
			c := at(chain)
			if !slices.Contains(c.Names, name) {
				c.Names = append(c.Names, name)
			}
		}
	}
	if len(byChain) == 0 {
		return nil
	}
	out := make([]catalogContextChoice, 0, len(byChain))
	for _, chain := range sortedKeys(byChain) {
		c := *byChain[chain]
		if c.All {
			c.Names = nil
		}
		slices.Sort(c.Names)
		out = append(out, c)
	}
	return out
}

// mixedHeld is the quad perf lens's mixed held set: a quarter each of
// context-less names, contextual names, contextual wildcards and grants on
// other resources, spread over res declared resources and 3 verbs.
func mixedHeld(n, res int) []string {
	held := make([]string, 0, n)
	for i := range n {
		r, verb := fmt.Sprintf("res%d", i%res), fmt.Sprintf("v%d", i%3)
		switch i % 4 {
		case 0:
			held = append(held, fmt.Sprintf("%s:name%d:%s", r, i, verb))
		case 1:
			held = append(held, fmt.Sprintf("vector_stores:vs%d@%s:name%d:%s", i%7, r, i, verb))
		case 2:
			held = append(held, fmt.Sprintf("vector_stores:vs%d@%s:*:%s", i%7, r, verb))
		default:
			held = append(held, fmt.Sprintf("other%d:x:read", i))
		}
	}
	return held
}

func mixedPairs(res int) map[string]map[string]struct{} {
	pairs := map[string]map[string]struct{}{}
	for j := range res {
		pairs[fmt.Sprintf("res%d", j)] = map[string]struct{}{"v0": {}, "v1": {}, "v2": {}}
	}
	return pairs
}

// randomHeld draws grants from a small grammar-shaped vocabulary, so the same
// names, chains and verbs recur and every catalog branch (all, names,
// suppression, merging, multi-level and '@'-named chains, malformed held
// strings) is hit.
func randomHeld(r *rand.Rand) []string {
	resources := []string{"tags", "roles", "files", "vector_stores", ""}
	names := []string{"a", "b", "*", "", "alice@x.com", "{x}", "%2A"}
	verbs := []string{"read", "update", "all", ""}
	chains := []string{"vector_stores:vs_x", "vector_stores:*", "tenants:t1@vector_stores:vs_x", "users:alice@x.com", "t:", ":x"}
	pick := func(s []string) string { return s[r.IntN(len(s))] }
	held := make([]string, r.IntN(12))
	for i := range held {
		switch r.IntN(6) {
		case 0:
			held[i] = pick(resources) + ":" + pick(names) + ":" + pick(verbs)
		case 1:
			held[i] = pick(resources) + ":" + pick(verbs)
		case 2, 3:
			held[i] = pick(chains) + "@" + pick(resources) + ":" + pick(names) + ":" + pick(verbs)
		case 4:
			held[i] = pick([]string{"roles_create", "unrelated", "a:b:c:d", "a:b@c:d:e:f", "tags"})
		default:
			held[i] = pick(chains) + "@" + pick(chains) + "@" + pick(resources) + ":" + pick(names) + ":" + pick(verbs)
		}
	}
	return held
}

// The held-set index is a pure optimization: catalogFrom answers exactly what
// the pre-index code did, on the fixture's table, the perf lens's mixed sets
// and a seeded random sweep.
func TestCatalogFrom_EquivalentToLegacy(t *testing.T) {
	declared := map[string]map[string]struct{}{
		"tags":          {"read": {}, "update": {}, "all": {}},
		"roles":         {"assign": {}, "read": {}},
		"files":         {"read": {}},
		"vector_stores": {"read": {}},
		"":              {"read": {}},
	}
	scopes := map[string]struct{}{"roles_create": {}, "tags": {}}

	check := func(t *testing.T, pairs map[string]map[string]struct{}, held []string) {
		t.Helper()
		require.Equal(t, legacyCatalogFrom(pairs, scopes, held), catalogFrom(pairs, scopes, held), "held=%q", held)
	}
	for _, held := range [][]string{
		nil, {},
		{"vector_stores:vs_x@tags:*:read"},
		{"vector_stores:vs_y@tags:beta:read", "vector_stores:vs_x@tags:b:read", "vector_stores:vs_y@tags:alpha:read",
			"vector_stores:vs_x@tags:*:all", "vector_stores:vs_y@tags:beta:read"},
		{"tags:*:read", "vector_stores:vs_x@tags:*:read", "tags:staff:update",
			"vector_stores:vs_x@tags:staff:update", "vector_stores:vs_x@tags:other:update"},
		{"tags:staff:all", "vector_stores:vs_x@tags:staff:read", "tags::update", "tags:read"},
		{"roles:analysts:assign", "roles:engineers:all", "roles_create", "unrelated"},
		{"users:alice@x.com@tags:*:read", "tenants:t1@vector_stores:vs_x@tags:a:read", "t:@tags:n:read"},
	} {
		check(t, declared, held)
	}
	for _, size := range [][2]int{{10, 20}, {100, 20}, {200, 5}} {
		check(t, mixedPairs(size[1]), mixedHeld(size[0], size[1]))
	}
	r := rand.New(rand.NewPCG(277, 5))
	for range 3000 {
		check(t, declared, randomHeld(r))
	}
}

// Everything the catalog and the names route derive from registeredPaths --
// the declared pairs, scopes and context-only marks, and the listing index --
// is computed by publishRegisteredPathsLocked, under the write lock, so a
// request walks no spec and re-parses no extension, and the first readers
// after a rebuild compute nothing (#314 quad 2, perf P3/P4). Each publish
// replaces it (one generation each).
func TestPublish_DerivesTheCatalogAndListingsOnce(t *testing.T) {
	pathWith := func(req string, listing any) map[string]ko.PathInfo {
		return map[string]ko.PathInfo{"/api/x": {Type: ko.FunctionPathType, API: ko.OpenAPI{Paths: map[string]ko.PathItem{
			"/api/x": {Get: &openapi.Operation{
				Security:   &openapi.SecurityRequirements{{"bearer": {req}}},
				Extensions: map[string]any{kdexResourceListingExtension: listing},
			}},
		}}}}
	}
	hh := &HostHandler{log: logr.Discard()}
	assert.Empty(t, hh.publishedLocked().pairs, "nothing published yet: an empty set, never a walk")

	hh.mu.Lock()
	hh.publishRegisteredPathsLocked(pathWith("vector_stores:{vs}@first:{n}:read", map[string]any{"resource": "first", "contexts": []any{"vector_stores"}}))
	hh.mu.Unlock()
	p := hh.published
	require.NotNil(t, p, "derived at publish, before any request")
	assert.Equal(t, uint64(1), p.gen)
	assert.Contains(t, p.pairs, "first")
	assert.Equal(t, map[string][]string{"first": {"vector_stores"}}, p.contextOnly)
	assert.Equal(t, map[string]listingEntry{"first": {route: "/api/x", contexts: []string{"vector_stores"}}}, p.listings)
	hh.mu.RLock()
	assert.Same(t, p, hh.publishedLocked(), "readers get the published set as is")
	hh.mu.RUnlock()

	hh.mu.Lock()
	hh.publishRegisteredPathsLocked(pathWith("second:read", map[string]any{"resource": "second", "contexts": []any{"*"}}))
	hh.mu.Unlock()
	p = hh.publishedLocked()
	assert.Equal(t, uint64(2), p.gen)
	assert.Contains(t, p.pairs, "second")
	assert.NotContains(t, p.pairs, "first", "a publish replaces the derived set")
	require.Contains(t, p.listings, "second")
	assert.Error(t, p.listings["second"].err, "a faulty declaration is indexed as a fault")
	assert.NotContains(t, p.listings, "first")
}

// The catalog answers from the published generation: a publish invalidates
// what the previous one derived.
func TestEntitlementCatalog_PublishInvalidatesTheCache(t *testing.T) {
	pathWith := func(req string) map[string]ko.PathInfo {
		return map[string]ko.PathInfo{"/api/x": {Type: ko.SystemPathType, API: ko.OpenAPI{Paths: map[string]ko.PathItem{
			"/api/x": {Get: &openapi.Operation{Security: &openapi.SecurityRequirements{{"bearer": {req}}}}},
		}}}}
	}
	hh := &HostHandler{log: logr.Discard()}
	publish := func(paths map[string]ko.PathInfo) {
		hh.mu.Lock()
		defer hh.mu.Unlock()
		hh.publishRegisteredPathsLocked(paths)
	}
	mux := http.NewServeMux()
	hh.entitlementCatalogHandler(mux, map[string]ko.PathInfo{})
	resources := func() []string {
		_, body := getCatalog(t, mux, "?all=true", nil)
		var out []string
		for _, r := range body.Resources {
			out = append(out, r.Resource)
		}
		return out
	}

	publish(pathWith("first:read"))
	require.Equal(t, []string{"first"}, resources())
	require.Equal(t, []string{"first"}, resources(), "the same generation answers the same")
	publish(pathWith("third:read"))
	require.Equal(t, []string{"third"}, resources(), "a publish invalidates the cache")
}

// BenchmarkCatalogFrom runs the quad perf lens's mixed held sets, plus its
// worst case: one declared pair, 500 context-less names and 500 contextual
// names on it.
func BenchmarkCatalogFrom(b *testing.B) {
	for _, size := range [][2]int{{10, 20}, {100, 20}, {100, 100}, {1000, 20}, {1000, 100}} {
		held, pairs := mixedHeld(size[0], size[1]), mixedPairs(size[1])
		b.Run(fmt.Sprintf("held=%d/res=%d", size[0], size[1]), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				catalogFrom(pairs, nil, held)
			}
		})
	}
	var held []string
	for i := range 500 {
		held = append(held, fmt.Sprintf("tags:n%d:read", i), fmt.Sprintf("vector_stores:vs_x@tags:m%d:read", i))
	}
	pairs := map[string]map[string]struct{}{"tags": {"read": {}}}
	b.Run("contextless-covered/held=1000", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			catalogFrom(pairs, nil, held)
		}
	})
	// The quad 2 perf lens's P1: 500 wildcard-named context-less grants for
	// OTHER verbs and 500 contextual names, so every contextual candidate
	// used to be checked against every wildcard.
	held = nil
	for i := range 500 {
		held = append(held, fmt.Sprintf("tags:*:v%d", i), fmt.Sprintf("vector_stores:vs%d@tags:n%d:read", i, i))
	}
	b.Run("wild-other-verbs/held=1000", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			catalogFrom(pairs, nil, held)
		}
	})
}
