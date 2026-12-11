package host

import (
	"encoding/json"
	"net/http"
	"slices"

	openapi "github.com/getkin/kin-openapi/openapi3"
	entitlements "github.com/kdex-tech/entitlements/go"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/auth/denial"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
)

const (
	entitlementCatalogPath = "/-/entitlements/catalog"

	// kdexEntitlementsExtension is the machine-readable operation extension
	// for requirements an operation checks in handler code rather than at the
	// gate (e.g. one whose value comes from the request body, which
	// x-entitlement-binding cannot read). Unlike the prose
	// x-required-entitlement, every entry is a requirement string the catalog
	// parses. See kdex-tech/host-manager#232.
	kdexEntitlementsExtension = "x-kdex-entitlements"
)

// entitlementCatalogHandler serves which entitlements can be expressed on this
// host: the (resource, verb) pairs and the opaque scopes that something on the
// site actually checks, built from the same registered paths /-/openapi
// serves. A role builder offers these as closed choices instead of free text.
// See kdex-tech/host-manager#232.
//
// By default the catalog is clamped to what the caller holds -- the token's
// entitlements, the set mint_token attenuates against -- so it offers only
// what the caller could grant. It is advice for a UI, not enforcement: a
// writer must still check what it stores with entitlements.VerifyAttenuation.
// ?all=true returns the unclamped catalog, which says no more than the public
// /-/openapi, so it needs no caller.
func (hh *HostHandler) entitlementCatalogHandler(mux *http.ServeMux, registeredPaths map[string]ko.PathInfo) {
	mux.HandleFunc("GET "+entitlementCatalogPath, func(w http.ResponseWriter, r *http.Request) {
		hh.mu.RLock()
		d := hh.publishedLocked()
		hh.mu.RUnlock()

		if r.URL.Query().Get("all") == "true" {
			writeCatalog(w, markContextual(catalogFrom(d.pairs, d.scopes, nil), d.contextOnly, d.contextFilters))
			return
		}

		ac, ok := auth.GetAuthContext(r.Context())
		if !ok {
			denial.Write(w, r, denial.Opts{Outcome: denial.Unauthenticated, Issuer: hh.issuerAddress()})
			return
		}
		held := stringSliceFromClaim(ac["entitlements"])
		writeCatalog(w, markContextual(catalogFrom(d.pairs, d.scopes, held), d.contextOnly, d.contextFilters))
	})

	hh.registerPath(entitlementCatalogPath, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: entitlementCatalogPath,
			Paths: map[string]ko.PathItem{
				entitlementCatalogPath: {
					Description: "The entitlements that can be expressed on this host.",
					Get: &openapi.Operation{
						Description: "Lists the (resource, verb) pairs and opaque scopes something on this host checks: " +
							"every operation's security requirements and " + kdexEntitlementsExtension + " entries, " +
							"plus the implicit pages/read and functions/read identities; a contextual requirement " +
							"(e.g. vector_stores:{vs}@tags:{tag}:read) declares its leaf pair (tags, read). Clamped to the caller's " +
							"held entitlements by default: \"all\" when a held context-less entitlement covers every name, else " +
							"the specific names held; \"contexts\" lists, per held context chain (verbatim, e.g. " +
							"vector_stores:vs_x), whether a held contextual entitlement covers every name there (\"all\") or " +
							"which names, and is omitted when empty. ?all=true returns it unclamped, with no contexts. " +
							"contextual: the builder must pick a context (a Within) for this resource; it lists the " +
							"immediate context resources (e.g. [\"vector_stores\"]) and is present, clamped or not, only " +
							"when every declared requirement on the resource is contextual; such a resource's names listing " +
							"is empty without ?context= (/-/entitlements/resources/{resource}/names). A held context-less " +
							"entitlement on such a resource is still offered (all/names) as authority in every context. " +
							"contextFilters: on a contextual resource, the context resources (a subset of contextual) whose " +
							"names listing declares for it; when listing one of them for a Within on this resource, send " +
							"?for=<this resource> to list only the useful contexts (/-/entitlements/resources/{resource}/names). " +
							"Omitted when empty. " +
							"Advice for a UI, not enforcement.",
						OperationID: "entitlement-catalog-get",
						Parameters: openapi.Parameters{
							&openapi.ParameterRef{Value: &openapi.Parameter{
								Name:        "all",
								In:          "query",
								Description: "true returns the unclamped catalog (no caller needed).",
								Schema:      openapi.NewSchemaRef("", openapi.NewBoolSchema()),
							}},
						},
						Responses: openapi.NewResponses(
							openapi.WithName("200", &openapi.Response{
								Content:     openapi.NewContentWithSchema(&openapi.Schema{Type: &openapi.Types{openapi.TypeObject}}, []string{"application/json"}),
								Description: new("{resources: [{resource, verbs: [{verb, all?, names?, contexts?: [{context, all, names?}]}], contextual?: [ctxResource], contextFilters?: [ctxResource]}], scopes: [...]}"),
							}),
							openapi.WithStatus(401, &openapi.ResponseRef{Ref: ko.RespRefUnauthorized}),
						),
						Summary: "Entitlement catalog",
						Tags:    []string{"system", "auth", "entitlements"},
					},
					Summary: "Entitlement catalog",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)
}

// publishedSet is everything derived from one published registeredPaths
// generation: the declared (resource, verb) pairs, the opaque scopes, the
// context-only marks (declaredEntitlements) and the listing index
// (listingIndex). publishRegisteredPathsLocked computes it under the write
// lock, so no request walks the spec or re-parses an extension, and no first
// reader after a rebuild computes anything under the read lock (#277 quad
// perf P4; #314 quad 2 perf P3/P4). Its maps and slices are shared by every
// request of the generation and never mutated: copy before handing one out
// (markContextual).
type publishedSet struct {
	gen         uint64
	pairs       map[string]map[string]struct{}
	scopes      map[string]struct{}
	contextOnly map[string][]string
	listings    map[string]listingEntry
	// contextFilters maps a contextual resource to the sorted context
	// resources in its contextOnly whose (sound) listing declares for it:
	// the catalog's contextFilters (#324).
	contextFilters map[string][]string
}

// derivePublished computes the publishedSet of paths, generation gen.
func derivePublished(paths map[string]ko.PathInfo, gen uint64) *publishedSet {
	pairs, scopes, contextOnly := declaredEntitlements(paths)
	listings := listingIndex(paths)
	return &publishedSet{gen: gen, pairs: pairs, scopes: scopes, contextOnly: contextOnly, listings: listings,
		contextFilters: contextFiltersOf(contextOnly, listings)}
}

// contextFiltersOf maps each contextual resource to the context resources R
// among its contextOnly marks whose listing accepts for=<resource>
// (acceptsFor, the rule the names route applies), in contextOnly's (sorted)
// order: the catalog's contextFilters, telling a builder to send
// ?for=<resource> when it lists R's names for a Within on resource. A faulty
// listing (err) answers 500, so it is never advertised. Fresh slices:
// nothing here aliases contextOnly. See #324.
func contextFiltersOf(contextOnly map[string][]string, listings map[string]listingEntry) map[string][]string {
	out := map[string][]string{}
	for resource, ctxs := range contextOnly {
		var filters []string
		for _, ctx := range ctxs {
			if l := listings[ctx]; l.err == nil && l.route != "" && l.acceptsFor(ctx, resource, contextOnly) {
				filters = append(filters, ctx)
			}
		}
		if len(filters) > 0 {
			out[resource] = filters
		}
	}
	return out
}

// noPaths is the publishedSet of a handler that has published nothing yet.
var noPaths = &publishedSet{}

// publishedLocked is the current generation's publishedSet. Caller holds
// hh.mu (read or write).
func (hh *HostHandler) publishedLocked() *publishedSet {
	if hh.published == nil {
		return noPaths
	}
	return hh.published
}

// declaredEntitlements walks the registered paths and returns every declared
// (resource -> verbs) pair and every opaque scope. A requirement that is not
// well-formed (entitlements.ValidateRequirement) is skipped rather than
// misreported: the lenient verification parser would read a 4+ segment string
// with a middle lacking '@' (e.g. "a:b:c:d") as an opaque scope. A contextual
// requirement (e.g. "vector_stores:{vs}@tags:{tag}:read") declares its LEAF
// pair, here (tags, read); its context resources are not declared by it.
//
// contextOnly maps each resource declared ONLY by contextual requirements to
// the sorted immediate context resources (the resource of the last context
// in the chain) it is declared under: tags -> [vector_stores] above. A
// resource with any context-less declaration, the implicit identities
// included, is absent (#314).
func declaredEntitlements(paths map[string]ko.PathInfo) (map[string]map[string]struct{}, map[string]struct{}, map[string][]string) {
	pairs := map[string]map[string]struct{}{}
	scopes := map[string]struct{}{}
	contextless := map[string]struct{}{}
	contexts := map[string]map[string]struct{}{}
	addPair := func(resource, verb string) {
		if pairs[resource] == nil {
			pairs[resource] = map[string]struct{}{}
		}
		pairs[resource][verb] = struct{}{}
	}
	add := func(req string) {
		if entitlements.ValidateRequirement(req) != nil {
			return
		}
		// ValidateRequirement admits 4+ segments only in the contextual
		// shape, so an opaque string here is a 1-segment scope.
		switch sh := parseShape(req); sh.kind {
		case shapeOpaque:
			scopes[req] = struct{}{}
		case shapeContextual:
			addPair(sh.resource, sh.verb)
			if contexts[sh.resource] == nil {
				contexts[sh.resource] = map[string]struct{}{}
			}
			contexts[sh.resource][sh.ctxResource] = struct{}{}
		default:
			addPair(sh.resource, sh.verb)
			contextless[sh.resource] = struct{}{}
		}
	}

	for _, info := range paths {
		// The gate's implicit identity requirements never appear in a spec.
		switch info.Type {
		case ko.PagePathType:
			addPair("pages", "read")
			contextless["pages"] = struct{}{}
		case ko.FunctionPathType:
			addPair("functions", "read")
			contextless["functions"] = struct{}{}
		}
		for _, item := range info.API.Paths {
			for _, op := range pathItemOperations(item) {
				if op.Security != nil {
					for _, sr := range *op.Security {
						for _, reqs := range sr {
							for _, req := range reqs {
								add(req)
							}
						}
					}
				}
				for _, req := range extensionStrings(op.Extensions[kdexEntitlementsExtension]) {
					add(req)
				}
			}
		}
	}
	contextOnly := map[string][]string{}
	for resource, ctxs := range contexts {
		if _, plain := contextless[resource]; !plain {
			contextOnly[resource] = sortedKeys(ctxs)
		}
	}
	return pairs, scopes, contextOnly
}

// markContextual sets each catalogued resource's Contextual from contextOnly
// and its ContextFilters from contextFilters, copies: both are per-publish
// caches every request shares, so a response must never alias them.
func markContextual(cat entitlementCatalog, contextOnly, contextFilters map[string][]string) entitlementCatalog {
	for i := range cat.Resources {
		cat.Resources[i].Contextual = slices.Clone(contextOnly[cat.Resources[i].Resource])
		cat.Resources[i].ContextFilters = slices.Clone(contextFilters[cat.Resources[i].Resource])
	}
	return cat
}

func pathItemOperations(item ko.PathItem) []*openapi.Operation {
	ops := make([]*openapi.Operation, 0, 2)
	for _, op := range []*openapi.Operation{
		item.Connect, item.Delete, item.Get, item.Head, item.Options,
		item.Patch, item.Post, item.Put, item.Trace,
	} {
		if op != nil {
			ops = append(ops, op)
		}
	}
	return ops
}

// extensionStrings reads a string-array extension value whether it was built
// in code ([]string), decoded from a CR ([]any), or left raw (json.RawMessage).
// Anything else yields nothing.
func extensionStrings(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case json.RawMessage:
		var out []string
		if json.Unmarshal(t, &out) == nil {
			return out
		}
	}
	return nil
}

type entitlementCatalog struct {
	Resources []catalogResource `json:"resources"`
	Scopes    []string          `json:"scopes"`
}

type catalogResource struct {
	Resource string              `json:"resource"`
	Verbs    []catalogVerbChoice `json:"verbs"`
	// Contextual is set when every declared requirement on the resource is
	// contextual: the sorted immediate context resources it is declared
	// under (e.g. ["vector_stores"] for vector_stores:{vs}@tags:{tag}:read).
	// A builder must have the user pick a context (a Within) for it; its
	// names mean nothing outside one. Omitted otherwise, so a resource with
	// a context-less declaration serves the same bytes as before (#314).
	Contextual []string `json:"contextual,omitempty"`
	// ContextFilters are the sorted context resources R in Contextual whose
	// names listing declares for: [<this resource>] (e.g. ["vector_stores"]
	// for tags when the vector_stores listing declares for: [tags]). It
	// tells a builder: when you list R's names for a Within on this
	// resource, send ?for=<this resource>, and get only the Rs a grant on
	// it means something in. Omitted when empty, so a catalog with no such
	// listing serves the same bytes as before (#324).
	ContextFilters []string `json:"contextFilters,omitempty"`
}

type catalogVerbChoice struct {
	Verb string `json:"verb"`
	// All is set when the caller may grant the verb for every name. Nil when
	// the catalog is unclamped. Context-less grants only.
	All *bool `json:"all,omitempty"`
	// Names are the specific names the caller holds the verb for, when All
	// is false. Context-less grants only.
	Names []string `json:"names,omitempty"`
	// Contexts are what the caller may grant under a context chain, from its
	// held contextual grants (#277). Omitted when empty, so a caller holding
	// only context-less grants sees the same bytes as before contexts existed.
	// Never set when the catalog is unclamped.
	Contexts []catalogContextChoice `json:"contexts,omitempty"`
}

// catalogContextChoice is the grantable part of one held context chain.
type catalogContextChoice struct {
	// Context is the held grant's chain verbatim: everything before the leaf
	// triple, e.g. "vector_stores:vs_x" or "tenants:t1@vector_stores:*".
	Context string `json:"context"`
	// All is set when the caller may grant <context>@<resource>:*:<verb>.
	All bool `json:"all"`
	// Names are the leaf names held under Context, when All is false.
	Names []string `json:"names,omitempty"`
}

// catalogFrom builds the response. With held == nil it is unclamped; otherwise
// a pair is kept only when some held entitlement dominates it for some name,
// either context-less or under some context, and a scope only when it is held
// exactly. Dominance is entitlements.Dominates, the attenuation predicate, so
// the catalog can never offer more than a VerifyAttenuation check at save time
// would accept.
func catalogFrom(pairs map[string]map[string]struct{}, scopes map[string]struct{}, held []string) entitlementCatalog {
	clamp := held != nil
	cat := entitlementCatalog{Resources: []catalogResource{}, Scopes: []string{}}
	var idx heldIndex
	if clamp {
		idx = indexHeld(held)
	}

	for _, resource := range sortedKeys(pairs) {
		res := catalogResource{Resource: resource}
		for _, verb := range sortedKeys(pairs[resource]) {
			if !clamp {
				res.Verbs = append(res.Verbs, catalogVerbChoice{Verb: verb})
				continue
			}
			all, names, contexts := idx.grantable(resource, verb)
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

// heldGrant is one held entitlement and its parse.
type heldGrant struct {
	raw string
	entitlementShape
}

// heldIndex is the held set split once per catalogFrom call and grouped by
// (leaf) resource and verb, so each declared (resource, verb) pair visits
// only the grants that could dominate it: those on its own resource whose
// verb is the pair's or "all" (Dominates) (#277 quad, perf P2 / DRY F5; #314
// quad 2, perf P1). Opaque grants are dropped: they are scopes, never a pair.
type heldIndex struct {
	// contextless are the 2- and 3-segment grants, by resource and verb.
	contextless map[resourceVerb][]heldGrant
	// contextual are the contextual grants, by leaf resource and verb.
	contextual map[resourceVerb][]heldGrant
}

type resourceVerb struct{ resource, verb string }

func indexHeld(held []string) heldIndex {
	idx := heldIndex{contextless: map[resourceVerb][]heldGrant{}, contextual: map[resourceVerb][]heldGrant{}}
	for _, h := range held {
		g := heldGrant{raw: h, entitlementShape: parseShape(h)}
		key := resourceVerb{g.resource, g.verb}
		switch g.kind {
		case shapePlain:
			idx.contextless[key] = append(idx.contextless[key], g)
		case shapeContextual:
			idx.contextual[key] = append(idx.contextual[key], g)
		}
	}
	return idx
}

// forVerb is the grants of m on resource that could dominate verb: those
// held for verb itself and those held for "all".
func forVerb(m map[resourceVerb][]heldGrant, resource, verb string) []heldGrant {
	own := m[resourceVerb{resource, verb}]
	if verb == verbAll {
		return own
	}
	all := m[resourceVerb{resource, verbAll}]
	if len(all) == 0 {
		return own
	}
	return append(slices.Clip(own), all...)
}

// grantable reports, from the context-less held grants on resource, whether
// they dominate resource:*:verb (all) and otherwise the specific names they
// dominate resource:<name>:verb for; and, from the held contextual grants
// whose leaf resource is resource, what each context chain dominates (see
// grantableContexts). Only grants held for verb or "all" are consulted.
func (idx heldIndex) grantable(resource, verb string) (bool, []string, []catalogContextChoice) {
	contextless := forVerb(idx.contextless, resource, verb)
	var names []string
	seen := map[string]struct{}{}
	for _, g := range contextless {
		if entitlements.Dominates(g.raw, resource+":*:"+verb) {
			// A context-less grant covers every context too, so there is
			// nothing left to offer per context.
			return true, nil, nil
		}
		// A wildcard name ("" for <resource>:<verb>, or "*") never gets
		// here with the verb held: it would have dominated above.
		if _, dup := seen[g.name]; isWildcardName(g.name) || dup {
			continue
		}
		if entitlements.Dominates(g.raw, resource+":"+g.name+":"+verb) {
			seen[g.name] = struct{}{}
			names = append(names, g.name)
		}
	}
	slices.Sort(names)
	return false, names, grantableContexts(forVerb(idx.contextual, resource, verb), contextless, resource, verb)
}

// grantableContexts groups the held contextual grants on resource by their
// context chain, verbatim: All when the grant dominates
// <chain>@resource:*:verb, else the leaf names it dominates
// <chain>@resource:<name>:verb for. Entries with the same chain merge (All
// wins over names) and come back sorted by chain.
//
// An offer that a context-less held grant on resource already dominates is
// suppressed, decided by Dominates: a context-less grant covers every
// context, and the top-level names already offer it. Only a grant naming the
// same leaf name, or a wildcard, can dominate it, so only those are asked.
// Chains are not otherwise compared with each other, so a held
// vector_stores:* chain does not hide a vector_stores:x one; each held chain
// is offered as held.
func grantableContexts(contextual, contextless []heldGrant, resource, verb string) []catalogContextChoice {
	if len(contextual) == 0 {
		return nil
	}
	byName := map[string][]string{}
	var wild []string
	for _, c := range contextless {
		if isWildcardName(c.name) {
			wild = append(wild, c.raw)
		} else {
			byName[c.name] = append(byName[c.name], c.raw)
		}
	}
	covered := func(name, candidate string) bool {
		for _, list := range [][]string{byName[name], wild} {
			for _, c := range list {
				if entitlements.Dominates(c, candidate) {
					return true
				}
			}
		}
		return false
	}
	type offer struct {
		all   bool
		names map[string]struct{}
	}
	byChain := map[string]*offer{}
	at := func(chain string) *offer {
		o := byChain[chain]
		if o == nil {
			o = &offer{names: map[string]struct{}{}}
			byChain[chain] = o
		}
		return o
	}
	for _, g := range contextual {
		prefix := g.chain + "@" + resource + ":"
		// No context-less grant dominates resource:*:verb (grantable returned
		// early otherwise), so none dominates this wildcard offer either.
		if entitlements.Dominates(g.raw, prefix+"*:"+verb) {
			at(g.chain).all = true
			continue
		}
		candidate := prefix + g.name + ":" + verb
		if entitlements.Dominates(g.raw, candidate) && !covered(g.name, candidate) {
			at(g.chain).names[g.name] = struct{}{}
		}
	}
	if len(byChain) == 0 {
		return nil
	}
	out := make([]catalogContextChoice, 0, len(byChain))
	for _, chain := range sortedKeys(byChain) {
		o := byChain[chain]
		c := catalogContextChoice{Context: chain, All: o.all}
		if !o.all {
			c.Names = sortedKeys(o.names)
		}
		out = append(out, c)
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// writeCatalog writes the catalog. A clamped body depends on the caller's
// grants, so neither form is ever served from a shared cache.
func writeCatalog(w http.ResponseWriter, cat entitlementCatalog) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", noStoreCacheControl)
	_ = json.NewEncoder(w).Encode(cat)
}
