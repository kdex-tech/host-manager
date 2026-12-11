package host

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	openapi "github.com/getkin/kin-openapi/openapi3"
	entitlements "github.com/kdex-tech/entitlements/go"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/auth/denial"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

const (
	resourceNamesPath = "/-/entitlements/resources/{resource}/names"

	// kdexResourceListingExtension declares, on a function's GET operation,
	// that it lists the instances of a resource the function owns:
	//   x-kdex-resource-listing: {resource: roles}
	// The operation answers {items: [{name, label?}], next?} -- name is the
	// resourceName used in entitlements, label its human-readable name -- and
	// takes the same parameters the host serves:
	//   ?q=      type-ahead: a case-insensitive substring of name OR label
	//   ?limit=  page size (the host forwards 1..200; never return more)
	//   ?cursor= the previous page's next, opaque to the host
	// See kdex-tech/host-manager#232.
	//
	// A listing whose names only mean something inside a context (a tag
	// within a vector store) declares the context resources it accepts:
	//   x-kdex-resource-listing: {resource: tags, contexts: [vector_stores]}
	// Each entry must be a resource token; a malformed contexts makes the
	// declaration a configuration fault (500, logged). Such a listing also
	// takes
	//   ?context= <ctxResource>:<ctxName>, one level, ctxName canonical and
	//            concrete, ctxResource one of contexts; forwarded verbatim
	// and lists the names that context holds. Without ?context= the host
	// answers {items: []} and never calls it: a context-less name would be
	// granted as <resource>:<name>:<verb>, which applies in EVERY context.
	// The provider MUST also answer no items when called without context
	// (defense in depth). The host checks only the SHAPE of context and
	// forwards it with the caller's credentials; it does not check that the
	// caller holds anything in that context, so the provider MUST authorize
	// the caller for the context itself. A provider's cursor MUST be bound to
	// the context it was issued under, and a cursor presented under another
	// context treated as invalid. See kdex-tech/host-manager#314.
	//
	// A listing whose names can be narrowed to the useful contexts of a
	// contextual resource declares the resources it can be filtered for:
	//   x-kdex-resource-listing: {resource: vector_stores, for: [tags]}
	// Each entry must be a resource token; a malformed for makes the
	// declaration a configuration fault (500, logged), as for contexts. Such
	// a listing also takes
	//   ?for=    <resource>, one of for, catalogued contextual within this
	//            listing's resource; forwarded verbatim
	// and lists only the names that are a useful context for a grant on
	// <resource> (the stores that declare protected tags). for combines with
	// context. The provider MUST bind its cursor to for, as to context, and
	// for only narrows: the provider still returns only names the caller may
	// see. See kdex-tech/host-manager#324.
	kdexResourceListingExtension = "x-kdex-resource-listing"

	resourceNamesDefaultLimit = 50
	resourceNamesMaxLimit     = 200
	// maxListingResponseBytes bounds what the host buffers from an owner.
	maxListingResponseBytes = 1 << 20
)

// hostNativeResources are listed by the host itself and cannot be claimed by a
// function's listing declaration.
var hostNativeResources = []string{"pages", "functions"}

type resourceName struct {
	Name  string `json:"name"`
	Label string `json:"label,omitempty"`
}

type resourceNamesPage struct {
	Items []resourceName `json:"items"`
	Next  string         `json:"next,omitempty"`
}

// resourceNamesHandler lists the instance names of a resource, for a role
// builder's "pick a name" step. See kdex-tech/host-manager#232.
//
//   - pages and functions are answered by the host: the pages and (ready,
//     non-internal) functions whose gate the caller passes.
//   - any other resource is answered by the function that declares
//     x-kdex-resource-listing for it. The request is re-dispatched into the
//     host's own mux to that function's route, so the function's own gate,
//     FAT and binding run with the caller's credentials, and the owner
//     returns only instances the caller may see. Only q, cursor, limit,
//     context and for are forwarded.
//
// ?context=<ctxResource>:<ctxName> scopes the listing to one context (#314):
// it is accepted only by a listing that declares ctxResource in contexts,
// and is otherwise, or when malformed, a 400. A listing that declares
// contexts answers no names without one, and is not called.
//
// ?for=<resource> narrows the listing to the names that are a useful context
// for a grant on resource (#324): it is accepted only by a listing that
// declares resource in for, when the published catalog marks resource
// contextual within the listed resource, and is otherwise, or when not a
// resource token or given twice, a 400, decided before the owner is asked.
//
// ?verb= narrows the answer to names the caller can grant for that verb
// (entitlements.VerifyAttenuation against the token's entitlements, as
// mint_token does): <resource>:<name>:<verb> against the context-less
// grants, or under a context <ctx>@<resource>:<name>:<verb>, which a
// context-less grant on resource also covers. A verb that is not bare is a
// 400. Two functions declaring the same resource is a configuration fault:
// neither is chosen. A name that is not a canonical resourceName is never
// listed. Both filters run on the page the owner returned, so a page may be
// short, or empty, while next is set.
func (hh *HostHandler) resourceNamesHandler(mux *http.ServeMux, registeredPaths map[string]ko.PathInfo) {
	if hh.authChecker == nil {
		return // auth disabled: no caller to list for
	}

	mux.HandleFunc("GET "+resourceNamesPath, func(w http.ResponseWriter, r *http.Request) {
		log := logf.FromContext(r.Context())
		ac, ok := auth.GetAuthContext(r.Context())
		if !ok {
			denial.Write(w, r, denial.Opts{Outcome: denial.Unauthenticated, Issuer: hh.issuerAddress()})
			return
		}
		held := stringSliceFromClaim(ac["entitlements"])
		resource := r.PathValue("resource")
		query := r.URL.Query()
		q, cursor, verb := query.Get("q"), query.Get("cursor"), query.Get("verb")
		limit := resourceNamesDefaultLimit
		if v := query.Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > resourceNamesMaxLimit {
				http.Error(w, fmt.Sprintf("limit must be 1..%d", resourceNamesMaxLimit), http.StatusBadRequest)
				return
			}
			limit = n
		}
		if verb != "" && !isBareVerb(verb) {
			http.Error(w, "verb must be a bare verb (no ':' or '@')", http.StatusBadRequest)
			return
		}
		// An empty context or for is no context or for (#314, #324).
		listingCtx, ok := singleParam(w, query, "context")
		if !ok {
			return
		}
		forRes, ok := singleParam(w, query, "for")
		if !ok {
			return
		}
		ctxResource, ctxName := "", ""

		var result resourceNamesPage
		if slices.Contains(hostNativeResources, resource) {
			if listingCtx != "" {
				if _, _, err := parseListingContext(listingCtx); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				http.Error(w, fmt.Sprintf("%s is host-native: its listing takes no context", resource), http.StatusBadRequest)
				return
			}
			if forRes != "" {
				msg := fmt.Sprintf("%s is host-native: its listing takes no for", resource)
				if !isResourceToken(forRes) {
					msg = errBadFor
				}
				http.Error(w, msg, http.StatusBadRequest)
				return
			}
			page, err := pageOfNames(hh.hostNativeNames(r, resource), q, cursor, limit)
			if err != nil {
				http.Error(w, "invalid cursor", http.StatusBadRequest)
				return
			}
			result = page
		} else {
			hh.mu.RLock()
			published := hh.publishedLocked()
			hh.mu.RUnlock()
			listing := published.listings[resource]
			route, contexts := listing.route, listing.contexts
			if listing.err != nil {
				log.Error(listing.err, "resource listing is misconfigured", "resource", resource)
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
				return
			}
			if route == "" {
				http.Error(w, http.StatusText(http.StatusNotFound), http.StatusNotFound)
				return
			}
			// The resource exists; only now is its context judged, so an
			// unknown resource is a 404 whatever its context says.
			if listingCtx != "" {
				var err error
				if ctxResource, ctxName, err = parseListingContext(listingCtx); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				if !slices.Contains(contexts, ctxResource) {
					http.Error(w, fmt.Sprintf("the %s listing does not accept context resource %q", resource, ctxResource), http.StatusBadRequest)
					return
				}
			}
			// ?for= is judged on the same published generation as the
			// listing, so the declaration and the catalog's contextual
			// marks it is checked against agree (#324).
			if msg := forRefusal(resource, forRes, listing, published.contextOnly); msg != "" {
				http.Error(w, msg, http.StatusBadRequest)
				return
			}
			if listingCtx == "" && len(contexts) > 0 {
				// Context-scoped names are never listed without their
				// context: the provider is not asked (#314).
				writeNames(w, resourceNamesPage{})
				return
			}
			page, status, header := dispatchListing(mux, r, route, listingQuery{
				q: q, cursor: cursor, listingCtx: listingCtx, forRes: forRes, limit: limit,
			})
			if status != http.StatusOK {
				// The owner's own gate decided (401/403/...): pass its
				// verdict through, keeping its challenge.
				if v := header.Get("WWW-Authenticate"); v != "" {
					w.Header().Set("WWW-Authenticate", v)
				}
				http.Error(w, http.StatusText(status), status)
				return
			}
			if page == nil {
				log.Error(nil, "resource listing returned a malformed response", "resource", resource, "route", route)
				http.Error(w, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
				return
			}
			result = *page
		}

		result.Items = slices.DeleteFunc(result.Items, func(n resourceName) bool {
			return !isListableName(n.Name)
		})
		if verb != "" {
			// Under a context the candidate is <ctx>@<resource>:<name>:<verb>
			// (a canonical name and the bare verb keep it that shape).
			candidates, prefix := heldForResource(held, resource), resource+":"
			if listingCtx != "" {
				candidates, prefix = heldForContext(held, resource, ctxResource, ctxName, verb), listingCtx+"@"+resource+":"
			}
			result.Items = slices.DeleteFunc(result.Items, func(n resourceName) bool {
				_, ok := entitlements.VerifyAttenuation(candidates, []string{prefix + n.Name + ":" + verb})
				return !ok
			})
		}
		writeNames(w, result)
	})

	hh.registerPath(resourceNamesPath, ko.PathInfo{
		API: ko.OpenAPI{
			BasePath: resourceNamesPath,
			Paths: map[string]ko.PathItem{
				resourceNamesPath: {
					Description: "Lists the instance names of a resource the caller may see.",
					Get: &openapi.Operation{
						Description: "pages and functions are answered by the host; any other resource by the function " +
							"declaring " + kdexResourceListingExtension + " for it, called with the caller's credentials. " +
							"A name that is not a canonical resourceName (entitlements EncodeResourceName) is never listed. " +
							"?verb= and ?context= are described on their parameters. Both the canonical-name and the ?verb= " +
							"filters apply to the page the owner returned, so a page may come back short, or empty, while " +
							"next is set: keep following next. " +
							"A listing whose " + kdexResourceListingExtension + " declares contexts (e.g. {resource: tags, " +
							"contexts: [vector_stores]}) has names that mean something only within a context: it answers " +
							"{items: []} without ?context= and its function is not called; such a function MUST also return " +
							"no items when called without context. A listing that declares no contexts refuses ?context=. " +
							"The host checks only the shape of ?context= and forwards it with the caller's credentials: it " +
							"does not check that the caller holds anything in that context, so the function MUST authorize " +
							"the caller for the context itself. A function's cursor MUST be bound to the context it was " +
							"issued under: a cursor presented under another context is invalid. " +
							"A listing whose " + kdexResourceListingExtension + " declares for (e.g. {resource: vector_stores, " +
							"for: [tags]}) takes ?for=<resource>: the names that are a useful context for a grant on that " +
							"contextual resource (the stores that declare protected tags). for is forwarded verbatim and " +
							"combines with ?context=; ?verb= and the response shape are unchanged. A function declaring for " +
							"MUST bind its cursor to for as it does to context, and for only narrows: the function still " +
							"returns only names the caller may see.",
						OperationID: "entitlement-resource-names-get",
						Parameters: openapi.Parameters{
							&openapi.ParameterRef{Value: &openapi.Parameter{
								Name: "resource", In: "path", Required: true,
								Schema: openapi.NewSchemaRef("", openapi.NewStringSchema()),
							}},
							&openapi.ParameterRef{Value: &openapi.Parameter{
								Name: "q", In: "query", Description: "Type-ahead: a case-insensitive substring of name or label.",
								Schema: openapi.NewSchemaRef("", openapi.NewStringSchema()),
							}},
							&openapi.ParameterRef{Value: &openapi.Parameter{
								Name: "cursor", In: "query", Description: "The previous page's next (opaque).",
								Schema: openapi.NewSchemaRef("", openapi.NewStringSchema()),
							}},
							&openapi.ParameterRef{Value: &openapi.Parameter{
								Name: "limit", In: "query", Description: "Page size, 1..200 (default 50).",
								Schema: openapi.NewSchemaRef("", openapi.NewIntegerSchema()),
							}},
							&openapi.ParameterRef{Value: &openapi.Parameter{
								Name: "verb", In: "query",
								Description: "Keep only names the caller can grant for this verb " +
									"(entitlements VerifyAttenuation, as mint_token checks). Without ?context= the candidate is " +
									"<resource>:<name>:<verb>, judged against the caller's context-less entitlements only (a " +
									"contextual grant is offered by /-/entitlements/catalog, not here); under ?context= it is " +
									"<ctx>@<resource>:<name>:<verb>, which a grant in that context or a context-less grant on the " +
									"resource covers. Must be a bare verb: one containing ':' or '@', whitespace or a control " +
									"character is a 400.",
								Schema: openapi.NewSchemaRef("", openapi.NewStringSchema()),
							}},
							&openapi.ParameterRef{Value: &openapi.Parameter{
								Name: "context", In: "query",
								Description: "Scope the listing to one context, <ctxResource>:<ctxName> (e.g. vector_stores:vs_x), " +
									"the catalog's contexts[].context with a concrete name picked for a wildcard. Forwarded " +
									"verbatim to a listing that declares ctxResource in its contexts. A ctxName may contain '@' " +
									"(users:alice@x.com is one context, as the library splits a link at its last '@'). A 400 when: " +
									"a wildcard or empty ctxName, a chain (an '@' then another ':'), not exactly one ':', a ctxName that " +
									"is not canonical, a host-native resource (pages, functions), or a listing that does not declare " +
									"ctxResource in its contexts; an unknown resource is a 404 first.",
								Schema: openapi.NewSchemaRef("", openapi.NewStringSchema()),
							}},
							&openapi.ParameterRef{Value: &openapi.Parameter{
								Name: "for", In: "query",
								Description: "List only the names that are a useful context for <resource>, a resource the catalog " +
									"marks contextual within this one (e.g. vector_stores/names?for=tags lists the stores a tags " +
									"grant means something in). Send it when the catalog's contextFilters on <resource> names this " +
									"resource. Forwarded verbatim to a listing that declares <resource> in its for. A 400 when: " +
									"given more than once, not a single resource token, a host-native resource (pages, functions), " +
									"a listing that does not declare <resource> in its for, or <resource> not contextual within this " +
									"resource in the catalog; an unknown resource is a 404 first. Empty means none.",
								Schema: openapi.NewSchemaRef("", openapi.NewStringSchema()),
							}},
						},
						Responses: openapi.NewResponses(
							openapi.WithName("200", &openapi.Response{
								Content:     openapi.NewContentWithSchema(&openapi.Schema{Type: &openapi.Types{openapi.TypeObject}}, []string{"application/json"}),
								Description: new("{items: [{name, label?}], next?}"),
							}),
							openapi.WithStatus(400, &openapi.ResponseRef{Ref: ko.RespRefBadRequest}),
							openapi.WithStatus(401, &openapi.ResponseRef{Ref: ko.RespRefUnauthorized}),
							openapi.WithStatus(404, &openapi.ResponseRef{Ref: ko.RespRefNotFound}),
						),
						Summary: "Resource names",
						Tags:    []string{"system", "auth", "entitlements"},
					},
					Summary: "Resource names",
				},
			},
		},
		Type: ko.SystemPathType,
	}, registeredPaths)
}

// writeNames writes a names page; no items is [], never null.
func writeNames(w http.ResponseWriter, page resourceNamesPage) {
	if page.Items == nil {
		page.Items = []resourceName{}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", noStoreCacheControl)
	_ = json.NewEncoder(w).Encode(page)
}

// isListableName reports whether name can be offered as a resourceName: it is
// canonically encoded. A raw owner name such as "x@secrets:prod" placed into
// <resource>:<name>:<verb> would otherwise parse as a contextual
// secrets:prod:<verb>, grantable by anyone holding secrets:*:<verb>. The
// smuggle needs a ':', which a canonical name never contains, so the name
// stays one segment and the string a plain 3-segment one: an '@' in a
// canonical name (alice@example.com) is just part of the name. See #277.
func isListableName(name string) bool {
	return entitlements.IsCanonicalResourceName(name)
}

// isBareVerb reports whether verb can be the verb of
// <resource>:<name>:<verb>: a bare token, so the candidate stays a plain
// 3-segment string. An empty verb is "no filter" to the handler and never
// reaches here.
func isBareVerb(verb string) bool {
	return isBareToken(verb)
}

// isBareToken reports whether s can stand as ONE segment of an entitlement
// string: non-empty, no ':' or '@' (either would re-shape the string it is
// placed in), and well-formed as the library validates a segment (no
// whitespace, control characters or invalid UTF-8). It is the shared rule of
// isBareVerb, isResourceToken and parseListingContext's ctxResource.
func isBareToken(s string) bool {
	return s != "" && !strings.ContainsAny(s, ":@") && entitlements.ValidateEntitlement(s+":v") == nil
}

// heldForResource keeps, once per listing, only the held grants that could
// dominate a context-less <resource>:<name>:<verb>: the 2- and 3-segment
// grants on resource. Any other grant names another resource or is opaque,
// and a contextual grant never covers a context-less requirement (SPEC,
// Contexts), so each would only cost a Dominates call that is always false.
// Dropping them keeps the per-name check off the caller's whole entitlement
// list. See #277.
func heldForResource(held []string, resource string) []string {
	prefix := resource + ":"
	var out []string
	for _, h := range held {
		if contextlessOn(h, prefix) {
			out = append(out, h)
		}
	}
	return out
}

// contextlessOn reports whether h is a 2- or 3-segment grant on the resource
// whose prefix ("<resource>:") is given.
func contextlessOn(h, prefix string) bool {
	return strings.HasPrefix(h, prefix) && strings.Count(h, ":") <= 2
}

// hostNativeNames returns the names of a host-native resource the caller
// passes the gate for: a page by VerifyResourceParsedEntitlements over the
// rebuild's page index (a page whose requirements are not parsed yet is
// hidden); a function's identity requirement (functions:<basePath>:read)
// always applies.
func (hh *HostHandler) hostNativeNames(r *http.Request, resource string) []resourceName {
	held := hh.authChecker.GetParsedEntitlements(r.Context())
	none := hh.authChecker.ParseRequirements(nil)

	hh.mu.RLock()
	defer hh.mu.RUnlock()

	seen := map[string]struct{}{}
	var out []resourceName
	add := func(name, label string) {
		if _, dup := seen[name]; name == "" || dup {
			return
		}
		seen[name] = struct{}{}
		out = append(out, resourceName{Name: name, Label: label})
	}
	switch resource {
	case "pages":
		// Over the rebuild's page index, like every page tree, but always
		// checked: unlike visibleInTree this endpoint answers an
		// authenticated caller even on a host with auth off, so it never
		// short-circuits to "everything is visible". An unparsed page is
		// hidden, as in a tree.
		for _, ph := range hh.tree.pages {
			if ph.ParsedRequirements == nil {
				continue
			}
			if ok, err := hh.authChecker.VerifyResourceParsedEntitlements(
				"pages", ph.Page.BasePath, held, *ph.ParsedRequirements); err != nil || !ok {
				continue
			}
			add(ph.Page.BasePath, ph.Page.Label)
		}
	case "functions":
		for _, fn := range hh.functions {
			if fn.Spec.Internal || fn.Status.State != kdexv1alpha1.KDexFunctionStateReady {
				continue
			}
			if ok, err := hh.authChecker.VerifyResourceParsedEntitlements(
				"functions", fn.Spec.API.BasePath, held, none); err != nil || !ok {
				continue
			}
			add(fn.Spec.API.BasePath, fn.Name)
		}
	}
	return out
}

// pageOfNames applies, for host-native resources, the listing contract an
// owner also follows: q is a case-insensitive substring of the name OR the
// label (a type-ahead), items are sorted by label (name when unlabelled) then
// name, and an opaque cursor resumes after the previous page's last item.
func pageOfNames(all []resourceName, q, cursor string, limit int) (resourceNamesPage, error) {
	after, err := decodeNamesCursor(cursor)
	if err != nil {
		return resourceNamesPage{}, err
	}
	lq := strings.ToLower(q)
	var items []resourceName
	for _, n := range all {
		if lq != "" && !strings.Contains(strings.ToLower(n.Name), lq) && !strings.Contains(strings.ToLower(n.Label), lq) {
			continue
		}
		if after != nil && compareNames(n, *after) <= 0 {
			continue
		}
		items = append(items, n)
	}
	slices.SortFunc(items, compareNames)
	page := resourceNamesPage{Items: items}
	if len(items) > limit {
		page.Items = items[:limit]
		page.Next = encodeNamesCursor(page.Items[limit-1])
	}
	return page, nil
}

// compareNames orders by label (name when unlabelled), case-insensitively,
// then by name, which is unique.
func compareNames(a, b resourceName) int {
	sortKey := func(n resourceName) string {
		if n.Label != "" {
			return strings.ToLower(n.Label)
		}
		return strings.ToLower(n.Name)
	}
	if c := strings.Compare(sortKey(a), sortKey(b)); c != 0 {
		return c
	}
	return strings.Compare(a.Name, b.Name)
}

// A host cursor is the last item of the previous page, so it resumes correctly
// even if items were added or removed in between.
func encodeNamesCursor(last resourceName) string {
	b, _ := json.Marshal(last)
	return base64.RawURLEncoding.EncodeToString(b)
}

func decodeNamesCursor(cursor string) (*resourceName, error) {
	if cursor == "" {
		return nil, nil
	}
	b, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return nil, err
	}
	var last resourceName
	if err := json.Unmarshal(b, &last); err != nil || last.Name == "" {
		return nil, fmt.Errorf("invalid cursor")
	}
	return &last, nil
}

// listingEntry is one resource's x-kdex-resource-listing declaration in the
// listing index: the concrete route of the declaring function operation, the
// context resources it declares and the resources it accepts in ?for=, or
// err when the declaration is a configuration fault.
type listingEntry struct {
	route        string
	contexts     []string
	forResources []string
	err          error
}

// listingIndex indexes, once per publish, every function operation declaring
// x-kdex-resource-listing, by the resource it lists. A resource is a fault
// (err) when a declaration's contexts or for are malformed (never guess
// whether its names are context-scoped, or what it may be filtered for), when
// two declarations of the SAME route disagree on contexts or on for (never
// let map order decide), or when more than one route declares it (never pick
// one silently). Host-native resources cannot be claimed, a route with a
// {param} is not a listing, and a resource absent from the index has no
// listing.
func listingIndex(paths map[string]ko.PathInfo) map[string]listingEntry {
	type declared struct {
		routes map[string]listingDecl
		faults []string
	}
	byResource := map[string]*declared{}
	for _, info := range paths {
		if info.Type != ko.FunctionPathType {
			continue
		}
		for route, item := range info.API.Paths {
			if item.Get == nil || strings.Contains(route, "{") {
				continue
			}
			decl, err := parseListingDecl(item.Get.Extensions[kdexResourceListingExtension])
			if decl.resource == "" || slices.Contains(hostNativeResources, decl.resource) {
				continue
			}
			d := byResource[decl.resource]
			if d == nil {
				d = &declared{routes: map[string]listingDecl{}}
				byResource[decl.resource] = d
			}
			if err != nil {
				d.faults = append(d.faults, fmt.Sprintf("route %s: %v", route, err))
				continue
			}
			if prev, seen := d.routes[route]; seen {
				if !sameResources(prev.contexts, decl.contexts) {
					d.faults = append(d.faults, fmt.Sprintf("route %s: two declarations of the %s listing disagree on contexts", route, decl.resource))
				}
				if !sameResources(prev.forResources, decl.forResources) {
					d.faults = append(d.faults, fmt.Sprintf("route %s: two declarations of the %s listing disagree on for", route, decl.resource))
				}
				continue
			}
			d.routes[route] = decl
		}
	}
	index := make(map[string]listingEntry, len(byResource))
	for resource, d := range byResource {
		routes := sortedKeys(d.routes)
		switch {
		case len(d.faults) > 0:
			slices.Sort(d.faults)
			index[resource] = listingEntry{err: errors.New(strings.Join(slices.Compact(d.faults), "; "))}
		case len(routes) > 1:
			index[resource] = listingEntry{err: fmt.Errorf("%d functions declare %s for resource %q: %v", len(routes), kdexResourceListingExtension, resource, routes)}
		case len(routes) == 1:
			decl := d.routes[routes[0]]
			index[resource] = listingEntry{route: routes[0], contexts: decl.contexts, forResources: decl.forResources}
		}
	}
	return index
}

// sameResources reports whether a and b declare the same resources, in any
// order.
func sameResources(a, b []string) bool {
	norm := func(s []string) []string {
		s = slices.Clone(s)
		slices.Sort(s)
		return slices.Compact(s)
	}
	return slices.Equal(norm(a), norm(b))
}

// listingDecl is a parsed x-kdex-resource-listing value.
type listingDecl struct {
	// resource is the resource the listing names instances of.
	resource string
	// contexts are the context resources the listing accepts in ?context=.
	// Non-empty means its names are context-scoped: they are listed only
	// under a context.
	contexts []string
	// forResources are the resources the listing accepts in ?for=: those
	// whose useful contexts it can narrow its names to (#324).
	forResources []string
}

// parseListingDecl reads the extension value, whether built in code (map),
// decoded from a CR (map[string]any) or left raw (json.RawMessage). Anything
// else declares nothing. contexts and for may each be absent or null (none),
// or a list of resource tokens ([]string, []any or raw); anything else, or an
// entry that is not a resource token, is an error, with resource still read
// so the fault is charged to its own listing.
func parseListingDecl(v any) (listingDecl, error) {
	var m map[string]any
	switch t := v.(type) {
	case map[string]any:
		m = t
	case json.RawMessage:
		if json.Unmarshal(t, &m) != nil {
			return listingDecl{}, nil
		}
	default:
		return listingDecl{}, nil
	}
	d := listingDecl{}
	d.resource, _ = m["resource"].(string)
	var err error
	if d.contexts, err = declaredResources(m, "contexts"); err != nil {
		return d, err
	}
	if d.forResources, err = declaredResources(m, "for"); err != nil {
		return d, err
	}
	return d, nil
}

// declaredResources reads the list of resource tokens under key of a listing
// declaration: nil when absent, null or empty, an error when it is not a list
// of strings or an entry is not a resource token.
func declaredResources(m map[string]any, key string) ([]string, error) {
	raw, present := m[key]
	if !present || raw == nil {
		return nil, nil
	}
	list, ok := strictStrings(raw)
	if !ok {
		return nil, fmt.Errorf("%s %s must be a list of resources, got %T", kdexResourceListingExtension, key, raw)
	}
	for _, c := range list {
		if !isResourceToken(c) {
			return nil, fmt.Errorf("%s %s entry %q is not a resource", kdexResourceListingExtension, key, c)
		}
	}
	if len(list) == 0 {
		return nil, nil
	}
	return list, nil
}

// strictStrings is extensionStrings that refuses, rather than skips, what is
// not a list of strings.
func strictStrings(v any) ([]string, bool) {
	switch t := v.(type) {
	case []string:
		return t, true
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			s, ok := e.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	case json.RawMessage:
		var out []string
		if json.Unmarshal(t, &out) != nil {
			return nil, false
		}
		return out, true
	}
	return nil, false
}

// isResourceToken reports whether s can be the resource of an entitlement:
// a bare token that is not the wildcard.
func isResourceToken(s string) bool {
	return s != "*" && isBareToken(s)
}

// errBadContext is a ?context= value the names route refuses with a 400; its
// message names the rule broken.
type errBadContext string

func (e errBadContext) Error() string { return string(e) }

// errBadFor is the 400 for a ?for= that is not a single resource token.
const errBadFor = "for must be a single resource (a bare resource token, not a wildcard)"

// acceptsFor reports whether l, the listing of resource listed, accepts
// ?for=forRes: l declares for: [forRes], and the published catalog marks
// forRes contextual within listed (contextOnly). The names route accepts
// exactly these (forRefusal) and the catalog advertises exactly these as
// contextFilters (contextFiltersOf), so the two cannot drift (#324).
func (l listingEntry) acceptsFor(listed, forRes string, contextOnly map[string][]string) bool {
	return slices.Contains(l.forResources, forRes) && slices.Contains(contextOnly[forRes], listed)
}

// forRefusal returns why the names route refuses ?for=forRes on resource's
// listing, or "" when it accepts it (an empty forRes is no for). Its shape is
// judged first: it must be a resource token. Then the listing must accept it
// (acceptsFor). A host-native resource takes no for; its caller refuses that
// itself. Pure, so every refusal is decided before any I/O (#324).
func forRefusal(resource, forRes string, listing listingEntry, contextOnly map[string][]string) string {
	switch {
	case forRes == "":
		return ""
	case !isResourceToken(forRes):
		return errBadFor
	case listing.acceptsFor(resource, forRes, contextOnly):
		return ""
	case !slices.Contains(listing.forResources, forRes):
		return fmt.Sprintf("the %s listing does not accept for=%q", resource, forRes)
	default:
		return fmt.Sprintf("%s is not contextual within %s in the catalog", forRes, resource)
	}
}

// singleParam returns query's name parameter, refusing it with a 400 when it
// is given more than once. An empty value is no value, as an empty q is.
func singleParam(w http.ResponseWriter, query url.Values, name string) (string, bool) {
	if len(query[name]) > 1 {
		http.Error(w, name+" must be given once", http.StatusBadRequest)
		return "", false
	}
	return query.Get(name), true
}

// parseListingContext checks a ?context= value against the v1 form, a single
// concrete <ctxResource>:<ctxName>, and returns ctxResource. The value is the
// one the catalog's contexts[].context carries, with a concrete name picked
// for a wildcard. A ctxName may contain '@' (alice@x.com): the library splits
// a context link at its LAST '@' and a resource never contains one, so
// <ctxResource>:alice@x.com@<resource>:<name>:<verb> is still ONE context
// (TestContextNameWithAt_AgreesWithLibrary). Every further link adds a ':',
// so the exactly-one-':' rule alone refuses a chain. See
// kdex-tech/host-manager#314.
func parseListingContext(v string) (ctxResource, ctxName string, err error) {
	ctxResource, ctxName, ok := strings.Cut(v, ":")
	if ok && strings.Contains(ctxName, ":") && strings.Contains(ctxName, "@") {
		return "", "", errBadContext("context must be a single level: a context chain ('@' then another ':') is not supported")
	}
	if !ok || strings.Contains(ctxName, ":") {
		return "", "", errBadContext("context must be exactly <ctxResource>:<ctxName>")
	}
	if !isResourceToken(ctxResource) {
		return "", "", errBadContext("context's ctxResource is not a resource token")
	}
	if ctxName == "" || ctxName == "*" {
		return "", "", errBadContext("context's ctxName must be concrete, not a wildcard")
	}
	if !entitlements.IsCanonicalResourceName(ctxName) {
		return "", "", errBadContext("context's ctxName must be canonical (entitlements EncodeResourceName)")
	}
	return ctxResource, ctxName, nil
}

// heldForContext is heldForResource for the contextual candidate
// <ctxResource>:<ctxName>@<resource>:<name>:<verb> (one context link, as
// parseListingContext admits). It keeps the context-less 2- and 3-segment
// grants on resource, which apply in every context (SPEC, Contexts), and only
// those contextual grants that could dominate the candidate: leaf resource
// resource, verb verb or all (Dominates), and a ONE-link chain on ctxResource
// whose name is ctxName or a wildcard. A held chain must be an ordered
// subsequence of the requested one (SPEC, contextCovers), so a longer held
// chain never covers one link. Everything else -- another (leaf) resource,
// verb or context, or an opaque string -- cannot dominate it. See #314.
func heldForContext(held []string, resource, ctxResource, ctxName, verb string) []string {
	prefix := resource + ":"
	var out []string
	for _, h := range held {
		if contextlessOn(h, prefix) {
			out = append(out, h)
			continue
		}
		// A one-link contextual string has exactly four segments.
		if strings.Count(h, ":") != 3 {
			continue
		}
		sh := parseShape(h)
		if sh.kind != shapeContextual || sh.resource != resource || (sh.verb != verb && sh.verb != verbAll) {
			continue
		}
		linkResource, linkName, _ := strings.Cut(sh.chain, ":")
		if linkResource == ctxResource && (isWildcardName(linkName) || linkName == ctxName) {
			out = append(out, h)
		}
	}
	return out
}

// listingQuery is what the names route forwards to a listing: q, cursor,
// listingCtx as context (#314) and forRes as for (#324), each only when set,
// and limit, always.
type listingQuery struct {
	q, cursor, listingCtx, forRes string
	limit                         int
}

// dispatchListing re-dispatches a clone of r -- the caller's context and
// credentials -- as GET route?q=&cursor=&limit=&context=&for= into mux, the
// snapshot this handler was registered into (as rewrite mode does), and
// buffers the answer. Only those five are forwarded, each only when set
// (limit always), and context and for verbatim. It returns the parsed page
// on a 200 with a well-formed body, nil on a malformed one (an item without a
// name, or more items than limit), and always the owner's status and headers.
func dispatchListing(mux *http.ServeMux, r *http.Request, route string, lq listingQuery) (*resourceNamesPage, int, http.Header) {
	limit := lq.limit
	vals := url.Values{"limit": {strconv.Itoa(limit)}}
	for _, kv := range [...][2]string{{"q", lq.q}, {"cursor", lq.cursor}, {"context", lq.listingCtx}, {"for", lq.forRes}} {
		if kv[1] != "" {
			vals.Set(kv[0], kv[1])
		}
	}
	r2 := r.Clone(r.Context())
	r2.Method = http.MethodGet
	r2.URL.Path = route
	r2.URL.RawPath = ""
	r2.URL.RawQuery = vals.Encode()
	r2.RequestURI = r2.URL.RequestURI()
	r2.Body = http.NoBody
	r2.ContentLength = 0

	buf := &bufferedResponse{header: http.Header{}, status: http.StatusOK}
	mux.ServeHTTP(buf, r2)
	if buf.status != http.StatusOK {
		return nil, buf.status, buf.header
	}
	if buf.overflow {
		return nil, http.StatusOK, buf.header
	}
	var page resourceNamesPage
	if err := json.Unmarshal(buf.body.Bytes(), &page); err != nil || len(page.Items) > limit {
		return nil, http.StatusOK, buf.header
	}
	for _, item := range page.Items {
		if item.Name == "" {
			return nil, http.StatusOK, buf.header
		}
	}
	return &page, http.StatusOK, buf.header
}

// bufferedResponse captures a re-dispatched response, up to
// maxListingResponseBytes.
type bufferedResponse struct {
	header      http.Header
	body        bytes.Buffer
	status      int
	wroteHeader bool
	overflow    bool
}

func (b *bufferedResponse) Header() http.Header { return b.header }

func (b *bufferedResponse) WriteHeader(status int) {
	if !b.wroteHeader {
		b.status, b.wroteHeader = status, true
	}
}

func (b *bufferedResponse) Write(p []byte) (int, error) {
	b.WriteHeader(http.StatusOK)
	if b.body.Len()+len(p) > maxListingResponseBytes {
		b.overflow = true
		return len(p), nil
	}
	return b.body.Write(p)
}
