package host

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode"

	entitlements "github.com/kdex-tech/entitlements/go"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// pathParamFromMatch extracts a path parameter's value by re-matching the route
// pattern against the concrete URI path.
//
// uriPath must be the ESCAPED path (r.URL.EscapedPath()): each segment is
// percent-decoded here, exactly once. r.URL.Path is already decoded, so
// matching against it decoded %25 a second time -- binding a different
// instance from the one the backend's r.PathValue addresses -- and split a
// segment at an encoded slash, leaving the placeholder unbound (#230).
//
// It exists because r.PathValue does NOT work at the gate: fh.patternMux is
// built with empty handlers and consulted via Handler(r), which returns the
// matched pattern but never populates the request's path values. So the gate
// must re-match the pattern itself.
//
// A trailing Go ServeMux catch-all ({name...}) absorbs one-or-more segments, so
// the concrete URI has AT LEAST as many segments as the fixed prefix; an exact
// length comparison would fail and drop the earlier params. Match the fixed
// prefix positionally instead. The catch-all itself is never a lookup target --
// it is a path remainder, not an identity. (knowdb hit the same case; see
// multi-modal-store issue #347.)
func pathParamFromMatch(pattern, uriPath, paramName string) (string, bool) {
	patternSegs := splitPath(pattern)
	uriSegs := splitPath(uriPath)
	needle := "{" + paramName + "}"

	if n := len(patternSegs); n > 0 {
		last := patternSegs[n-1]
		if strings.HasPrefix(last, "{") && strings.HasSuffix(last, "...}") {
			fixed := patternSegs[:n-1]
			if len(uriSegs) < len(fixed) {
				return "", false
			}
			return matchPrefix(fixed, uriSegs, needle)
		}
	}

	if len(patternSegs) != len(uriSegs) {
		return "", false
	}
	return matchPrefix(patternSegs, uriSegs, needle)
}

func matchPrefix(patternSegs, uriSegs []string, needle string) (string, bool) {
	for i, ps := range patternSegs {
		if ps == needle {
			v := percentDecode(uriSegs[i])
			if v == "" {
				return "", false
			}
			return v, true
		}
	}
	return "", false
}

func splitPath(p string) []string {
	raw := strings.Split(p, "/")
	segs := make([]string, 0, len(raw))
	for _, s := range raw {
		if s != "" {
			segs = append(segs, s)
		}
	}
	return segs
}

// percentDecode returns the decoded segment, or the raw segment when it is not
// valid percent-encoding. Never an error: a value that fails to decode is still
// a value, and treating it as absent would be a widen-by-accident.
func percentDecode(s string) string {
	if d, err := url.PathUnescape(s); err == nil {
		return d
	}
	return s
}

// bindingExtensionKey is the operation-level OpenAPI extension declaring where
// a requirement placeholder's value comes from. It sits beside `security` and
// `x-required-entitlement` so an author reads all three together.
const bindingExtensionKey = "x-entitlement-binding"

// Binding source kinds -- the OpenAPI parameter `in` values the AS can read
// from a request. A body/table source is deliberately not expressible here
// (the design doc's legality rule).
const (
	bindingInPath   = "path"
	bindingInQuery  = "query"
	bindingInHeader = "header"
)

// bindingSource is one link in a placeholder's precedence chain.
// In is one of: path, query, header.
type bindingSource struct {
	In   string
	Name string
}

// bindingSpec maps a placeholder key to its ordered source chain, mirroring the
// BACKEND's own precedence -- first match wins.
//
// Only sources the AS can read are expressible, and that is the point: an op
// whose backend resolves the identity from a request body or a database row
// must not declare a placeholder at all (the design doc's legality rule),
// because deriving a lower-precedence fallback is not deriving the target.
type bindingSpec map[string][]bindingSource

func parseBindingSpec(ext map[string]any) (bindingSpec, error) {
	raw, ok := ext[bindingExtensionKey]
	if !ok {
		return nil, nil
	}

	obj, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s must be an object mapping a placeholder key to a source chain", bindingExtensionKey)
	}

	spec := make(bindingSpec, len(obj))
	for key, v := range obj {
		list, ok := v.([]any)
		if !ok {
			return nil, fmt.Errorf("%s.%s must be an array of sources", bindingExtensionKey, key)
		}
		if len(list) == 0 {
			return nil, fmt.Errorf("%s.%s must declare at least one source", bindingExtensionKey, key)
		}
		chain := make([]bindingSource, 0, len(list))
		for i, item := range list {
			m, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%s.%s[%d] must be an object with 'in' and 'name'", bindingExtensionKey, key, i)
			}
			in, _ := m["in"].(string)
			name, _ := m["name"].(string)
			switch in {
			case bindingInPath, bindingInQuery, bindingInHeader:
			default:
				return nil, fmt.Errorf("%s.%s[%d]: 'in' must be path, query, or header (got %q) -- a source the AS cannot read must not be declared", bindingExtensionKey, key, i, in)
			}
			if name == "" {
				return nil, fmt.Errorf("%s.%s[%d]: 'name' must not be empty", bindingExtensionKey, key, i)
			}
			chain = append(chain, bindingSource{In: in, Name: name})
		}
		spec[key] = chain
	}
	return spec, nil
}

// resolveBinding builds the per-request Binding for the placeholder keys a
// requirement set may need.
//
// Per key: the declared chain if the op has one, else a path identity match
// against the route pattern (a {vector_store_id} in `security` matching a
// {vector_store_id} in the path is not a convention -- it is an identity match
// against a pattern present in the CR).
//
// A key that cannot be resolved is ABSENT from the result, never defaulted.
// BindRequirements then returns ErrUnboundPlaceholder and the gate denies. That
// is the contract working: a binder that cannot resolve a value must fail like
// an unbound placeholder rather than widen. Do NOT add a `system` or `*`
// fallback here -- those are knowdb's policy, not the binder's.
func resolveBinding(r *http.Request, pattern string, spec bindingSpec, keys []string) entitlements.Binding {
	if len(keys) == 0 {
		return nil
	}
	b := make(entitlements.Binding, len(keys))
	for _, key := range keys {
		if v, ok := resolveKey(r, pattern, spec, key); ok {
			b[key] = v
		}
	}
	return b
}

// bindFailureIsClientError classifies an ErrUnboundPlaceholder from
// BindRequirements as a caller-fixable client error (true) rather than a
// server-side CR-configuration fault (false).
//
// entitlements.ErrUnboundPlaceholder conflates two conditions the gate must
// answer differently (#195): a placeholder whose declared source is a
// header/query value the caller simply OMITTED is a client error the caller can
// fix by re-sending the request (400) -- not a server fault, and answering 500
// would let an unauthenticated caller drive error-logged 5xx by omitting a
// header. A placeholder with no source the caller can supply -- undeclared and
// not a path segment, or declared only from a path that did not match -- is the
// genuine fault: no request the caller could make would bind it (500).
//
// The unbound key is one of `keys` (placeholderKeys) that resolveBinding left
// absent from `binding`. Pattern-segment placeholders always resolve from the
// matched path, so an absent key is a spec-declared one; it is caller-fixable
// exactly when its chain offers a header or query source. The classification is
// caller-fixable only when EVERY absent key is -- a single unresolvable key
// means the operator must act, so the whole answer is the fault (500). An empty
// absent set (the placeholder had no entry in `keys` at all -- undeclared and
// not in the pattern) is likewise a fault.
func bindFailureIsClientError(spec bindingSpec, binding entitlements.Binding, keys []string) bool {
	absent := 0
	for _, key := range keys {
		if _, ok := binding[key]; ok {
			continue
		}
		absent++
		if !hasCallerSuppliableSource(spec[key]) {
			return false
		}
	}
	return absent > 0
}

// hasCallerSuppliableSource reports whether a placeholder's source chain offers
// a value the caller controls per-request (a header or query parameter). A
// path-only chain, or no chain at all, is not caller-suppliable: the caller
// cannot change the matched route to bind it.
func hasCallerSuppliableSource(chain []bindingSource) bool {
	for _, src := range chain {
		if src.In == bindingInHeader || src.In == bindingInQuery {
			return true
		}
	}
	return false
}

// ambiguousBindingSource reports whether a query parameter or header that the
// binding of keys may read is ambiguous: sent more than once, or sent under
// another name a backend would read as it. Every source in a chain counts, not
// only the one that binds, since a backend reads its own source whichever the
// gate resolved first.
//
// The aliases are the names a permissive backend folds into the bound one.
// PHP drops leading spaces, ends a key at a NUL, reads '.', ' ' and an
// unmatched '[' in it as '_', and store[...] as store;
// ASP.NET matches query keys without regard to case; CGI-style servers read
// '_' in a header name as '-'. Go parses each as a distinct name, so the gate
// would bind one value -- or fall through to the next source in the chain --
// while such a backend acted on another. An alias is refused even when sent
// alone: ?STORE=theirs with X-Store: mine bound "mine" from the header.
func ambiguousBindingSource(r *http.Request, spec bindingSpec, keys []string) bool {
	var query url.Values
	for _, key := range keys {
		for _, src := range spec[key] {
			switch src.In {
			case bindingInQuery:
				if query == nil {
					// A pair Go cannot decode (a bad escape, a ';') is
					// dropped from Query() but kept by PHP's lenient
					// decoder, which would then read a key the check never
					// saw. The proxy forwards Go's cleaned query, so such a
					// pair should never reach the backend; refusing it here
					// keeps the gate closed whatever the forwarding does.
					var err error
					if query, err = url.ParseQuery(r.URL.RawQuery); err != nil {
						return true
					}
				}
				if ambiguousQueryName(query, src.Name) {
					return true
				}
			case bindingInHeader:
				if ambiguousHeaderName(r.Header, http.CanonicalHeaderKey(src.Name)) {
					return true
				}
			}
		}
	}
	return false
}

// ambiguousHeaderName reports whether header holds name more than once, or
// holds any other name a CGI-style server reads as it.
func ambiguousHeaderName(header http.Header, name string) bool {
	if len(header[name]) > 1 {
		return true
	}
	folded := foldHeaderName(name)
	for other := range header {
		if other != name && foldHeaderName(other) == folded {
			return true
		}
	}
	return false
}

// ambiguousQueryName reports whether query holds name more than once, or
// holds another key a backend could read as name or overwrite it with. Keys
// are compared as PHP's php_register_variable_ex parses them, case-folded for
// ASP.NET:
//   - a plain name's alias is any key with the same base, bracketed or not
//     (store[x] and STORE both reach $_GET['store']);
//   - a bracketed name's alias is the bare base, which replaces the whole
//     array, or a key whose segments agree with it wherever both have one
//     (filter[store]x, filter[store][y], filter[]), or any key under the
//     base nested past PHP's max_input_nesting_level, which deletes the
//     base; a sibling such as filter[status] is not.
//
// Another key is never parsed past what the comparison needs: its base first,
// then at most as many segments as the bound name has, or one past PHP's
// nesting limit, in place. The query is
// the caller's, and a key of a million empty [] must cost no more than reading
// it once.
func ambiguousQueryName(query url.Values, name string) bool {
	if len(query[name]) > 1 {
		return true
	}
	base, rest := phpKeyBase(name)
	segs := phpSegments(rest)
	for other := range query {
		if other == name {
			continue
		}
		otherBase, otherRest := phpKeyBase(other)
		if otherBase != base {
			continue
		}
		if len(segs) == 0 || otherRest == "" || segmentsAgree(segs, otherRest) ||
			exceedsPHPNesting(otherRest) {
			return true
		}
	}
	return false
}

// phpKeyBase splits a query key as PHP reads it into its case-folded base and
// the bracket text after it ("" when PHP reads no array segments). PHP drops
// leading spaces and ends the key at a NUL; in the base it reads '.' and ' '
// as '_', and an unmatched '[' as '_' too.
func phpKeyBase(key string) (string, string) {
	if nul := strings.IndexByte(key, 0); nul >= 0 {
		key = key[:nul]
	}
	key = strings.TrimLeft(key, " ")
	open := strings.IndexByte(key, '[')
	if open <= 0 || strings.IndexByte(key[open:], ']') < 0 {
		return phpBase(key), ""
	}
	return phpBase(key[:open]), key[open:]
}

// phpSegments lists the array segments PHP reads from a key's bracket text,
// case-folded: [seg] groups, ending at a ']' with no '[' after it. Only the
// bound name, which the function's author wrote, is parsed whole.
func phpSegments(rest string) []string {
	var segs []string
	for len(rest) > 0 && rest[0] == '[' {
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			break
		}
		segs = append(segs, strings.ToLower(rest[1:end]))
		rest = rest[end+1:]
	}
	return segs
}

// phpMaxInputNestingLevel is PHP's default max_input_nesting_level. A key
// nested deeper makes PHP delete the whole base -- the bound value with it --
// so under a bracketed bound name such a key is an alias too. The setting is
// per directory in php.ini; a backend that lowers it is assumed not to.
const phpMaxInputNestingLevel = 64

// exceedsPHPNesting reports whether bracket text nests deeper than PHP keeps,
// reading no further than one segment past the limit.
func exceedsPHPNesting(rest string) bool {
	for depth := 0; len(rest) > 0 && rest[0] == '['; depth++ {
		if depth >= phpMaxInputNestingLevel {
			return true
		}
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			return false
		}
		rest = rest[end+1:]
	}
	return false
}

// segmentsAgree reports whether a key's bracket text can name the same value
// as segs under one base: equal, case-folded, wherever both have a segment,
// an empty [] matching any. It reads at most len(segs) segments of rest.
func segmentsAgree(segs []string, rest string) bool {
	for _, seg := range segs {
		if len(rest) == 0 || rest[0] != '[' {
			return true
		}
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			return true
		}
		if other := rest[1:end]; seg != "" && other != "" && strings.ToLower(other) != seg {
			return false
		}
		rest = rest[end+1:]
	}
	return true
}

// phpBase is a key's base as PHP reads it, case-folded.
func phpBase(base string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '.', ' ', '[':
			return '_'
		}
		return unicode.ToLower(r)
	}, base)
}

// foldHeaderName is a header name as a CGI-style server reads it.
func foldHeaderName(name string) string {
	return strings.ToLower(strings.ReplaceAll(name, "_", "-"))
}

func resolveKey(r *http.Request, pattern string, spec bindingSpec, key string) (string, bool) {
	if chain, ok := spec[key]; ok {
		for _, src := range chain {
			if v, ok := readSource(r, pattern, src); ok {
				return v, true
			}
		}
		return "", false
	}
	// Undeclared: the only legal implicit source is the path, where the pattern
	// itself names the param. A header is NEVER inferred -- host-manager is
	// generic across every function and must not guess the header spelling of a
	// backend it does not control.
	return pathParamFromMatch(pattern, r.URL.EscapedPath(), key)
}

func readSource(r *http.Request, pattern string, src bindingSource) (string, bool) {
	var v string
	switch src.In {
	case bindingInPath:
		pv, ok := pathParamFromMatch(pattern, r.URL.EscapedPath(), src.Name)
		if !ok {
			return "", false
		}
		v = pv
	case bindingInQuery:
		v = r.URL.Query().Get(src.Name)
	case bindingInHeader:
		v = r.Header.Get(src.Name)
	default:
		return "", false
	}
	// Bind the raw value, never a trimmed one: the backend acts on the raw
	// value, so trimming checked "vs1" while the backend addressed " vs1 ". Only
	// an empty value is absent; a whitespace-only one is present to the backend
	// too, so it binds as-is rather than falling through to the next link.
	if v == "" {
		return "", false
	}
	return v, true
}

// contextualPlaceholders returns the placeholder keys an operation's
// requirements use in a contextual requirement (4+ ':'-segments, every middle
// segment carrying an '@', the shape entitlements parses as contextual): each
// {key} context name and the {key} leaf resourceName. Nil when there are none.
//
// Under entitlements 0.7.0 a contextual held grant must be canonically
// encoded, and matching compares bytes, so such a key binds the canonical
// encoding of its value (canonicalizeContextual). A key used only in
// 3-segment requirements binds the decoded value, exactly as before (#277).
func contextualPlaceholders(reqs []kdexv1alpha1.SecurityRequirement) map[string]struct{} {
	var keys map[string]struct{}
	add := func(name string) {
		key := placeholderKey(name)
		if key == "" {
			return
		}
		if keys == nil {
			keys = make(map[string]struct{})
		}
		keys[key] = struct{}{}
	}
	for _, req := range reqs {
		for _, list := range req {
			for _, s := range list {
				parts, ok := contextualParts(s)
				if !ok {
					continue // 3 segments or fewer, or opaque: binds nothing here
				}
				n := len(parts)
				for _, seg := range parts[1 : n-2] {
					add(contextName(seg))
				}
				add(parts[n-2])
			}
		}
	}
	return keys
}

// mixedFormPlaceholders returns, sorted, the placeholder keys an operation's
// requirements use in BOTH a contextual requirement (see
// contextualPlaceholders) and a 3-segment one, across every alternative and
// scheme; nil when there are none.
//
// One binding serves the whole operation, but the two forms need different
// values: a contextual slot binds the canonical encoding, a 3-segment one the
// decoded value. Binding the encoding for both let a plain grant whose literal
// name looks like an encoding (files:a%20b:read) admit a different name ("a
// b"), so the route build refuses such an operation instead (#277 quad, sec
// F1). Different keys reading the same source are fine.
func mixedFormPlaceholders(reqs []kdexv1alpha1.SecurityRequirement) []string {
	contextual := contextualPlaceholders(reqs)
	if contextual == nil {
		return nil
	}
	var mixed []string
	for _, req := range reqs {
		for _, list := range req {
			for _, s := range list {
				sh := parseShape(s)
				if sh.kind != shapePlain {
					continue
				}
				key := placeholderKey(sh.name)
				if _, both := contextual[key]; key == "" || !both || slices.Contains(mixed, key) {
					continue
				}
				mixed = append(mixed, key)
			}
		}
	}
	slices.Sort(mixed)
	return mixed
}

// verbAll is the verb the library's Dominates lets a held grant use for
// every verb.
const verbAll = "all"

// bindingFault is why a route's binding was refused at build
// (KDexFunctionHandler.invalidBindings): the reasons, joined, and the
// placeholder keys involved, if any.
type bindingFault struct {
	reason string
	keys   []string
}

// with adds one cause to f.
func (f bindingFault) with(reason string, keys []string) bindingFault {
	if f.reason != "" {
		reason = f.reason + "; " + reason
	}
	return bindingFault{reason: reason, keys: append(slices.Clone(f.keys), keys...)}
}

// placeholderKey mirrors the entitlements library's unexported rule: the key
// when name is "{key}", else "". "{}" is a literal name, not a placeholder.
func placeholderKey(name string) string {
	if len(name) > 2 && strings.HasPrefix(name, "{") && strings.HasSuffix(name, "}") {
		return name[1 : len(name)-1]
	}
	return ""
}

// shapeKind is how the library parses an entitlement or requirement string.
type shapeKind int

const (
	// shapeOpaque: no ':', or 4+ segments not in the contextual form.
	shapeOpaque shapeKind = iota
	// shapePlain: <resource>:<verb> or <resource>:<name>:<verb>.
	shapePlain
	// shapeContextual: <ctx>:<name>@...@<resource>:<name>:<verb>.
	shapeContextual
)

// entitlementShape is a string split as the library parses it.
type entitlementShape struct {
	kind shapeKind
	// chain is everything before the leaf triple, verbatim (contextual only),
	// e.g. "tenants:t1@vector_stores:vs_x".
	chain string
	// ctxResource is the resource of the chain's LAST (immediate) context
	// link (contextual only): vector_stores above.
	ctxResource string
	// resource, name and verb are the leaf triple (structured only). A
	// 2-segment string's name is "", the wildcard.
	resource, name, verb string
}

// parseShape splits s as the library parses it. It does not validate.
//
// The entitlements library exposes no parse accessor (entitlements#11), so
// host-manager mirrors its parse. The mirrors are parseShape (with
// contextualParts, contextName and placeholderKey), which the binder
// (contextualPlaceholders, mixedFormPlaceholders), the catalog
// (declaredEntitlements' leaf pairs and immediate context resources, the held
// index) and /-/check (hasWildcardContextOrName) build on; mint_token's
// hasDestructiveVerb keeps its own last-segment verb read (see its parity
// pin). contextual_parse_parity_test.go pins every one of them to the
// library; delete them together when entitlements#11 lands.
func parseShape(s string) entitlementShape {
	if !strings.Contains(s, ":") {
		return entitlementShape{}
	}
	parts := strings.Split(s, ":")
	switch len(parts) {
	case 2:
		return entitlementShape{kind: shapePlain, resource: parts[0], verb: parts[1]}
	case 3:
		return entitlementShape{kind: shapePlain, resource: parts[0], name: parts[1], verb: parts[2]}
	}
	if !isContextualParts(parts) {
		return entitlementShape{}
	}
	n := len(parts)
	last := parts[n-3]
	ctx := contextName(last)
	// The immediate context's resource follows the LAST '@' of the segment
	// before its name, or is the first segment for a one-link chain.
	ctxResource := parts[0]
	if n > 4 {
		prev := parts[n-4]
		ctxResource = prev[strings.LastIndex(prev, "@")+1:]
	}
	return entitlementShape{
		kind:        shapeContextual,
		chain:       strings.Join(parts[:n-3], ":") + ":" + ctx, // n >= 4
		ctxResource: ctxResource,
		resource:    last[len(ctx)+1:],
		name:        parts[n-2],
		verb:        parts[n-1],
	}
}

// contextualParts splits s on ':' and reports whether it has the shape
// entitlements parses as contextual (isContextualParts).
func contextualParts(s string) ([]string, bool) {
	parts := strings.Split(s, ":")
	if !isContextualParts(parts) {
		return nil, false
	}
	return parts, true
}

// isContextualParts mirrors the library's splitContexts predicate over s split
// on ':': 4+ segments, every middle segment carrying an '@'. A 4+ segment
// string with a middle lacking '@' is opaque to entitlements.
func isContextualParts(parts []string) bool {
	n := len(parts)
	if n < 4 {
		return false
	}
	for _, seg := range parts[1 : n-2] {
		if !strings.Contains(seg, "@") {
			return false
		}
	}
	return true
}

// contextName is the context name of a contextual middle segment
// <name>@<resource>: everything before the LAST '@', as the library splits it
// (a resource never contains '@', so a name may). seg must contain an '@'.
func contextName(seg string) string {
	return seg[:strings.LastIndex(seg, "@")]
}

// canonicalizeContextual replaces each contextual key's bound value with
// entitlements.EncodeResourceName of it, in place. A key absent from binding
// is left absent.
//
// A key is never shared with a 3-segment requirement on the same operation:
// the route build refuses such an operation (mixedFormPlaceholders), so every
// requirement reading a key here wants the encoded value.
//
// Two values are refused instead, and the result is false: the gate answers
// 400, since the caller sent the value. Each key is removed, so it stays
// unbound; left to BindRequirements, an unbound path key would be classed as a
// CR fault (500), which any caller could drive with one bad byte.
//   - A value with no canonical encoding (empty, or not well-formed UTF-8)
//     can name no grant.
//   - A raw "*" would encode to the literal name %2A and pass the gate for a
//     wildcard holder, while the backend receives a "*" it may read as "all".
//     A 3-segment placeholder refuses it too (ErrInvalidBoundValue, also a
//     400), so a literal "*" name is unreachable through any placeholder.
func canonicalizeContextual(binding entitlements.Binding, contextual map[string]struct{}) bool {
	ok := true
	for key := range contextual {
		v, bound := binding[key]
		if !bound {
			continue
		}
		enc, err := entitlements.EncodeResourceName(v)
		if err != nil || v == "*" {
			delete(binding, key)
			ok = false
			continue
		}
		binding[key] = enc
	}
	return ok
}

// placeholderKeys returns the placeholder names worth resolving for a route:
// every key the op declares a chain for, plus every {name} segment in the route
// pattern. ParsedRequirements does not expose its placeholder names, so this is
// a superset -- safe and cheap, because BindRequirements ignores binding keys
// that match no placeholder.
func placeholderKeys(spec bindingSpec, pattern string) []string {
	seen := make(map[string]struct{}, len(spec)+2)
	keys := make([]string, 0, len(spec)+2)
	add := func(k string) {
		if k == "" {
			return
		}
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		keys = append(keys, k)
	}
	for k := range spec {
		add(k)
	}
	for _, seg := range splitPath(pattern) {
		if !strings.HasPrefix(seg, "{") || !strings.HasSuffix(seg, "}") {
			continue
		}
		name := strings.TrimSuffix(strings.TrimPrefix(seg, "{"), "}")
		if strings.HasSuffix(name, "...") {
			continue // a catch-all is a path remainder, not an identity
		}
		add(name)
	}
	return keys
}
