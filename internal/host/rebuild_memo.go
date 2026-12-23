package host

import (
	"maps"
	"reflect"
	"slices"

	entitlements "github.com/kdex-tech/entitlements/go"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// What a mux rebuild reuses from the one before it (#325 quad).
//
// Every rebuild used to recompile the whole translation catalog (18 ms for
// 6000 values) and re-parse every page's security requirements, whatever
// had changed, and it does so under hh.mu.RLock, where a queued writer
// blocks every request. A page-only rebuild now compiles no translations,
// and an unchanged page parses nothing.

// builtTranslations is a translation catalog with the inputs it was built
// from. A Translations is never edited once built, so a later rebuild may
// share it.
type builtTranslations struct {
	defaultLanguage string
	order           []string
	// version is hh.translationsVersion when it was built.
	version      uint64
	translations *Translations
}

// translationsLocked returns the catalog for the current translation inputs:
// the last rebuild's when the default language, the order and
// hh.translationsVersion are unchanged, else a fresh build. A fresh build
// logs the values it skipped; a reused one has logged them already. Caller
// holds hh.mu.
func (hh *HostHandler) translationsLocked() (*builtTranslations, error) {
	if b := hh.builtTranslations; b != nil && b.defaultLanguage == hh.defaultLanguage &&
		b.version == hh.translationsVersion && slices.Equal(b.order, hh.translationOrder) {
		return b, nil
	}
	if hh.onNewTranslations != nil {
		hh.onNewTranslations()
	}
	order := slices.Clone(hh.translationOrder)
	translations, err := NewTranslations(hh.defaultLanguage, maps.Clone(hh.translationResources), order)
	if err != nil {
		return nil, err
	}
	for _, s := range translations.Skipped() {
		hh.log.Error(s.Err, "skipping translation value that does not compile; the key falls back as if absent",
			"translation", s.Translation, "lang", s.Lang, "key", s.Key)
	}
	return &builtTranslations{
		defaultLanguage: hh.defaultLanguage,
		order:           order,
		version:         hh.translationsVersion,
		translations:    translations,
	}, nil
}

// pageRequirementsEntry is one page's parsed requirements with what they
// were parsed from: the requirements (the page's own security, or the
// host's it falls back to) and the checker that parsed them.
type pageRequirementsEntry struct {
	checker any
	reqs    []kdexv1alpha1.SecurityRequirement
	parsed  *entitlements.ParsedRequirements
	// unbindable is whether reqs declare a {placeholder} a page cannot bind,
	// so parsed is the fail-closed deny. Kept on the entry, so a rebuild
	// that reuses it still reports the page (#196).
	unbindable bool
}

// parsedFrom reports whether e is the parse checker would make of reqs. A
// nil checker token identifies nothing, so it never matches.
func (e pageRequirementsEntry) parsedFrom(checker any, reqs []kdexv1alpha1.SecurityRequirement) bool {
	return checker != nil && e.checker == checker && reflect.DeepEqual(e.reqs, reqs)
}

// authCheckerToken returns a token that identifies checker for as long as
// a pageRequirementsEntry holds it, or nil when it cannot.
//
// The checker's own pointer is the generation token for the host-level
// inputs of a parse. SetHost builds a new *auth.AuthorizationChecker on
// every call, from that call's anonymous entitlements, so the pointer
// changes whenever those may have. A pointer cannot be reused for a new
// checker while an entry holds the old one, because the entry keeps it
// alive. A checker that is not a pointer, or points to a zero-size value
// (distinct ones may share an address), identifies nothing, so every
// rebuild re-parses: that is only ever a test double.
func authCheckerToken(checker any) any {
	if checker == nil {
		return nil
	}
	t := reflect.TypeOf(checker)
	if t.Kind() != reflect.Pointer || t.Elem().Size() == 0 || reflect.ValueOf(checker).IsNil() {
		return nil
	}
	return checker
}

// cloneSecurityRequirements deep-copies reqs, so a cache entry never shares
// its maps with a spec that might be edited in place.
func cloneSecurityRequirements(reqs []kdexv1alpha1.SecurityRequirement) []kdexv1alpha1.SecurityRequirement {
	if reqs == nil {
		return nil
	}
	out := make([]kdexv1alpha1.SecurityRequirement, len(reqs))
	for i, req := range reqs {
		if req == nil {
			continue
		}
		out[i] = make(kdexv1alpha1.SecurityRequirement, len(req))
		for scheme, scopes := range req {
			out[i][scheme] = slices.Clone(scopes)
		}
	}
	return out
}
