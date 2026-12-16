package http

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"golang.org/x/text/language"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

type Method string

const (
	Connect Method = http.MethodConnect
	Delete  Method = http.MethodDelete
	Get     Method = http.MethodGet
	Head    Method = http.MethodHead
	Options Method = http.MethodOptions
	Patch   Method = http.MethodPatch
	Post    Method = http.MethodPost
	Put     Method = http.MethodPut
	Trace   Method = http.MethodTrace
)

func DiscoverPattern(patterns []string, r *http.Request) (string, error) {
	mux := http.NewServeMux()
	for _, pattern := range patterns {
		err := func() (err error) {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("invalid pattern path %q: %v", pattern, r)
				}
			}()

			mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {})
			return nil
		}()

		if err != nil {
			return "", err
		}
	}

	_, matched := mux.Handler(r)
	if matched == "" {
		return "", fmt.Errorf("request %s %s does not align with any of the pattern paths", r.Method, r.URL.Path)
	}

	return matched, nil
}

// GetLang negotiates the response language: the l10n path or query parameter
// when present, else the Accept-Language header (see GetAcceptLanguage).
func GetLang(r *http.Request, defaultLanguage string, languages []language.Tag) (language.Tag, error) {
	if len(languages) == 0 {
		return language.Und, errors.New("no supported languages provided")
	}

	l10n := GetParam("l10n", "", r)

	if l10n != "" {
		tag, err := language.Parse(l10n)
		if err != nil {
			return language.Und, fmt.Errorf("invalid language tag: %s", l10n)
		}

		_, index, confidence := language.NewMatcher(languages).Match(tag)
		if confidence == language.No {
			return language.Und, fmt.Errorf("language not supported: %s", l10n)
		}

		return languages[index], nil
	}

	return GetAcceptLanguage(r, defaultLanguage, languages)
}

// GetAcceptLanguage negotiates the response language from the
// Accept-Language header alone, falling back to defaultLanguage. Use it where
// the URL is not the user's own choice (the consent page: whoever built the
// authorize request chose its query).
func GetAcceptLanguage(r *http.Request, defaultLanguage string, languages []language.Tag) (language.Tag, error) {
	log := logf.FromContext(r.Context())

	if len(languages) == 0 {
		return language.Und, errors.New("no supported languages provided")
	}

	matcher := language.NewMatcher(languages)

	preferredLanguages := []language.Tag{}

	for acceptLanguage := range strings.SplitSeq(r.Header.Get("Accept-Language"), ",") {
		acceptLanguage = strings.TrimSpace(acceptLanguage)
		if acceptLanguage == "" {
			continue
		}
		prefix := strings.SplitN(acceptLanguage, ";", 2)[0]
		tag, err := language.Parse(prefix)
		if err != nil {
			log.V(1).Info("failed to parse accept-language header part, skipping", "part", acceptLanguage, "err", err)
			continue
		}
		preferredLanguages = append(preferredLanguages, tag)
	}

	// No client preference (no Accept-Language, no l10n param) — honor the
	// configured defaultLanguage rather than whatever sorts first in
	// `languages`. language.Matcher.Match() with no preferences returns its
	// first registered tag, which is alphabetical for catalog.Builder, so
	// without this short-circuit `curl` users would get "de" instead of "en".
	if len(preferredLanguages) == 0 && defaultLanguage != "" {
		return language.Parse(defaultLanguage)
	}

	_, index, _ := matcher.Match(preferredLanguages...)

	matchedTag := languages[index]

	if matchedTag.IsRoot() {
		// If we matched root but languages has something else, this might be a fallback.
		// If defaultLanguage is set, we return it.
		if defaultLanguage != "" {
			return language.Parse(defaultLanguage)
		}
		return language.Und, errors.New("no supported language found")
	}

	return matchedTag, nil
}

// DecodeJSONBody reads a JSON document from r.Body into dst, refusing bodies
// larger than maxBytes and rejecting unknown fields. Use this everywhere
// instead of a bare json.NewDecoder(r.Body).Decode to avoid memory-exhaustion
// DoS from untrusted clients, and answer its error with DecodeErrorStatus.
//
// The body must be exactly one JSON value, optionally followed by whitespace,
// within maxBytes. A Decoder stops reading once its first value is complete,
// so it alone neither sees data after the value nor, for a short value, the
// limit; and Go 1.27's Decoder (json/v2 underneath) uses the bytes a Read
// returns and drops the *http.MaxBytesError that came with them. The rest of
// the body is therefore read here, through the same limit.
func DecodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	return decodeJSONBody(w, r, maxBytes, dst, true)
}

// DecodeJSONBodyAllowingUnknownFields is DecodeJSONBody for open-ended
// metadata whose unknown fields are ignored rather than refused, such as an
// RFC 7591 client registration.
func DecodeJSONBodyAllowingUnknownFields(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	return decodeJSONBody(w, r, maxBytes, dst, false)
}

// errTrailingData is the error of a JSON body with data after its value.
var errTrailingData = errors.New("request body has data after its JSON value")

func decodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any, strict bool) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	if strict {
		dec.DisallowUnknownFields()
	}
	if err := dec.Decode(dst); err != nil {
		// A value the limit cut short can surface as a syntax error; the
		// limit's error is sticky, so one more Read tells which it was.
		var tooLarge *http.MaxBytesError
		if _, rerr := r.Body.Read(make([]byte, 1)); errors.As(rerr, &tooLarge) {
			return rerr
		}
		return err
	}
	rest, err := io.ReadAll(io.MultiReader(dec.Buffered(), r.Body))
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return errTrailingData
	}
	return nil
}

// DecodeErrorStatus is the HTTP status that answers an error of
// DecodeJSONBody: 413 for a body past its limit, 400 for anything else.
func DecodeErrorStatus(err error) int {
	if tooLarge := (*http.MaxBytesError)(nil); errors.As(err, &tooLarge) {
		return http.StatusRequestEntityTooLarge
	}
	return http.StatusBadRequest
}

// SafeReturnPath returns p if it is safe to use as a same-origin redirect
// target, otherwise "/". Anything that a browser would resolve to a different
// origin (absolute URLs, scheme-relative "//evil.com" forms, backslash
// variants used to evade naive prefix checks, non-http schemes) collapses to
// "/". This is the guard for ?return=… / state= values that get fed into
// http.Redirect.
func SafeReturnPath(p string) string {
	if p == "" {
		return "/"
	}
	// Must start with a single forward slash. Reject leading whitespace,
	// backslashes, schemes, and anything else that browsers might resolve
	// to a different origin.
	if !strings.HasPrefix(p, "/") {
		return "/"
	}
	// Reject scheme-relative URLs and backslash variants. Browsers treat "\"
	// like "/" in the authority component, so "/\evil.com" resolves to
	// "//evil.com" → "https://evil.com".
	if strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") {
		return "/"
	}
	// Reject anything url.Parse considers absolute or carrying a host/scheme.
	u, err := url.Parse(p)
	if err != nil || u.IsAbs() || u.Host != "" || u.Scheme != "" {
		return "/"
	}
	return p
}

// IsSecure reports whether the request reached us over HTTPS. It returns true
// when the request hit Go's TLS terminator directly, or when a trusted proxy
// signals it via X-Forwarded-Proto. Use this — not r.URL.Scheme — when
// deciding whether to set the Secure attribute on outgoing cookies, because
// r.URL.Scheme is empty for server-received requests.
func IsSecure(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	proto := r.Header.Get("X-Forwarded-Proto")
	if proto == "" {
		return false
	}
	// Multi-hop proxies append: "https, http" — the first entry is the
	// original client connection.
	first, _, _ := strings.Cut(proto, ",")
	return strings.EqualFold(strings.TrimSpace(first), "https")
}

func GetParam(name string, defaultValue string, r *http.Request) string {
	value := r.PathValue(name)

	if value == "" {
		value = r.URL.Query().Get(name)
	}

	if value == "" {
		return defaultValue
	} else {
		return value
	}
}

func GetParamArray(name string, defaultValue []string, r *http.Request) []string {
	value := r.PathValue(name)
	var values []string

	if value == "" {
		values = r.URL.Query()[name]
	} else {
		values = []string{value}
	}

	if len(values) == 0 {
		return defaultValue
	} else {
		return values
	}
}

func MethodFromString(method string) Method {
	switch method {
	case string(Connect):
		return Connect
	case string(Delete):
		return Delete
	case string(Get):
		return Get
	case string(Head):
		return Head
	case string(Options):
		return Options
	case string(Patch):
		return Patch
	case string(Post):
		return Post
	case string(Put):
		return Put
	case string(Trace):
		return Trace
	default:
		return Get
	}
}

func Methods() []Method {
	return []Method{
		Connect,
		Delete,
		Get,
		Head,
		Options,
		Patch,
		Post,
		Put,
		Trace,
	}
}

func ValidatePattern(pattern string, r *http.Request) (err error) {
	// http.NewServeMux().HandleFunc panics if the pattern is invalid.
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("invalid pattern path %q: %v", pattern, r)
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {})
	_, matched := mux.Handler(r)
	if matched == "" {
		return fmt.Errorf("request %s %s does not align with pattern path %q", r.Method, r.URL.Path, pattern)
	}

	return nil
}

// SameOrigin reports whether raw (an Origin value or a Referer URL) has the
// given scheme and names one of domains. A domain that carries a port must
// match it exactly; a domain without one matches the scheme's default port or
// no port. "null" and anything unparseable never match.
func SameOrigin(raw, scheme string, domains []string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || !strings.EqualFold(u.Scheme, scheme) {
		return false
	}
	// Browsers never put userinfo in Origin or Referer; its presence is a forgery.
	if u.User != nil {
		return false
	}
	host, port := u.Hostname(), u.Port()
	defaultPort := (scheme == "https" && port == "443") || (scheme == "http" && port == "80")
	for _, d := range domains {
		if strings.EqualFold(u.Host, d) {
			return true
		}
		if (port == "" || defaultPort) && strings.EqualFold(host, d) {
			return true
		}
	}
	return false
}
