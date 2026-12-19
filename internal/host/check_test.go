package host

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-logr/logr"
	entitlements "github.com/kdex-tech/entitlements/go"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

func TestHostHandler_CheckHandler(t *testing.T) {
	cacheManager, _ := cache.NewCacheManager("", "foo", nil)
	hh := NewHostHandler(nil, "test-host", "default", logr.Discard(), cacheManager)

	// Mock authChecker
	mockAC := &checkAuthChecker{
		parsedEntitlements: entitlements.ParsedEntitlements{},
	}
	hh.authChecker = mockAC

	tests := []struct {
		name           string
		checks         []string
		allowedChecks  map[string]bool
		expectedPassed []string
	}{
		{
			name: "basic check - all allowed",
			checks: []string{
				"pages:/foo:read",
				"functions:/bar:post",
			},
			allowedChecks: map[string]bool{
				"pages:/foo:read":     true,
				"functions:/bar:post": true,
			},
			expectedPassed: []string{
				"pages:/foo:read",
				"functions:/bar:post",
			},
		},
		{
			name: "some allowed",
			checks: []string{
				"pages:/foo:read",
				"functions:/bar:post",
			},
			allowedChecks: map[string]bool{
				"pages:/foo:read": true,
			},
			expectedPassed: []string{
				"pages:/foo:read",
			},
		},
		{
			name: "none allowed",
			checks: []string{
				"pages:/foo:read",
				"functions:/bar:post",
			},
			allowedChecks:  map[string]bool{},
			expectedPassed: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockAC.allowed = tt.allowedChecks

			reqBody, _ := json.Marshal(CheckRequest{Checks: tt.checks})
			req := httptest.NewRequest("POST", "/-/check", bytes.NewBuffer(reqBody))
			w := httptest.NewRecorder()

			// Inject mock auth context
			ctx := auth.SetAuthContext(req.Context(), auth.AuthContext{"sub": "test-user"})
			req = req.WithContext(ctx)

			hh.CheckHandler(w, req)

			assert.Equal(t, http.StatusOK, w.Code)

			var raw map[string]json.RawMessage
			assert.NoError(t, json.Unmarshal(w.Body.Bytes(), &raw))
			assert.NotContains(t, raw, "unsupported", "every check here is evaluable")

			var resp CheckResponse
			err := json.NewDecoder(w.Body).Decode(&resp)
			assert.NoError(t, err)
			assert.ElementsMatch(t, tt.expectedPassed, resp.Passed)
		})
	}
}

// TestCheck_TestsChecksAgainstUserEntitlementsOnly pins the contract of /-/check:
// it is a batch entitlement-membership test. Each check string passes iff the
// caller holds a grant satisfying that exact <resource>:<resourceName>:<verb>,
// using ordinary entitlement matching (wildcards, verb-specificity). It does NOT
// consult a page's or function's resource-declared security -- the gate still
// enforces that on the real request. A registered function handler whose DELETE
// op declares users:*:admin (a scope the caller lacks) proves the declared
// requirement is irrelevant here: the caller passes on the function grant alone.
func TestCheck_TestsChecksAgainstUserEntitlementsOnly(t *testing.T) {
	cacheManager, err := cache.NewCacheManager("", "foo", nil)
	require.NoError(t, err)

	hh := NewHostHandler(nil, "test-host", "default", logr.Discard(), cacheManager)

	realChecker := auth.NewAuthorizationChecker(nil, logr.Discard())
	hh.authChecker = realChecker

	const fnBase = "/api/v1/vector_stores"

	// A function whose DELETE op declares users:*:admin -- a requirement the
	// caller does NOT hold. /-/check must ignore it.
	hh.functionHandlers = map[string]*KDexFunctionHandler{
		fnBase: {
			parsedRequirements: map[string]entitlements.ParsedRequirements{
				"DELETE " + fnBase: realChecker.ParseRequirements(
					[]kdexv1alpha1.SecurityRequirement{
						{"bearer": {"users:*:admin"}},
					},
				),
			},
		},
	}

	held := []string{
		"pages:/home:read",                // exact grant
		"functions:" + fnBase + ":delete", // function grant (DELETE op requires users:*:admin, ignored here)
		"reports::read",                   // wildcard grant -> satisfies reports:/q3:read
	}

	checks := []string{
		"pages:/home:read",                // held exactly                 -> pass
		"functions:" + fnBase + ":delete", // held; declared req ignored    -> pass
		"reports:/q3:read",                // satisfied by wildcard grant   -> pass
		"pages:/secret:read",              // not held                      -> no pass
		"users:*:admin",                   // not held                      -> no pass
	}
	want := []string{
		"pages:/home:read",
		"functions:" + fnBase + ":delete",
		"reports:/q3:read",
	}

	reqBody, err := json.Marshal(CheckRequest{Checks: checks})
	require.NoError(t, err)

	req := httptest.NewRequest("POST", "/-/check", bytes.NewBuffer(reqBody))
	req = req.WithContext(auth.SetAuthContext(req.Context(), auth.AuthContext{
		"sub":          "alice",
		"entitlements": held,
	}))
	w := httptest.NewRecorder()

	hh.CheckHandler(w, req)

	require.Equal(t, http.StatusOK, w.Code)

	var resp CheckResponse
	require.NoError(t, json.NewDecoder(w.Body).Decode(&resp))

	assert.ElementsMatch(t, want, resp.Passed)
}

// checkWire is the /-/check response as a client sees it on the wire. Decoding
// into it (rather than CheckResponse) lets the tests distinguish an absent
// "unsupported" key from an empty one.
type checkWire struct {
	Passed      []string  `json:"passed"`
	Unsupported *[]string `json:"unsupported"`
}

// runRealCheck POSTs checks to /-/check as a caller holding held, against the
// REAL authorization checker, and returns the decoded response plus the raw
// JSON body.
func runRealCheck(t *testing.T, held, checks []string) (checkWire, map[string]json.RawMessage) {
	t.Helper()
	return runRealCheckAs(t, nil, auth.AuthContext{"sub": "alice", "entitlements": held}, checks)
}

// runRealCheckAs POSTs checks to /-/check against the REAL authorization
// checker, built with the host's anonymous entitlements anon, as the caller
// ac (nil: no auth context at all, an anonymous visitor).
func runRealCheckAs(t *testing.T, anon []string, ac auth.AuthContext, checks []string) (checkWire, map[string]json.RawMessage) {
	t.Helper()
	w := serveCheck(t, func(hh *HostHandler) { hh.authChecker = auth.NewAuthorizationChecker(anon, logr.Discard()) }, ac, checks)

	body := w.Body.Bytes()
	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(body, &raw))
	var resp checkWire
	require.NoError(t, json.Unmarshal(body, &resp))
	require.NotNil(t, resp.Passed, "passed must be a non-nil array")
	return resp, raw
}

// runMockCheck POSTs checks to /-/check, with no auth context, against the
// checker double mock, and returns the decoded response.
func runMockCheck(t *testing.T, mock *checkAuthChecker, checks []string) checkWire {
	t.Helper()
	w := serveCheck(t, func(hh *HostHandler) { hh.authChecker = mock }, nil, checks)
	var resp checkWire
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	return resp
}

// serveCheck POSTs checks to the /-/check handler of a host that setChecker
// gives its authorization checker, as the caller ac (nil: no auth context),
// and requires a 200.
func serveCheck(t *testing.T, setChecker func(*HostHandler), ac auth.AuthContext, checks []string) *httptest.ResponseRecorder {
	t.Helper()
	cacheManager, err := cache.NewCacheManager("", "foo", nil)
	require.NoError(t, err)
	hh := NewHostHandler(nil, "test-host", "default", logr.Discard(), cacheManager)
	setChecker(hh)

	reqBody, err := json.Marshal(CheckRequest{Checks: checks})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/-/check", bytes.NewBuffer(reqBody))
	if ac != nil {
		req = req.WithContext(auth.SetAuthContext(req.Context(), ac))
	}
	w := httptest.NewRecorder()
	hh.CheckHandler(w, req)
	require.Equal(t, http.StatusOK, w.Code)
	return w
}

func unsupportedOf(resp checkWire) []string {
	if resp.Unsupported == nil {
		return nil
	}
	return *resp.Unsupported
}

// TestCheck_ContextualChecksUseGateMatching pins #310: a contextual check
// string (<ctxRes>:<ctxName>@<res>:<name>:<verb>) is evaluated with the same
// request-time matching the gate uses, instead of being silently dropped. A
// flat grant satisfies a contextual check; a grant scoped to another store, a
// different tag or a different verb does not. Every row's check is evaluable,
// so "unsupported" must be absent from the JSON whether it passes or not.
func TestCheck_ContextualChecksUseGateMatching(t *testing.T) {
	const (
		ctxCheck  = "vector_stores:vs_a@tags:vis%3Asecret:read"
		ctxAllTag = "vector_stores:vs_a@tags::read"
		flatCheck = "tags:vis%3Asecret:read"
	)

	tests := []struct {
		name  string
		held  []string
		check string
		pass  bool
	}{
		// The contextual tag check is satisfied by...
		{"flat exact grant", []string{"tags:vis%3Asecret:read"}, ctxCheck, true},
		{"flat star-name grant", []string{"tags:*:read"}, ctxCheck, true},
		{"flat all grant", []string{"tags::all"}, ctxCheck, true},
		{"contextual exact grant", []string{ctxCheck}, ctxCheck, true},
		{"contextual all-tags grant on the store", []string{"vector_stores:vs_a@tags::read"}, ctxCheck, true},
		{"contextual wildcard store and tag", []string{"vector_stores:*@tags:*:read"}, ctxCheck, true},

		// ...and NOT by:
		{"contextual grant on another store", []string{"vector_stores:vs_b@tags:vis%3Asecret:read"}, ctxCheck, false},
		{"flat grant on another tag", []string{"tags:other:read"}, ctxCheck, false},
		{"contextual grant with another verb", []string{"vector_stores:vs_a@tags:vis%3Asecret:write"}, ctxCheck, false},
		{"nothing relevant", []string{"pages:/home:read"}, ctxCheck, false},

		// The store-wide contextual check.
		{"all-tags check, contextual all-tags grant", []string{ctxAllTag}, ctxAllTag, true},
		{"all-tags check, flat all-tags grant", []string{"tags::read"}, ctxAllTag, true},

		// A contextual grant never satisfies a flat check.
		{"flat check, contextual-only grant", []string{ctxCheck}, flatCheck, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, raw := runRealCheck(t, tt.held, []string{tt.check})
			if tt.pass {
				assert.Equal(t, []string{tt.check}, resp.Passed)
			} else {
				assert.Empty(t, resp.Passed)
			}
			assert.NotContains(t, raw, "unsupported", "an evaluated check is never unsupported")
		})
	}
}

// TestCheck_Issue310Repro is the exact reproduction from #310: an admin holding
// vector_stores::all and tags::all passes all four checks, the two contextual
// ones included.
func TestCheck_Issue310Repro(t *testing.T) {
	const vs = "vs_be8456105f3e42318e3fc2e6c6d1d70e"
	checks := []string{
		"tags:vis%3Asecret:read",
		"vector_stores:" + vs + "@tags:vis%3Asecret:read",
		"vector_stores:" + vs + "@tags::read",
		"vector_stores:" + vs + ":access_control_config",
	}

	resp, raw := runRealCheck(t, []string{"vector_stores::all", "tags::all"}, checks)

	assert.ElementsMatch(t, checks, resp.Passed)
	assert.NotContains(t, raw, "unsupported")
}

// TestCheck_UnsupportedChecksAreReported pins #310 ask 2: a check string the
// endpoint can't evaluate is listed under "unsupported", distinguishable from
// a deny, and never appears in "passed" -- even for a caller holding every
// grant that could plausibly match it.
func TestCheck_UnsupportedChecksAreReported(t *testing.T) {
	held := []string{
		"email",
		"e mail",
		"pages::all",
		"vector_stores::all",
		"tags::all",
		"a:b:c:d",
	}
	unsupported := []string{
		"e mail",                            // whitespace: not a valid opaque scope (#331)
		"pages:read",                        // 2-part short form: not evaluated
		"vector_stores:{vs}@tags:t:read",    // placeholder: not a concrete grant
		"vector_stores:vs_a@tags:café:read", // non-canonically encoded name
		"a:b:c:d",                           // 4 parts, no context '@'
		"pages:/home:",                      // 3-part, empty verb (would default to read)
		"tags:t:",                           // ditto, held via tags::all
	}
	// pages::read is a wildcard check, evaluated by dominance: pages::all
	// dominates it. email is an opaque scope, evaluated by exact match
	// (#331): held, so it passes.
	evaluable := []string{"vector_stores:vs_a@tags:t:read", "pages::read", "email"}

	resp, _ := runRealCheck(t, held, append(append([]string{}, unsupported...), evaluable...))

	assert.ElementsMatch(t, evaluable, resp.Passed)
	assert.ElementsMatch(t, unsupported, unsupportedOf(resp))
}

// TestCheck_WildcardChecksRequireADominatingGrant pins #310 quad F1: a check
// string asks "do I hold THIS authority?", so a wildcard spelled in the CHECK
// (an empty or "*" resourceName or context name) passes only if some held
// grant dominates it -- wildcards count on the held side only. 3-part and
// contextual wildcard checks are both evaluated, never unsupported.
func TestCheck_WildcardChecksRequireADominatingGrant(t *testing.T) {
	const (
		ctxAllTags  = "vector_stores:vs_a@tags::read"
		anyStoreTag = "vector_stores:*@tags:t:read"
	)
	tests := []struct {
		check string
		held  string
		pass  bool
	}{
		{"tags::read", "tags::read", true},
		{"tags::read", "tags:*:read", true},
		{"tags::read", "tags::all", true},
		{"tags::read", "tags:all", true},
		{"tags::read", "tags:*:all", true},
		{"tags::read", "tags:one:read", false},
		{"tags:*:read", "tags::read", true},
		{"tags:*:read", "tags:one:read", false},

		{ctxAllTags, ctxAllTags, true},
		{ctxAllTags, "tags::read", true},
		{ctxAllTags, "vector_stores:*@tags:*:read", true},
		{ctxAllTags, "vector_stores:vs_a@tags:one:read", false},
		{"vector_stores:vs_a@tags:*:read", "tags:one:read", false},

		{anyStoreTag, "tags:t:read", true},
		{anyStoreTag, "vector_stores:vs_a@tags:t:read", false},
	}

	for _, tt := range tests {
		t.Run(tt.check+" held "+tt.held, func(t *testing.T) {
			resp, raw := runRealCheck(t, []string{tt.held}, []string{tt.check})
			if tt.pass {
				assert.Equal(t, []string{tt.check}, resp.Passed)
			} else {
				assert.Empty(t, resp.Passed)
			}
			assert.NotContains(t, raw, "unsupported", "a wildcard check is evaluated")
		})
	}
}

// paddedCheck returns prefix + filler + suffix, padded with 'a' to exactly n
// bytes.
func paddedCheck(t *testing.T, prefix, suffix string, n int) string {
	t.Helper()
	pad := n - len(prefix) - len(suffix)
	require.Positive(t, pad)
	return prefix + strings.Repeat("a", pad) + suffix
}

// TestCheck_OverlongCheckIsTruncatedIntoUnsupported pins the per-string cap
// (#310 quad M1/M7): a check string longer than maxCheckStringBytes is never
// evaluated -- even one the caller holds verbatim -- and is echoed in
// unsupported cut to its first maxCheckStringBytes bytes. A string of exactly
// the cap is evaluated as usual.
func TestCheck_OverlongCheckIsTruncatedIntoUnsupported(t *testing.T) {
	const prefix, suffix = "vector_stores:vs_a@tags:", ":read"
	overlong := paddedCheck(t, prefix, suffix, maxCheckStringBytes+1)
	atCap := paddedCheck(t, prefix, suffix, maxCheckStringBytes)
	require.NoError(t, entitlements.ValidateEntitlement(overlong), "the overlong check must be otherwise evaluable")

	t.Run("overlong held check is unsupported and truncated", func(t *testing.T) {
		resp, _ := runRealCheck(t, []string{overlong}, []string{overlong})
		assert.Empty(t, resp.Passed)
		assert.Equal(t, []string{overlong[:maxCheckStringBytes]}, unsupportedOf(resp))
	})

	t.Run("check at the cap is evaluated", func(t *testing.T) {
		resp, raw := runRealCheck(t, []string{atCap}, []string{atCap})
		assert.Equal(t, []string{atCap}, resp.Passed)
		assert.NotContains(t, raw, "unsupported")
	})

	t.Run("truncation cuts on a UTF-8 boundary", func(t *testing.T) {
		// "é" is 2 bytes and straddles the cap: bytes 511 and 512.
		s := strings.Repeat("a", maxCheckStringBytes-1) + "é" + "tail"
		resp, raw := runRealCheck(t, nil, []string{s})
		assert.Equal(t, []string{strings.Repeat("a", maxCheckStringBytes-1)}, unsupportedOf(resp))
		assert.True(t, json.Valid(raw["unsupported"]))
	})
}

// TestCheck_OverlongCheckNeverReachesTheChecker pins that an overlong check
// string -- 3-part or contextual -- is not handed to the authorization checker
// at all (so it can never be interned into the entitlements parse cache).
func TestCheck_OverlongCheckNeverReachesTheChecker(t *testing.T) {
	mockAC := &checkAuthChecker{}
	flat := paddedCheck(t, "tags:", ":read", maxCheckStringBytes+1)
	ctx := paddedCheck(t, "vector_stores:vs_a@tags:", ":read", maxCheckStringBytes+1)

	resp := runMockCheck(t, mockAC, []string{flat, ctx, "tags:t:read"})

	assert.Equal(t, []string{"tags:t:read"}, mockAC.seen, "only the short check reaches the checker")
	assert.Equal(t, []string{flat[:maxCheckStringBytes], ctx[:maxCheckStringBytes]}, unsupportedOf(resp))
}

// TestCheck_ChecksBeyondTheCountCapAreUnsupported pins the count cap: only the
// first maxCheckStrings checks are evaluated; the rest are listed in
// unsupported, and the response stays valid JSON.
func TestCheck_ChecksBeyondTheCountCapAreUnsupported(t *testing.T) {
	checks := make([]string, maxCheckStrings+1)
	for i := range checks {
		checks[i] = fmt.Sprintf("tags:t%d:read", i)
	}

	resp, raw := runRealCheck(t, []string{"tags::all"}, checks)

	assert.Equal(t, checks[:maxCheckStrings], resp.Passed)
	assert.Equal(t, []string{checks[maxCheckStrings]}, unsupportedOf(resp))
	assert.True(t, json.Valid(raw["passed"]))
}

// TestCheck_ParsesEntitlementsOncePerRequest pins #310 quad M2/M6: the
// caller's entitlements are parsed once per /-/check request, however many
// contextual checks it carries. The double's HoldsScope re-parses (as the real
// one does), so the handler must evaluate through HoldsScopeParsed.
func TestCheck_ParsesEntitlementsOncePerRequest(t *testing.T) {
	cacheManager, err := cache.NewCacheManager("", "foo", nil)
	require.NoError(t, err)
	hh := NewHostHandler(nil, "test-host", "default", logr.Discard(), cacheManager)
	mockAC := &checkAuthChecker{allowed: map[string]bool{"vector_stores:vs_a@tags:t0:read": true}}
	hh.authChecker = mockAC

	checks := []string{"tags:t:read"}
	for i := range 5 {
		checks = append(checks, fmt.Sprintf("vector_stores:vs_a@tags:t%d:read", i))
	}
	reqBody, err := json.Marshal(CheckRequest{Checks: checks})
	require.NoError(t, err)
	req := httptest.NewRequest("POST", "/-/check", bytes.NewBuffer(reqBody))
	w := httptest.NewRecorder()
	hh.CheckHandler(w, req)
	require.Equal(t, http.StatusOK, w.Code)

	assert.Equal(t, 1, mockAC.parseCalls, "GetParsedEntitlements once per request")
	var resp checkWire
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.Equal(t, []string{"vector_stores:vs_a@tags:t0:read"}, resp.Passed)
}

// TestCheck_ResolvesWildcardHeldSetOncePerRequest pins #310 quad 2 Q2-1: the
// held set wildcard checks are compared against is resolved once per request,
// lazily -- once for 256 wildcard checks (3-part and contextual alike), and not
// at all for a request with no wildcard check.
func TestCheck_ResolvesWildcardHeldSetOncePerRequest(t *testing.T) {
	run := func(t *testing.T, mockAC *checkAuthChecker, checks []string) checkWire {
		t.Helper()
		cacheManager, err := cache.NewCacheManager("", "foo", nil)
		require.NoError(t, err)
		hh := NewHostHandler(nil, "test-host", "default", logr.Discard(), cacheManager)
		hh.authChecker = mockAC
		reqBody, err := json.Marshal(CheckRequest{Checks: checks})
		require.NoError(t, err)
		req := httptest.NewRequest("POST", "/-/check", bytes.NewBuffer(reqBody))
		w := httptest.NewRecorder()
		hh.CheckHandler(w, req)
		require.Equal(t, http.StatusOK, w.Code)
		var resp checkWire
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		return resp
	}

	t.Run("256 wildcard checks", func(t *testing.T) {
		checks := make([]string, maxCheckStrings)
		for i := range checks {
			if i%2 == 0 {
				checks[i] = fmt.Sprintf("tags%d::read", i)
			} else {
				checks[i] = fmt.Sprintf("vector_stores:*@tags:t%d:read", i)
			}
		}
		mockAC := &checkAuthChecker{held: []string{"tags0::all", "vector_stores:*@tags:t1:read"}}
		resp := run(t, mockAC, checks)
		assert.Equal(t, 1, mockAC.heldCalls, "held set resolved once per request")
		assert.Equal(t, []string{"tags0::read", "vector_stores:*@tags:t1:read"}, resp.Passed)
	})

	t.Run("no wildcard check", func(t *testing.T) {
		mockAC := &checkAuthChecker{}
		run(t, mockAC, []string{"tags:t:read", "vector_stores:vs_a@tags:t:read"})
		assert.Zero(t, mockAC.heldCalls, "held set resolved lazily")
	})
}

// TestCheck_FlatNonCanonicalNameIsEvaluatedButContextualIsUnsupported pins
// #310 quad 2 Q2-2, an asymmetry the docs must not paper over: a FLAT check
// with a non-canonically encoded name (pages:café:read) is matched as written
// -- evaluated, and passed for a caller holding exactly that string -- while
// the same name inside a CONTEXTUAL check is rejected by ValidateEntitlement
// and reported unsupported.
func TestCheck_FlatNonCanonicalNameIsEvaluatedButContextualIsUnsupported(t *testing.T) {
	const (
		flat       = "pages:café:read"
		contextual = "vector_stores:vs_a@pages:café:read"
	)

	resp, raw := runRealCheck(t, []string{flat}, []string{flat})
	assert.Equal(t, []string{flat}, resp.Passed, "flat non-canonical check is evaluated")
	assert.NotContains(t, raw, "unsupported")

	resp, _ = runRealCheck(t, []string{flat, contextual}, []string{contextual})
	assert.Empty(t, resp.Passed)
	assert.Equal(t, []string{contextual}, unsupportedOf(resp), "contextual non-canonical check is unsupported")
}

// blockingWriter is a ResponseWriter whose Write signals entered and then
// blocks until release is closed -- a client that stops reading.
type blockingWriter struct {
	header  http.Header
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingWriter) Header() http.Header { return b.header }
func (b *blockingWriter) WriteHeader(int)     {}
func (b *blockingWriter) Write(p []byte) (int, error) {
	b.once.Do(func() { close(b.entered) })
	<-b.release
	return len(p), nil
}

// TestCheck_DoesNotWriteUnderTheHostLock pins #310 quad M3: CheckHandler
// releases hh.mu before writing the response, so a slow client can't hold
// the host's read lock and stall SetHost's write lock.
func TestCheck_DoesNotWriteUnderTheHostLock(t *testing.T) {
	for name, checker := range map[string]any{
		"real checker": auth.NewAuthorizationChecker(nil, logr.Discard()),
		"auth off":     nil,
	} {
		t.Run(name, func(t *testing.T) {
			cacheManager, err := cache.NewCacheManager("", "foo", nil)
			require.NoError(t, err)
			hh := NewHostHandler(nil, "test-host", "default", logr.Discard(), cacheManager)
			if checker != nil {
				hh.authChecker = checker.(*auth.AuthorizationChecker)
			}

			reqBody, err := json.Marshal(CheckRequest{Checks: []string{"tags:t:read"}})
			require.NoError(t, err)
			req := httptest.NewRequest("POST", "/-/check", bytes.NewBuffer(reqBody))
			w := &blockingWriter{header: http.Header{}, entered: make(chan struct{}), release: make(chan struct{})}

			done := make(chan struct{})
			go func() { defer close(done); hh.CheckHandler(w, req) }()
			defer func() { close(w.release); <-done }()

			select {
			case <-w.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("handler never wrote")
			}

			locked := make(chan struct{})
			go func() { hh.mu.Lock(); close(locked); hh.mu.Unlock() }()
			select {
			case <-locked:
			case <-time.After(2 * time.Second):
				// The deferred release unblocks the writer, so the lock
				// goroutine still finishes.
				t.Error("hh.mu is still held while the response is written")
			}
		})
	}
}

type checkAuthChecker struct {
	allowed            map[string]bool
	parsedEntitlements entitlements.ParsedEntitlements
	// seen records every check string handed to the checker for evaluation.
	seen []string
	// parseCalls counts GetParsedEntitlements calls.
	parseCalls int
	// held is what HeldForDominance returns; heldCalls counts its calls.
	held      []string
	heldCalls int
}

func (m *checkAuthChecker) CalculateRequirements(string, string, []kdexv1alpha1.SecurityRequirement, ...string) ([]kdexv1alpha1.SecurityRequirement, error) {
	return nil, nil
}

func (m *checkAuthChecker) CheckAccess(context.Context, string, string, []kdexv1alpha1.SecurityRequirement, ...string) (bool, error) {
	return false, nil
}

func (m *checkAuthChecker) GetParsedEntitlements(context.Context) entitlements.ParsedEntitlements {
	m.parseCalls++
	return m.parsedEntitlements
}

func (m *checkAuthChecker) ParseRequirements([]kdexv1alpha1.SecurityRequirement) entitlements.ParsedRequirements {
	return entitlements.ParsedRequirements{}
}

func (m *checkAuthChecker) BindRequirements(reqs entitlements.ParsedRequirements, _ entitlements.Binding) (entitlements.ParsedRequirements, error) {
	return reqs, nil
}

func (m *checkAuthChecker) VerifyResourceParsedEntitlements(resource, resourceName string, ent entitlements.ParsedEntitlements, req entitlements.ParsedRequirements, verbs ...string) (bool, error) {
	verb := "read"
	if len(verbs) > 0 {
		verb = verbs[0]
	}
	key := resource + ":" + resourceName + ":" + verb
	m.seen = append(m.seen, key)
	return m.allowed[key], nil
}

// HoldsScope re-parses the caller's entitlements, as the real one does.
func (m *checkAuthChecker) HoldsScope(ctx context.Context, scope string) bool {
	return m.HoldsScopeParsed(m.GetParsedEntitlements(ctx), scope)
}

func (m *checkAuthChecker) HoldsScopeParsed(_ entitlements.ParsedEntitlements, scope string) bool {
	m.seen = append(m.seen, scope)
	return m.allowed[scope]
}

func (m *checkAuthChecker) HeldForDominance(context.Context) []string {
	m.heldCalls++
	return m.held
}
