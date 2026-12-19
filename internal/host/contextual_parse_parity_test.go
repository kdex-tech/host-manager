package host

import (
	"errors"
	"math/rand/v2"
	"strings"
	"testing"

	entitlements "github.com/kdex-tech/entitlements/go"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// The entitlements library exposes no parse accessor (entitlements#11), so
// host-manager mirrors its parse in several places:
//   - binding.go: parseShape (its chain, immediate ctxResource and leaf) /
//     contextualParts / contextName (the LAST-'@' split),
//     contextualPlaceholders, placeholderKey, mixedFormPlaceholders;
//   - check.go: hasWildcardContextOrName and isWildcardName;
//   - entitlement_catalog.go: declaredEntitlements (leaf pairs and immediate
//     context resources) and the held index, both through parseShape;
//   - mint_token.go: hasDestructiveVerb's last-segment verb.
//
// This test pins every mirror to the library's observable behaviour, so a
// library bump that changes the grammar turns red here instead of silently
// skewing the binder (widen or narrow) or the catalog (mis-offer). The oracles
// are public library calls only:
//   - contextual or not: ValidateRequirement, where a 4+ segment string is
//     contextual exactly when the reason is not too_many_segments;
//   - resource, name, verb and each context link: Dominates, with one part
//     widened to a wildcard (must dominate) or perturbed (must not);
//   - placeholder keys: BindRequirements, which fails with
//     ErrUnboundPlaceholder exactly when a key it needs is missing;
//   - wildcards: strict BindRequirements, ErrWildcardRequirement.
//
// When entitlements#11 lands, delete the mirrors and this test with them.

// parityCorpus is the quad reviewers' table plus a seeded random sweep over
// the grammar's own alphabet.
func parityCorpus() []string {
	corpus := []string{
		"files:alice@example.com:read", "a@b:c:d", "x:y@z", "a:b@c@d:n:v",
		"t:@v:n:read", "t:x@:n:v", "a:b:c:d", "opaque", "", ":", "::", ":::", "::::",
		"a::c:d", "a:b@c@d:e:f:read", "a:b@c:d@e:n:v", "a:b@c:n:v@", "a:@b:n:v",
		"a:b@:n:v", "a:b@c@:n:v", "a:b@c:n:v:w", "users:alice@x.com@docs:d1:read",
		"users:alice@x.com@tags:n:read", "users:*@tags:*:read", "users:alice@x.com@tags:*:read",
		"vector_stores:a@@tags:n:read", "vector_stores:@@tags:n:read",
		"a:{x}@{y}@b:z:read", "{x}@{y}@b", "a:{}@b:c:d", "a:b@c:{x}:{y}",
		"vector_stores:{vs}@tags:{tag}:read", "vector_stores:*@tags:*:all",
		"tenants:t1@vector_stores:vs_x@tags:a:read", "vector_stores:*@tags::read",
		"tags:*:read", "tags::read", "tags:read", "files:{name}:read", "files:{}:read",
		"a:{x}@b:{x}:read", "a:{x:y}@b:c:d", "a:*@b:c:d", "a:@b:*:d", "*:*:*", "*:*@*:*:*",
		"{a}:{b}:{c}", "{a}:{b}@{c}:{d}:{e}", "a:b@c:d", "@:@:@:@", "a@:b@:c:d",
	}
	r := rand.New(rand.NewPCG(277, 11))
	const alphabet = "a:@{}*"
	for range 10000 {
		b := make([]byte, r.IntN(17))
		for i := range b {
			b[i] = alphabet[r.IntN(len(alphabet))]
		}
		corpus = append(corpus, string(b))
	}
	return corpus
}

// A ?context= whose ctxName carries an '@' (users:alice@x.com) builds the
// candidate users:alice@x.com@tags:<name>:<verb>. The library and the host's
// parseShape both read it as ONE context, users / alice@x.com, leaf
// tags:<name>:<verb>, because a context name is split at its LAST '@' and a
// resource never contains '@'. So the names route may accept such a context
// (#314 fix round 2, A1): the exactly-one-':' rule alone refuses chains.
func TestContextNameWithAt_AgreesWithLibrary(t *testing.T) {
	for _, ctxName := range []string{"alice@x.com", "a@", "@", "@b", "a@b@c"} {
		require.True(t, entitlements.IsCanonicalResourceName(ctxName), ctxName)
		cand := "users:" + ctxName + "@tags:n:read"
		require.NoError(t, entitlements.ValidateEntitlement(cand), cand)
		require.True(t, libContextual(cand), cand)

		sh := parseShape(cand)
		assert.Equal(t, entitlementShape{kind: shapeContextual, chain: "users:" + ctxName, ctxResource: "users",
			resource: "tags", name: "n", verb: "read"}, sh, cand)

		covers := func(held string) bool {
			_, ok := entitlements.VerifyAttenuation([]string{held}, []string{cand})
			assert.Equal(t, ok, entitlements.Dominates(held, cand), "VerifyAttenuation agrees with Dominates for %q", held)
			return ok
		}
		assert.True(t, covers("users:"+ctxName+"@tags:*:read"), "the same context, any tag")
		assert.True(t, covers("users:"+ctxName+"@tags:n:all"), "the same context, verb all")
		assert.True(t, covers("users:*@tags:*:read"), "any user")
		assert.True(t, covers("tags:*:read"), "a context-less grant covers every context")
		assert.False(t, covers("users:"+ctxName+"Z@tags:*:read"), "another user")
		assert.False(t, covers("users:x.com@tags:*:read"), "a suffix of the name is another user")
		assert.False(t, covers("tenants:*@users:"+ctxName+"@tags:*:read"), "a longer held chain never covers one link")
		assert.False(t, covers("users:"+ctxName+"@tags:*:update"), "another verb")
	}
}

// libContextual is the library's own verdict: a 4+ segment string is
// contextual exactly when it is not rejected as too_many_segments.
func libContextual(s string) bool {
	if strings.Count(s, ":") < 3 {
		return false
	}
	var ie *entitlements.InvalidEntitlementError
	err := entitlements.ValidateRequirement(s)
	return !errors.As(err, &ie) || ie.Reason != entitlements.InvalidEntitlementTooManySegments
}

func TestContextualParse_AgreesWithLibrary(t *testing.T) {
	// The gate's checker (auth.NewEntitlementsCheckerFor), so the library's
	// verdict here is the one the gate reaches.
	plain := auth.NewEntitlementsCheckerFor(nil)
	strict := auth.NewEntitlementsCheckerFor(nil).WithStrictRequirements(true)
	bind := func(ec *entitlements.EntitlementsChecker, s string, b entitlements.Binding) error {
		_, err := ec.BindRequirements(ec.ParseRequirements(entitlements.Requirements{{"bearer": {s}}}), b)
		return err
	}
	// keysAgree: binding exactly keys never reports an unbound placeholder,
	// and dropping any one key does, so the mirror's key set is exact.
	keysAgree := func(t *testing.T, s string, keys []string) {
		t.Helper()
		all := entitlements.Binding{}
		for _, k := range keys {
			all[k] = "v"
		}
		assert.False(t, errors.Is(bind(plain, s, all), entitlements.ErrUnboundPlaceholder), "%q: keys %v are enough", s, keys)
		for _, k := range keys {
			less := entitlements.Binding{}
			for _, o := range keys {
				if o != k {
					less[o] = "v"
				}
			}
			assert.ErrorIs(t, bind(plain, s, less), entitlements.ErrUnboundPlaceholder, "%q: key %q is needed", s, k)
		}
	}
	dominates := func(t *testing.T, held, s string, want bool) {
		t.Helper()
		assert.Equal(t, want, entitlements.Dominates(held, s), "Dominates(%q, %q)", held, s)
	}

	var contextual, plain3, plain2, opaque int
	for _, s := range parityCorpus() {
		sh := parseShape(s)
		parts := strings.Split(s, ":")

		// Contextual or not, by every host mirror.
		isCtx := libContextual(s)
		_, ctxOK := contextualParts(s)
		require.Equal(t, isCtx, sh.kind == shapeContextual, "parseShape(%q) contextual", s)
		require.Equal(t, isCtx, ctxOK, "contextualParts(%q)", s)

		switch {
		case !strings.Contains(s, ":") || (len(parts) > 3 && !isCtx):
			opaque++
			require.Equal(t, shapeOpaque, sh.kind, "%q is opaque to the library", s)
			assert.Nil(t, contextualPlaceholders([]kdexv1alpha1.SecurityRequirement{{"bearer": {s}}}), "%q", s)
			assert.NoError(t, bind(plain, s, nil), "%q: an opaque string binds nothing", s)
			continue
		case len(parts) == 2:
			plain2++
			require.Equal(t, shapePlain, sh.kind, "%q", s)
			assert.Equal(t, sh.resource+":"+sh.verb, s, "%q rebuilds", s)
			assert.Empty(t, sh.name, "%q: a 2-segment name is the wildcard", s)
			keysAgree(t, s, nil)
		case len(parts) == 3:
			plain3++
			require.Equal(t, shapePlain, sh.kind, "%q", s)
			assert.Equal(t, sh.resource+":"+sh.name+":"+sh.verb, s, "%q rebuilds", s)
			var keys []string
			if k := placeholderKey(sh.name); k != "" {
				keys = []string{k}
			}
			keysAgree(t, s, keys)
			// check.go's 3-segment wildcard test.
			assert.Equal(t, isWildcardName(sh.name), errors.Is(bind(strict, s, nil), entitlements.ErrWildcardRequirement), "%q wildcard", s)
		default:
			contextual++
			require.Equal(t, shapeContextual, sh.kind, "%q", s)
			assert.Equal(t, sh.chain+"@"+sh.resource+":"+sh.name+":"+sh.verb, s, "%q rebuilds", s)

			// The immediate context resource is the LAST link's: the chain
			// ends with it and its name, and a one-link wildcard held on it
			// covers s (a held link must be a link of the requested chain).
			ctxParts, _ := contextualParts(s)
			lastLink := sh.ctxResource + ":" + contextName(ctxParts[len(ctxParts)-3])
			assert.True(t, sh.chain == lastLink || strings.HasSuffix(sh.chain, "@"+lastLink), "%q: ctxResource %q is the last link's", s, sh.ctxResource)
			leaf := "@" + sh.resource + ":*:" + sh.verb
			dominates(t, sh.ctxResource+":*"+leaf, s, true)
			dominates(t, sh.ctxResource+"Z:*"+leaf, s, false)

			// Each context link: widening its name to "*" still dominates,
			// perturbing it does not, so the LAST-'@' split is the library's.
			middles := ctxParts[1 : len(ctxParts)-2]
			for i := range middles {
				with := func(n string) string {
					p := append([]string(nil), ctxParts...)
					seg := p[1+i]
					p[1+i] = n + seg[len(contextName(seg)):]
					return strings.Join(p, ":")
				}
				dominates(t, with("*"), s, true)
				dominates(t, with(contextName(middles[i])+"Z"), s, false)
			}

			// The keys: every {key} context name and the {key} leaf name.
			var keys []string
			for k := range contextualPlaceholders([]kdexv1alpha1.SecurityRequirement{{"bearer": {s}}}) {
				keys = append(keys, k)
			}
			keysAgree(t, s, keys)

			// check.go's wildcard test.
			assert.Equal(t, errors.Is(bind(strict, s, nil), entitlements.ErrWildcardRequirement),
				hasWildcardContextOrName(s), "hasWildcardContextOrName(%q)", s)
		}

		// Resource, name and verb of any structured string.
		prefix := ""
		if sh.kind == shapeContextual {
			prefix = sh.chain + "@"
		}
		dominates(t, prefix+sh.resource+":*:"+sh.verb, s, true)
		dominates(t, prefix+sh.resource+"Z:*:"+sh.verb, s, false)
		dominates(t, prefix+sh.resource+":*:"+sh.verb+"Z", s, false)
		dominates(t, prefix+sh.resource+":"+sh.name+"Z:"+sh.verb, s, false)

		// mint_token's verb is the last segment, which is the library's verb
		// for every structured string. It is NOT routed through parseShape:
		// for an opaque scope it reads the whole string as the verb (so a
		// scope literally named "delete" forces the destructive path), and
		// parseShape has no verb there.
		assert.True(t, hasDestructiveVerb([]string{s}, []string{sh.verb}), "%q: mint reads verb %q", s, sh.verb)
	}
	t.Logf("corpus: %d contextual, %d 3-segment, %d 2-segment, %d opaque", contextual, plain3, plain2, opaque)
	assert.Positive(t, contextual)
	assert.Positive(t, plain3)
	assert.Positive(t, plain2)
	assert.Positive(t, opaque)
}
