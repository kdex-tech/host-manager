package auth

import (
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
)

// The quad's security F1, a #235 regression: an authority-bearing claim
// (ProvisionedByClaim, which decides whether a client may mint for a
// subject, #237) is honoured only from the first http lookup in the chain,
// the one that vouches for passwords. A later lookup cannot set it, even
// when the first omits it: absence there is authoritative, or a stale or
// foreign lookup that still answers provisioned_by=<client> would keep a
// claimed account mintable by that client.

func authorityResolvers(rp *scopeProvider) map[string]func(string) (jwt.MapClaims, error) {
	return map[string]func(string) (jwt.MapClaims, error){
		"ResolveClaims":          func(s string) (jwt.MapClaims, error) { return rp.ResolveClaims(s), nil },
		"ResolveClaimsWithError": rp.ResolveClaimsWithError,
	}
}

func TestResolveClaims_ALaterLookupCannotSetProvisionedBy(t *testing.T) {
	rp := &scopeProvider{lookups: []Lookup{
		resolvingHTTPLookup(t, "lookup-a", `{"team": "a"}`),
		resolvingHTTPLookup(t, "lookup-b", `{"provisioned_by": "client-x", "only_b": "y"}`),
	}}
	for name, resolve := range authorityResolvers(rp) {
		claims, err := resolve("alice")
		assert.NoError(t, err, name)
		assert.NotContains(t, claims, "provisioned_by", "%s: the later lookup set provisioned_by", name)
		assert.Equal(t, "y", claims["only_b"], "%s: its other claims still merge", name)
	}
}

func TestResolveClaims_TheFirstHTTPLookupSetsProvisionedBy(t *testing.T) {
	rp := &scopeProvider{lookups: []Lookup{
		resolvingHTTPLookup(t, "lookup-a", `{"provisioned_by": "client-a"}`),
		resolvingHTTPLookup(t, "lookup-b", `{"provisioned_by": "client-b"}`),
	}}
	for name, resolve := range authorityResolvers(rp) {
		claims, err := resolve("alice")
		assert.NoError(t, err, name)
		assert.Equal(t, "client-a", claims["provisioned_by"], name)
	}
}

// The chain is [ldap?, subject Secrets, http lookups...]: the first http
// lookup is the authority even when another lookup answers before it.
func TestResolveClaims_OnlyTheFirstHTTPLookupIsTheAuthority(t *testing.T) {
	rp := &scopeProvider{lookups: []Lookup{
		resolvingLookup{claims: jwt.MapClaims{"provisioned_by": "client-ldap", "dept": "d"}},
		resolvingHTTPLookup(t, "lookup-a", `{"team": "a"}`),
	}}
	for name, resolve := range authorityResolvers(rp) {
		claims, err := resolve("alice")
		assert.NoError(t, err, name)
		assert.NotContains(t, claims, "provisioned_by", "%s: a non-http lookup set provisioned_by", name)
		assert.Equal(t, "d", claims["dept"], name)
	}
}

// resolvingLookup is a non-http lookup whose resolve answers claims.
type resolvingLookup struct{ claims jwt.MapClaims }

func (resolvingLookup) FindInternal(string, string) (bool, jwt.MapClaims, error) {
	return false, nil, nil
}
func (l resolvingLookup) ResolveClaims(string) (jwt.MapClaims, error) { return l.claims, nil }
func (resolvingLookup) Type() string                                  { return "ldap" }
