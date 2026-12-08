package auth

import (
	"testing"

	"github.com/kdex-tech/dmapper"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The site table says which sites write the binding-key record and which
// read it (#312): the sites that resolve a user's key from IdP claims, and
// the password login, write; the claim-less sites read.
func TestBindingKeySites(t *testing.T) {
	var records, reads []string
	for _, s := range allSites {
		switch s.bindingKey {
		case bindingKeyRecords:
			records = append(records, s.name)
		case bindingKeyReads:
			reads = append(reads, s.name)
		}
	}
	assert.ElementsMatch(t, []string{SiteLocalLogin, SiteOIDCLogin, SiteAuthCode, SiteRefresh}, records)
	assert.ElementsMatch(t, []string{SiteTokenExchange, SiteHostPAT, SiteProxyPAT, SiteWhoami, SiteSessionGrantRefresh}, reads,
		"the live grant resolve of a host token reads the record when the token lacks the claim (#313)")
	assert.Equal(t, bindingKeyNone, bindingKeySites["no such site"])
}

// Build computes the mapped binding claims once (they are read on every
// claim-less request), and a later change to the mappings recomputes them.
func TestBuild_CachesMappedBindingClaims(t *testing.T) {
	cm, err := cache.NewCacheManager("", "build-mapped-binding-claims", nil)
	require.NoError(t, err)
	cfg := newRecordFixture(t, cm, []dmapper.MappingRule{{SourceExpression: `"x"`, TargetPropPath: "email"}}).cfg
	assert.True(t, cfg.mappedBindingClaimsCached, "Build caches them")
	assert.Equal(t, []string{"email"}, cfg.bindingClaimsMapped())

	cfg.setClaimMappings(nil)
	assert.False(t, cfg.mappedBindingClaimsCached, "a change to the mappings drops the cache")
	assert.Empty(t, cfg.bindingClaimsMapped())
}
