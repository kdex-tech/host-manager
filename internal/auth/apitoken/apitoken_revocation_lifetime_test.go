package apitoken

import (
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A revocation lasts at most 100 years, whatever lifetime a caller asks for
// (a ttl override) or a revoked token carries (its exp). Past ~235 years the
// counter pair's UnixNano expiry wraps negative: the pair is pruned at once
// and the revocation never counts against RevocationCap (the quad's
// integrity S1, #261).

const hundredYears = 100 * 365 * 24 * time.Hour

// farFutureTTL is ~285 years: a valid Go duration whose expiry is past the
// year 2262, where time.Time.UnixNano is undefined.
const farFutureTTL = 2500000 * time.Hour

func TestRevocationLifetime_OversizedTTLStillCounts(t *testing.T) {
	for name, newTM := range capBackends {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			tm := newTM(t)

			require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "alice", "huge-1", farFutureTTL))
			requireCount(t, tm, "alice", 1)
			require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "alice", "huge-2", farFutureTTL))
			requireCount(t, tm, "alice", 2)
			requireSetLen(t, tm, "alice", 2)
			requireClampedPairs(t, tm, "alice")
		})
	}
}

func TestRevocationLifetime_FarFutureTokenStillCounts(t *testing.T) {
	for name, newTM := range capBackends {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			tm := newTM(t) // no maxTTL, so the mint takes the far-future ttl
			first, err := tm.MintStatelessKey(capAud, "alice", "User", "far-1", "", farFutureTTL)
			require.NoError(t, err)
			second, err := tm.MintStatelessKey(capAud, "alice", "User", "far-2", "", farFutureTTL)
			require.NoError(t, err)

			require.NoError(t, tm.RevokeToken(ctx, first))
			requireCount(t, tm, "alice", 1)
			require.NoError(t, tm.RevokeToken(ctx, second))
			requireCount(t, tm, "alice", 2)
			requireClampedPairs(t, tm, "alice")
		})
	}
}

// requireClampedPairs checks every pair of sub's set expires within 100
// years (plus the skew margin) of now.
func requireClampedPairs(t *testing.T, tm *TokenManager, sub string) {
	t.Helper()
	current, found, _, err := tm.revocationCache.Get(t.Context(), revocationCountKey(sub))
	require.NoError(t, err)
	require.True(t, found)
	limit := time.Now().Add(hundredYears + revocationSkewMargin + time.Minute).UnixNano()
	for _, p := range decodeRevocationSet(current) {
		assert.Greater(t, p.exp, time.Now().UnixNano(), "the pair is live")
		assert.LessOrEqual(t, p.exp, limit, "the pair expires within 100 years")
	}
}

// The store entries take the clamp too: the per-key entry, the counter and
// the subject-wide key never outlive 100 years (plus the margin).
func TestRevocationLifetime_StoreTTLsAreClamped(t *testing.T) {
	ctx := t.Context()
	s := miniredis.RunT(t)
	cm, err := cache.NewCacheManager(s.Addr(), "host-a", nil)
	require.NoError(t, err)
	tm, err := NewTokenManager("test-issuer", GenerateDevmodeKeyPair(), RevocationCache(cm))
	require.NoError(t, err)

	require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "alice", "huge", farFutureTTL))
	require.NoError(t, tm.RevokeSubject(ctx, "bob", farFutureTTL))
	tm.WaitForCompactions()

	keys := s.Keys()
	require.NotEmpty(t, keys)
	for _, key := range keys {
		ttl := s.TTL(key)
		assert.Greater(t, ttl, time.Duration(0), "%s has a ttl", key)
		assert.LessOrEqual(t, ttl, hundredYears+revocationSkewMargin+time.Second, "%s lasts at most 100 years", key)
	}
}

// A maxTTL past 100 years does not lift the clamp either.
func TestRevocationLifetime_RevocationTTLIsClamped(t *testing.T) {
	tm := capBackends["memory"](t)
	tm.WithMaxTTL(farFutureTTL)
	assert.Equal(t, hundredYears, tm.RevocationTTL())
}
