package apitoken

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The DRY leg's S6: the counter reads its pairs' expiry against the
// TokenManager's clock (the now seam), the same clock revoke() wrote them
// with, in every place: the count, the pruning on write, and the
// compaction's snapshot. A clock an hour ahead sees a pair that lives for
// the horizon (1 s here) plus its skew margin as expired everywhere.
func TestRevocationCounter_ReadsTheTokenManagersClock(t *testing.T) {
	ahead := func() time.Time { return time.Now().Add(time.Hour) }

	t.Run("revocationCount", func(t *testing.T) {
		tm := capBackends["memory"](t)
		tm.revocationHorizon = time.Second
		fillRevocations(t, tm, "alice", 1)
		tm.now = ahead
		requireCount(t, tm, "alice", 0)
	})

	t.Run("updateRevocationSet", func(t *testing.T) {
		tm := capBackends["memory"](t)
		tm.revocationHorizon = time.Second
		fillRevocations(t, tm, "alice", 1)
		tm.now = ahead
		require.NoError(t, tm.RevokeByMetadata(t.Context(), capAud, "alice", "later", 0))
		current, found, _, err := tm.revocationCache.Get(t.Context(), revocationCountKey("alice"))
		require.NoError(t, err)
		require.True(t, found)
		require.Len(t, decodeRevocationSet(current), 1, "the write pruned the pair its clock sees expired")
	})

	t.Run("compactRevocations", func(t *testing.T) {
		tm := capBackends["memory"](t)
		tm.revocationHorizon = time.Second
		fillRevocations(t, tm, "alice", 1)
		tm.now = ahead
		oc := &orderedCache{Cache: tm.revocationCache}
		tm.revocationCache = oc
		require.NoError(t, tm.compactRevocations(t.Context(), "alice", tm.clock()))
		require.Empty(t, oc.keys, "the snapshot held no live pair, so no entry was touched")
	})
}
