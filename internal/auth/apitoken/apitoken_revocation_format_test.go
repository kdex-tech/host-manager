package apitoken

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"
	"time"

	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Test-only cover of the T2c counter format (#261): a value that cannot be
// read decodes as an empty set, never a panic; and the displacement in a
// full set takes the oldest revoke-any pair, never a self pair, even when
// the self pair is the oldest of all.

func TestDecodeRevocationSet_UnreadableValuesAreEmpty(t *testing.T) {
	now := time.Now()
	valid := revocationSet{
		newRevocationPair(GenerateJTI(capAud, "alice", "a"), now, now.Add(time.Hour), true),
		newRevocationPair(GenerateJTI(capAud, "alice", "b"), now, now.Add(time.Hour), false),
	}.encode()
	// An unversioned value (no revocationSetVersion) is unreadable too: the
	// unversioned format was never released.
	unversioned := base64.RawStdEncoding.EncodeToString(make([]byte, 2*(sha256.Size+8+8)))

	for name, value := range map[string]string{
		"truncated":                valid[:len(valid)-3],
		"unversioned":              unversioned,
		"unversioned v2 payload":   valid[len(revocationSetVersion):],
		"garbage":                  "!!! not base64 at all \x00\xff",
		"garbage after the prefix": revocationSetVersion + "@@@@",
		"bare prefix":              revocationSetVersion,
		"empty":                    "",
	} {
		t.Run(name, func(t *testing.T) {
			var set revocationSet
			require.NotPanics(t, func() { set = decodeRevocationSet(value) })
			assert.Empty(t, set)
			assert.Zero(t, set.selfCount())
		})
	}
}

// On Valkey: a set full at revocationSetMax whose OLDEST pair is a self
// pair, the rest revoke-any. A new self-service revoke displaces the oldest
// revoke-any pair; the self pair survives, and the new one is counted.
func TestRevocationSet_DisplacementKeepsAnOlderSelfPair(t *testing.T) {
	ctx := t.Context()
	tm, _ := compactionStore(t)
	base := time.Now().Add(-time.Hour)
	exp := time.Now().Add(RevocationHorizon)

	oldestSelf := GenerateJTI(capAud, "alice", "oldest-self")
	set := revocationSet{newRevocationPair(oldestSelf, base, exp, true)}
	for i := 1; i < revocationSetMax; i++ {
		set = append(set, newRevocationPair(GenerateJTI(capAud, "alice", capAct(i)), base.Add(time.Duration(i)*time.Second), exp, false))
	}
	oldestAny := set[1].id
	require.NoError(t, tm.revocationCache.Set(ctx, revocationCountKey("alice"), set.encode(), cache.WithTTL(RevocationHorizon)))

	require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "alice", "mine", 0))

	current, found, _, err := tm.revocationCache.Get(ctx, revocationCountKey("alice"))
	require.NoError(t, err)
	require.True(t, found)
	after := decodeRevocationSet(current)
	require.Len(t, after, revocationSetMax)
	assert.Equal(t, 2, after.selfCount(), "the older self pair and the new one")

	ids := map[[32]byte]revocationPair{}
	for _, p := range after {
		ids[p.id] = p
	}
	kept, ok := ids[revocationID(oldestSelf)]
	require.True(t, ok, "the oldest pair, a self pair, survives the displacement")
	assert.True(t, kept.self)
	assert.NotContains(t, ids, oldestAny, "the oldest revoke-any pair is displaced")
	mine, ok := ids[revocationID(GenerateJTI(capAud, "alice", "mine"))]
	require.True(t, ok)
	assert.True(t, mine.self)
}
