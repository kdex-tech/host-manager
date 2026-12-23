package apitoken

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"testing"
	"time"

	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// kdex-tech/host-manager#261, the T2c ruling: only self-service revocations
// count toward a subject's RevocationCap. A revoke-any (RevokeAny) is still
// recorded in the subject's set, so a revoke-all compacts it and
// revocationSetMax bounds it, but it never counts toward the cap, so an
// admin's revocations cannot lock the subject out of minting or revoking.

// fillRevocationsAny revokes n distinct keys of sub, revoke-any, starting at
// key-<from>.
func fillRevocationsAny(t *testing.T, tm *TokenManager, sub string, from, n int) {
	t.Helper()
	for i := from; i < from+n; i++ {
		require.NoError(t, tm.RevokeByMetadata(t.Context(), capAud, sub, capAct(i), 0, RevokeAny()), "revocation %d", i+1)
	}
}

// requireSetLen checks how many live pairs sub's set holds, self and any.
func requireSetLen(t *testing.T, tm *TokenManager, sub string, want int) {
	t.Helper()
	current, found, _, err := tm.revocationCache.Get(t.Context(), revocationCountKey(sub))
	require.NoError(t, err)
	require.True(t, found, "the subject has a set")
	require.Len(t, decodeRevocationSet(current).live(time.Now().UnixNano()), want)
}

// An admin revokes 300 of S's keys: S can still mint and still self-revoke.
func TestRevocationCap_RevokeAnyDoesNotCount(t *testing.T) {
	for name, newTM := range capBackends {
		t.Run(name, func(t *testing.T) {
			tm := newTM(t)
			fillRevocationsAny(t, tm, "alice", 0, 300)
			requireSetLen(t, tm, "alice", 300)
			requireCount(t, tm, "alice", 0)

			_, err := tm.MintStatelessKey(capAud, "alice", "User", "fresh", "", time.Hour)
			require.NoError(t, err, "revoke-any entries do not count toward the mint refusal")
			require.NoError(t, tm.RevokeByMetadata(t.Context(), capAud, "alice", "fresh", 0),
				"nor toward the self-service revoke cap")
			requireCount(t, tm, "alice", 1)
			requireSetLen(t, tm, "alice", 301)
		})
	}
}

// S self-revokes 256 keys: the mint and the 257th self-revoke are refused.
func TestRevocationCap_SelfServiceRevocationsCount(t *testing.T) {
	for name, newTM := range capBackends {
		t.Run(name, func(t *testing.T) {
			tm := newTM(t)
			fillRevocations(t, tm, "alice", RevocationCap)

			_, err := tm.MintStatelessKey(capAud, "alice", "User", "next", "", time.Hour)
			require.ErrorIs(t, err, ErrRevocationLimit)
			require.ErrorIs(t, tm.RevokeByMetadata(t.Context(), capAud, "alice", capAct(RevocationCap), 0), ErrRevocationLimit)
		})
	}
}

// 200 revoke-any and 56 self-service entries: 256 in the set, 56 counted.
func TestRevocationCap_MixedSetCountsOnlySelf(t *testing.T) {
	for name, newTM := range capBackends {
		t.Run(name, func(t *testing.T) {
			tm := newTM(t)
			fillRevocationsAny(t, tm, "alice", 0, 200)
			for i := 200; i < 256; i++ {
				require.NoError(t, tm.RevokeByMetadata(t.Context(), capAud, "alice", capAct(i), 0))
			}
			requireSetLen(t, tm, "alice", RevocationCap)
			requireCount(t, tm, "alice", 56)

			_, err := tm.MintStatelessKey(capAud, "alice", "User", "next", "", time.Hour)
			require.NoError(t, err)
		})
	}
}

// The flag rule on a repeat: one key stays one entry. Self wins: a key first
// revoked revoke-any and then self-service counts, since the subject spent
// its quota on it. A later revoke-any of a self entry leaves it self.
func TestRevocationCap_RepeatSelfWins(t *testing.T) {
	for name, newTM := range capBackends {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			tm := newTM(t)
			require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "alice", "laptop", 0, RevokeAny()))
			require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "alice", "phone", 0, RevokeAny()))
			requireCount(t, tm, "alice", 0)

			require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "alice", "laptop", 0))
			requireSetLen(t, tm, "alice", 2)
			requireCount(t, tm, "alice", 1)

			require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "alice", "laptop", 0, RevokeAny()))
			requireSetLen(t, tm, "alice", 2)
			requireCount(t, tm, "alice", 1)
		})
	}
}

// At the cap, a self-service repeat of a key held as revoke-any is not
// refused (the key is already recorded, and a repeat never is), but it has
// no quota to spend, so the entry stays revoke-any and the count stays at
// the cap.
func TestRevocationCap_RepeatAtTheCapStaysAny(t *testing.T) {
	for name, newTM := range capBackends {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			tm := newTM(t)
			require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "alice", "by-admin", 0, RevokeAny()))
			fillRevocations(t, tm, "alice", RevocationCap)

			require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "alice", "by-admin", 0))
			requireCount(t, tm, "alice", RevocationCap)
			requireSetLen(t, tm, "alice", RevocationCap+1)
		})
	}
}

// A set full of revoke-any entries (revocationSetMax) still counts a
// self-service revoke within the cap: it takes the place of the oldest
// revoke-any pair, which stays a revocation but is no longer counted, as a
// revoke-any past the bound is not.
func TestRevocationCap_SelfServiceIsCountedInAFullSet(t *testing.T) {
	ctx := t.Context()
	tm := capBackends["memory"](t)
	fillRevocationsAny(t, tm, "alice", 0, revocationSetMax)

	require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "alice", "mine", 0))
	requireCount(t, tm, "alice", 1)
	requireSetLen(t, tm, "alice", revocationSetMax)
	assert.True(t, entryFound(t, tm, GenerateJTI(capAud, "alice", capAct(0))),
		"the displaced revoke-any pair's entry still revokes")
}

// encodeLegacyRevocationSet writes a counter value in 135aa1c's format:
// 48-byte pairs (jti, revokedAt, expiry), base64, with no flag and no
// version prefix.
func encodeLegacyRevocationSet(jtis []string, at, exp time.Time) string {
	buf := make([]byte, 0, len(jtis)*(sha256.Size+16))
	for _, jti := range jtis {
		id := revocationID(jti)
		buf = append(buf, id[:]...)
		buf = binary.BigEndian.AppendUint64(buf, uint64(at.UnixNano()))
		buf = binary.BigEndian.AppendUint64(buf, uint64(exp.UnixNano()))
	}
	return base64.RawStdEncoding.EncodeToString(buf)
}

// A counter written by 135aa1c (no flag) decodes as all revoke-any, so it
// never locks anyone out: a full legacy set refuses neither a mint nor a
// self-service revoke, and its pairs are kept.
func TestRevocationCap_LegacyCounterDecodesAsRevokeAny(t *testing.T) {
	for name, newTM := range capBackends {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			tm := newTM(t)
			now := time.Now()
			jtis := make([]string, RevocationCap)
			for i := range jtis {
				jtis[i] = GenerateJTI(capAud, "alice", capAct(i))
			}
			legacy := encodeLegacyRevocationSet(jtis, now, now.Add(RevocationHorizon))
			require.NoError(t, tm.revocationCache.Set(ctx, revocationCountKey("alice"), legacy, cache.WithTTL(RevocationHorizon)))
			requireSetLen(t, tm, "alice", RevocationCap)
			requireCount(t, tm, "alice", 0)

			_, err := tm.MintStatelessKey(capAud, "alice", "User", "fresh", "", time.Hour)
			require.NoError(t, err)
			require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "alice", "fresh", 0))
			requireCount(t, tm, "alice", 1)
			requireSetLen(t, tm, "alice", RevocationCap+1)
		})
	}
}
