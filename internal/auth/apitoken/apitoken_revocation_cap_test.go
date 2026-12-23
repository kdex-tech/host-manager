package apitoken

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// kdex-tech/host-manager#261 (c): a subject holds at most RevocationCap
// self-service per-key revocation entries. The count is kept in one counter
// key per subject: revocationSetVersion ("v2:"), then a set of (jti,
// revokedAt, expiry, self flag) the revoke paths maintain through the
// cache's atomic Update. Only self pairs count; revoke-any pairs are
// recorded for compaction.

const capAud = "https://host.example"

// capBackends builds a TokenManager on each revocation store backend, wired
// the way the controller wires it (RevocationCache).
var capBackends = map[string]func(t *testing.T) *TokenManager{
	"memory": func(t *testing.T) *TokenManager {
		cm, err := cache.NewCacheManager("", "host-a", nil)
		require.NoError(t, err)
		tm, err := NewTokenManager("test-issuer", GenerateDevmodeKeyPair(), RevocationCache(cm))
		require.NoError(t, err)
		return tm
	},
	"valkey": func(t *testing.T) *TokenManager {
		tm, _ := valkeyTokenManager(t)
		return tm
	},
}

func capAct(i int) string { return fmt.Sprintf("key-%d", i) }

// fillRevocations revokes n distinct keys of sub, self-service.
func fillRevocations(t *testing.T, tm *TokenManager, sub string, n int) {
	t.Helper()
	for i := range n {
		require.NoError(t, tm.RevokeByMetadata(t.Context(), capAud, sub, capAct(i), 0), "revocation %d", i+1)
	}
}

func requireCount(t *testing.T, tm *TokenManager, sub string, want int) {
	t.Helper()
	got, err := tm.revocationCount(t.Context(), sub)
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestRevocationCap_SelfServiceMetadataRevoke(t *testing.T) {
	for name, newTM := range capBackends {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			tm := newTM(t)
			fillRevocations(t, tm, "alice", RevocationCap)
			requireCount(t, tm, "alice", RevocationCap)

			over := capAct(RevocationCap)
			err := tm.RevokeByMetadata(ctx, capAud, "alice", over, 0)
			require.ErrorIs(t, err, ErrRevocationLimit, "the 257th distinct key is refused")
			_, found, _, err := tm.revocationCache.Get(ctx, GenerateJTI(capAud, "alice", over))
			require.NoError(t, err)
			assert.False(t, found, "a refused revoke writes no entry")

			require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "alice", capAct(0), 0),
				"a repeat of a key already in the set is never refused")
			requireCount(t, tm, "alice", RevocationCap)
			require.ErrorIs(t, tm.RevokeByMetadata(ctx, capAud, "alice", over, 0), ErrRevocationLimit,
				"the repeat was not double-counted, nor did it free a slot")

			require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "bob", over, 0), "the cap is per subject")
		})
	}
}

func TestRevocationCap_TokenFormCounts(t *testing.T) {
	for name, newTM := range capBackends {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			tm := newTM(t)
			// Minted first: a subject at the cap can mint no more.
			last, err := tm.MintStatelessKey(capAud, "alice", "User", "last", "", time.Hour)
			require.NoError(t, err)
			over, err := tm.MintStatelessKey(capAud, "alice", "User", "over", "", time.Hour)
			require.NoError(t, err)
			fillRevocations(t, tm, "alice", RevocationCap-1)

			require.NoError(t, tm.RevokeToken(ctx, last), "the 256th revocation succeeds")
			requireCount(t, tm, "alice", RevocationCap)

			require.ErrorIs(t, tm.RevokeToken(ctx, over), ErrRevocationLimit)
			_, err = tm.ValidateToken(ctx, over, capAud)
			assert.NoError(t, err, "the refused token is not revoked")

			require.NoError(t, tm.RevokeToken(ctx, last), "a repeat token revoke is never refused")
			requireCount(t, tm, "alice", RevocationCap)
		})
	}
}

// revoke-any acts on another subject's keys: it is recorded in the TARGET's
// set, so revoke-all compaction covers it, but never refused at the cap and
// never counted toward it (only self-service revocations are).
func TestRevocationCap_RevokeAnyIsRecordedButNotCapped(t *testing.T) {
	for name, newTM := range capBackends {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			tm := newTM(t)
			token, err := tm.MintStatelessKey(capAud, "alice", "User", "by-token", "", time.Hour)
			require.NoError(t, err)
			fillRevocations(t, tm, "alice", RevocationCap)

			require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "alice", "by-metadata", 0, RevokeAny()))
			requireCount(t, tm, "alice", RevocationCap)
			requireSetLen(t, tm, "alice", RevocationCap+1)

			require.NoError(t, tm.RevokeToken(ctx, token, RevokeAny()))
			requireCount(t, tm, "alice", RevocationCap)
			requireSetLen(t, tm, "alice", RevocationCap+2)
			_, err = tm.ValidateToken(ctx, token, capAud)
			assert.Error(t, err, "the revoke-any token revoke took effect")
		})
	}
}

// Pairs whose revocation has expired are pruned on the next write.
// recordRevocation raises every ttl to RevocationTTL(), so the test lowers the
// horizon through the revocationHorizon seam. A per-key revocation lives for
// the horizon plus its skew margin (#250).
func TestRevocationCap_ExpiredPairsArePruned(t *testing.T) {
	for name, newTM := range capBackends {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			tm := newTM(t)
			tm.revocationHorizon = time.Second
			fillRevocations(t, tm, "alice", RevocationCap)
			require.ErrorIs(t, tm.RevokeByMetadata(ctx, capAud, "alice", "over", 0), ErrRevocationLimit)

			time.Sleep(tm.revocationHorizon + revocationSkewMargin + 100*time.Millisecond)
			require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "alice", "over", 0))
			requireCount(t, tm, "alice", 1)
		})
	}
}

// The counter key is revcount:<sha256(sub)> in the revocation class, and its
// ttl is the latest expiry in its set.
func TestRevocationCount_KeyAndTTL(t *testing.T) {
	ctx := context.Background()
	s := miniredis.RunT(t)
	cm, err := cache.NewCacheManager(s.Addr(), "host-a", nil)
	require.NoError(t, err)
	tm, err := NewTokenManager("test-issuer", GenerateDevmodeKeyPair(), RevocationCache(cm))
	require.NoError(t, err)

	hash := sha256.Sum256([]byte("alice"))
	key := "{host-a:" + RevocationClass + ":" + cache.SurvivingGeneration + "}:revcount:" + hex.EncodeToString(hash[:])

	require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "alice", "long", 2*RevocationHorizon))
	require.Contains(t, s.Keys(), key)
	assert.Greater(t, s.TTL(key), 2*RevocationHorizon-time.Minute)

	require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "alice", "short", 0))
	assert.Greater(t, s.TTL(key), 2*RevocationHorizon-time.Minute,
		"a shorter revocation does not shorten the counter below the latest expiry")
}

// revocationSetBytesAt256 and revocationSetBytesAtMax are the encoded sizes
// of a set at RevocationCap and at revocationSetMax (4 x the cap): the
// 3-byte version prefix "v2:", then 49 bytes per pair (jti, revokedAt,
// expiry, the self flag), base64. Valkey rewrites the whole value on every
// revoke, so a change to the encoding must be deliberate.
const (
	revocationSetBytesAt256 = 16729
	revocationSetBytesAtMax = 66905
)

func TestRevocationSet_EncodedSize(t *testing.T) {
	for n, want := range map[int]int{RevocationCap: revocationSetBytesAt256, revocationSetMax: revocationSetBytesAtMax} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			now := time.Now()
			set := make(revocationSet, 0, n)
			for i := range n {
				// Every other pair self-service, so the flag round-trips both ways.
				set = append(set, newRevocationPair(GenerateJTI(capAud, "alice", capAct(i)), now, now.Add(RevocationHorizon), i%2 == 0))
			}
			encoded := set.encode()
			assert.Len(t, encoded, want)
			assert.Equal(t, set, decodeRevocationSet(encoded))
		})
	}
}

// revoke-any is not capped, but the set is bounded: past revocationSetMax a
// revoke-any is still recorded as a revocation, only not counted.
func TestRevocationSet_IsBounded(t *testing.T) {
	ctx := t.Context()
	tm := capBackends["memory"](t)
	for i := range revocationSetMax + 1 {
		require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "alice", capAct(i), 0, RevokeAny()))
	}
	requireSetLen(t, tm, "alice", revocationSetMax)
	requireCount(t, tm, "alice", 0)
	_, found, _, err := tm.revocationCache.Get(ctx, GenerateJTI(capAud, "alice", capAct(revocationSetMax)))
	require.NoError(t, err)
	assert.True(t, found, "the uncounted revoke-any still revokes")
}

// Every mint refuses a subject AT the cap, so a client whose mint fails
// after it succeeded can always revoke the key it got (eum's cleanup): a
// mint succeeds at 255, and the cleanup revoke is the 256th.
func TestMint_RefusesASubjectAtItsRevocationCap(t *testing.T) {
	for name, newTM := range capBackends {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			tm := newTM(t)
			fillRevocations(t, tm, "alice", RevocationCap-1)

			_, err := tm.MintStatelessKey(capAud, "alice", "User", "cleanup", "", time.Hour)
			require.NoError(t, err, "a mint below the cap succeeds")
			require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "alice", "cleanup", 0), "its cleanup revoke fits")

			_, err = tm.MintStatelessKey(capAud, "alice", "User", "next", "", time.Hour)
			require.ErrorIs(t, err, ErrRevocationLimit)
			_, _, err = tm.MintStatelessKeyExpiring(ctx, capAud, "alice", "User", "next", "", time.Hour)
			require.ErrorIs(t, err, ErrRevocationLimit)
			_, err = tm.MintClientKey(ctx, capAud, "alice", "User", "mcp", "", "client", time.Hour)
			require.ErrorIs(t, err, ErrRevocationLimit, "the resource-PAT mint takes the cap too")

			_, err = tm.MintStatelessKey(capAud, "bob", "User", "next", "", time.Hour)
			require.NoError(t, err, "the cap is per subject")
		})
	}
}

// A mint whose revocation count cannot be read fails rather than mints.
func TestMint_FailsWhenTheRevocationCountCannotBeRead(t *testing.T) {
	tm := capBackends["memory"](t)
	tm.revocationCache = failingGetCache{tm.revocationCache}

	_, err := tm.MintStatelessKey(capAud, "alice", "User", "laptop", "", time.Hour)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrRevocationLimit)
}

type failingGetCache struct{ cache.Cache }

func (failingGetCache) Get(context.Context, string) (string, bool, bool, error) {
	return "", false, false, errors.New("store unavailable")
}

// orderedCache records the keys Update writes, in order.
type orderedCache struct {
	cache.Cache
	mu   sync.Mutex
	keys []string
}

func (c *orderedCache) Update(ctx context.Context, key string, fn cache.UpdateFunc, opts ...cache.SetOption) (bool, error) {
	c.mu.Lock()
	c.keys = append(c.keys, key)
	c.mu.Unlock()
	return c.Cache.Update(ctx, key, fn, opts...)
}

// The counter is written BEFORE the entry, so a crash between the two
// overcounts by one rather than leaving an entry nobody counted.
func TestRevocationCap_CounterIsWrittenBeforeTheEntry(t *testing.T) {
	tm := capBackends["memory"](t)
	oc := &orderedCache{Cache: tm.revocationCache}
	tm.revocationCache = oc

	require.NoError(t, tm.RevokeByMetadata(t.Context(), capAud, "alice", "laptop", 0))

	require.Len(t, oc.keys, 2)
	assert.Equal(t, revocationCountKey("alice"), oc.keys[0])
	assert.Equal(t, GenerateJTI(capAud, "alice", "laptop"), oc.keys[1])
}
