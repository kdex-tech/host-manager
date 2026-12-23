package apitoken

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// kdex-tech/host-manager#261 (c): a revoke-all at T supersedes every per-key
// revocation of the subject stored at or before T, since revoked() reads the
// subject key with the same issuedNoLaterThan rule: a token issued at or
// before its per-key entry's time was issued at or before T. RevokeSubject
// therefore deletes those entries and drops them from the counter set.

// compactionStore is a TokenManager on Valkey (miniredis) with the server, so
// a test can move its clock: an entry compaction expires at once only goes
// once miniredis's clock moves.
func compactionStore(t *testing.T) (*TokenManager, *miniredis.Miniredis) {
	t.Helper()
	s := miniredis.RunT(t)
	cm, err := cache.NewCacheManager(s.Addr(), "host-a", nil)
	require.NoError(t, err)
	tm, err := NewTokenManager("test-issuer", GenerateDevmodeKeyPair(), RevocationCache(cm))
	require.NoError(t, err)
	return tm, s
}

// settle lets an entry compaction expired at once lapse on either backend.
func settle(s *miniredis.Miniredis) {
	time.Sleep(5 * time.Millisecond)
	if s != nil {
		s.FastForward(time.Second)
	}
}

func entryFound(t *testing.T, tm *TokenManager, jti string) bool {
	t.Helper()
	_, found, _, err := tm.revocationCache.Get(t.Context(), jti)
	require.NoError(t, err)
	return found
}

// compactionBackends is capBackends with the miniredis server exposed.
var compactionBackends = map[string]func(t *testing.T) (*TokenManager, *miniredis.Miniredis){
	"memory": func(t *testing.T) (*TokenManager, *miniredis.Miniredis) { return capBackends["memory"](t), nil },
	"valkey": compactionStore,
}

func TestRevokeSubject_CompactsTheEntriesItSupersedes(t *testing.T) {
	for name, newStore := range compactionBackends {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			tm, s := newStore(t)
			token, err := tm.MintStatelessKey(capAud, "alice", "User", capAct(0), "", time.Hour)
			require.NoError(t, err)
			fillRevocations(t, tm, "alice", RevocationCap)
			require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "bob", "laptop", 0))

			// The revoke-all comes after every per-key entry's skew margin
			// (#250), so it supersedes them all; the clock stays there.
			tm.now = func() time.Time { return time.Now().Add(revocationSkewMargin + time.Second) }
			require.NoError(t, tm.RevokeSubject(ctx, "alice", 0))
			tm.WaitForCompactions()
			settle(s)

			requireCount(t, tm, "alice", 0)
			for i := range RevocationCap {
				assert.False(t, entryFound(t, tm, GenerateJTI(capAud, "alice", capAct(i))), "entry %d is compacted", i)
			}
			_, err = tm.ValidateToken(ctx, token, capAud)
			assert.Error(t, err, "a token whose per-key entry was compacted is still revoked, by the subject key")

			time.Sleep(time.Millisecond)
			fresh, err := tm.MintStatelessKey(capAud, "alice", "User", capAct(0), "", time.Hour)
			require.NoError(t, err, "the subject can mint again")
			_, err = tm.ValidateToken(ctx, fresh, capAud)
			assert.NoError(t, err)
			require.NoError(t, tm.RevokeByMetadata(ctx, capAud, "alice", "after", 0))
			requireCount(t, tm, "alice", 1)

			assert.True(t, entryFound(t, tm, GenerateJTI(capAud, "bob", "laptop")), "another subject's entries are untouched")
			requireCount(t, tm, "bob", 1)
		})
	}
}

// seedRevocation writes a per-key revocation of key with value stored, and
// counts it at `at`, as a revoke on a later release (T2c's margin) or an
// older one might have.
func seedRevocation(t *testing.T, tm *TokenManager, sub, act, stored string, at time.Time) string {
	t.Helper()
	jti := GenerateJTI(capAud, sub, act)
	exp := time.Now().Add(RevocationHorizon)
	require.NoError(t, tm.countRevocation(t.Context(), sub, jti, at, exp, revokeOptions{}))
	require.NoError(t, tm.revocationCache.Set(t.Context(), jti, stored, cache.WithTTL(RevocationHorizon)))
	return jti
}

// An entry stored after T is not superseded: it revokes tokens issued after
// T, which the subject key does not. Compaction compares the stored time.
func TestRevokeSubject_KeepsAnEntryStoredAfterIt(t *testing.T) {
	for name, newStore := range compactionBackends {
		t.Run(name, func(t *testing.T) {
			tm, s := newStore(t)
			later := time.Now().Add(time.Hour).UTC()
			jti := seedRevocation(t, tm, "alice", "later", later.Format(time.RFC3339Nano), later)

			require.NoError(t, tm.RevokeSubject(t.Context(), "alice", 0))
			tm.WaitForCompactions()
			settle(s)

			assert.True(t, entryFound(t, tm, jti))
			requireCount(t, tm, "alice", 1)
		})
	}
}

// An untimed entry ("revoked", written before revocations carried a time)
// is superseded too: recordRevocation already treats it as revoked no later
// than now.
func TestRevokeSubject_CompactsAnUntimedEntry(t *testing.T) {
	for name, newStore := range compactionBackends {
		t.Run(name, func(t *testing.T) {
			tm, s := newStore(t)
			jti := seedRevocation(t, tm, "alice", "legacy", "revoked", time.Now().Add(-time.Hour))

			require.NoError(t, tm.RevokeSubject(t.Context(), "alice", 0))
			tm.WaitForCompactions()
			settle(s)

			assert.False(t, entryFound(t, tm, jti))
			requireCount(t, tm, "alice", 0)
		})
	}
}

// parkingCache runs hook once, inside fn of the first Update of key: after
// the Valkey backend has WATCHed and read the key, before its MULTI/EXEC. A
// write the hook makes (through another TokenManager on the same server)
// therefore races the Update deterministically.
type parkingCache struct {
	cache.Cache
	key  string
	hook func()
	once sync.Once
}

func (c *parkingCache) Update(ctx context.Context, key string, fn cache.UpdateFunc, opts ...cache.SetOption) (bool, error) {
	if key != c.key {
		return c.Cache.Update(ctx, key, fn, opts...)
	}
	return c.Cache.Update(ctx, key, func(current string, found bool) (string, bool) {
		c.once.Do(c.hook)
		return fn(current, found)
	}, opts...)
}

// twoReplicas is two TokenManagers on one Valkey: a and b.
func twoReplicas(t *testing.T) (a, b *TokenManager, s *miniredis.Miniredis) {
	t.Helper()
	a, s = compactionStore(t)
	cm, err := cache.NewCacheManager(s.Addr(), "host-a", nil)
	require.NoError(t, err)
	b, err = NewTokenManager("test-issuer", GenerateDevmodeKeyPair(), RevocationCache(cm))
	require.NoError(t, err)
	return a, b, s
}

// A re-revoke of a superseded key, on another replica, while compaction is
// expiring that key's entry: the compaction's write aborts and re-reads the
// newer entry, which it keeps, with its pair. The token issued between the
// revoke-all and the re-revoke stays revoked.
func TestRevokeSubject_ConcurrentReRevokeOfASupersededKeyIsKept(t *testing.T) {
	ctx := t.Context()
	a, b, s := twoReplicas(t)
	require.NoError(t, a.RevokeByMetadata(ctx, capAud, "alice", "laptop", 0))
	jti := GenerateJTI(capAud, "alice", "laptop")

	// Both replicas past the entry's skew margin (#250): the revoke-all
	// supersedes it, and b's re-mint is not settling.
	later := func() time.Time { return time.Now().Add(revocationSkewMargin + time.Second) }
	a.now, b.now = later, later

	var between string
	a.revocationCache = &parkingCache{Cache: a.revocationCache, key: jti, hook: func() {
		var err error
		between, err = b.MintStatelessKey(capAud, "alice", "User", "laptop", "", time.Hour)
		require.NoError(t, err)
		require.NoError(t, b.RevokeByMetadata(ctx, capAud, "alice", "laptop", 0))
	}}

	require.NoError(t, a.RevokeSubject(ctx, "alice", 0))
	a.WaitForCompactions()
	settle(s)

	require.NotEmpty(t, between, "the hook ran inside the compaction's Update")
	assert.True(t, entryFound(t, b, jti), "the newer entry survives the compaction")
	requireCount(t, b, "alice", 1)
	_, err := b.ValidateToken(ctx, between, capAud)
	assert.Error(t, err, "the token issued after the revoke-all is revoked by the re-revoke")
}

// A revoke of a new key, on another replica, while compaction rewrites the
// counter: the counter's Update re-runs on the newer set and keeps the pair.
func TestRevokeSubject_ConcurrentRevokeDuringTheCounterRewriteIsCounted(t *testing.T) {
	ctx := t.Context()
	a, b, s := twoReplicas(t)
	fillRevocations(t, a, "alice", 3)
	// The revoke-all comes after the entries' skew margin (#250).
	a.now = func() time.Time { return time.Now().Add(revocationSkewMargin + time.Second) }

	fired := false
	a.revocationCache = &parkingCache{Cache: a.revocationCache, key: revocationCountKey("alice"), hook: func() {
		fired = true
		require.NoError(t, b.RevokeByMetadata(ctx, capAud, "alice", "new", 0))
	}}

	require.NoError(t, a.RevokeSubject(ctx, "alice", 0))
	a.WaitForCompactions()
	settle(s)

	require.True(t, fired, "the hook ran inside the counter's Update")
	assert.True(t, entryFound(t, b, GenerateJTI(capAud, "alice", "new")))
	requireCount(t, b, "alice", 1)
}
