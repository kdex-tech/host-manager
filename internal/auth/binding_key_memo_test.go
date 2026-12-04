package auth

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"kdex.dev/crds/api/v1alpha1"
)

// The #312 quad's R6: the claim-less sites read the binding-key record on
// every request, so each replica memoizes what it read, positive and
// negative, for bindingKeyMemoTTL, and a store error backs it off to the sub
// for as long instead of stalling every request on the lookup timeout.

// countingCache counts Gets, and fails them while failing is set.
type countingCache struct {
	cache.Cache
	gets    atomic.Int32
	failing atomic.Bool
}

func (c *countingCache) Get(ctx context.Context, key string) (string, bool, bool, error) {
	c.gets.Add(1)
	if c.failing.Load() {
		return "", false, false, errCacheBackendDown
	}
	return c.Cache.Get(ctx, key)
}

// memoFixture is a record fixture whose store counts reads and whose memo
// runs on a clock the test moves.
func memoFixture(t *testing.T, name string) (recordFixture, *countingCache, *time.Time) {
	t.Helper()
	cm, err := cache.NewCacheManager("", name, nil)
	require.NoError(t, err)
	f := newRecordFixture(t, cm, nil)
	store := &countingCache{Cache: f.ex.bindingKeyCache}
	f.ex.bindingKeyCache = store
	clock := time.Unix(1_800_000_000, 0)
	f.ex.bindingKeyMemo.now = func() time.Time { return clock }
	return f, store, &clock
}

func recordedKey(t *testing.T, ex *Exchanger) string {
	t.Helper()
	bs, err := ex.RecordedBindingSubject(rbcOpaqueSub, v1alpha1.SubjectKindUser, SiteHostPAT)
	require.NoError(t, err)
	return bs.Key
}

// A read within bindingKeyMemoTTL of the last one is served from the memo,
// positive or negative; after it, the store is read again.
func TestBindingKeyMemo_HitAvoidsTheStore(t *testing.T) {
	t.Run("positive", func(t *testing.T) {
		f, store, clock := memoFixture(t, "binding-key-memo-positive")
		require.NoError(t, store.Cache.Set(context.Background(), rbcOpaqueSub, rbcEmail))

		assert.Equal(t, rbcEmail, recordedKey(t, f.ex))
		assert.Equal(t, rbcEmail, recordedKey(t, f.ex))
		assert.EqualValues(t, 1, store.gets.Load(), "the second read is a memo hit")

		*clock = clock.Add(bindingKeyMemoTTL + time.Second)
		assert.Equal(t, rbcEmail, recordedKey(t, f.ex))
		assert.EqualValues(t, 2, store.gets.Load(), "an expired memo reads the store")
	})
	t.Run("negative", func(t *testing.T) {
		f, store, clock := memoFixture(t, "binding-key-memo-negative")

		assert.Equal(t, rbcOpaqueSub, recordedKey(t, f.ex))
		assert.Equal(t, rbcOpaqueSub, recordedKey(t, f.ex))
		assert.EqualValues(t, 1, store.gets.Load(), "a missing record is memoized too")

		// Another replica records a key: this one sees it once its memo
		// expires.
		require.NoError(t, store.Cache.Set(context.Background(), rbcOpaqueSub, rbcEmail))
		assert.Equal(t, rbcOpaqueSub, recordedKey(t, f.ex), "within the memo window")
		*clock = clock.Add(bindingKeyMemoTTL + time.Second)
		assert.Equal(t, rbcEmail, recordedKey(t, f.ex), "after it")
	})
}

// A store error binds on the sub and backs reads off for bindingKeyMemoTTL:
// no store read, and one log line, per window.
func TestBindingKeyMemo_BackoffAfterAnError(t *testing.T) {
	logs := captureRoleBindingLog(t, 0)
	f, store, clock := memoFixture(t, "binding-key-memo-backoff")
	require.NoError(t, store.Cache.Set(context.Background(), rbcOpaqueSub, rbcEmail))
	store.failing.Store(true)

	assert.Equal(t, rbcOpaqueSub, recordedKey(t, f.ex))
	assert.Equal(t, rbcOpaqueSub, recordedKey(t, f.ex))
	assert.EqualValues(t, 1, store.gets.Load(), "backed off: the store is not read")
	assert.Equal(t, 1, strings.Count(logs.String(), "failed to read the recorded role-binding key"),
		"one line per backoff window")

	*clock = clock.Add(bindingKeyMemoTTL + time.Second)
	assert.Equal(t, rbcOpaqueSub, recordedKey(t, f.ex))
	assert.EqualValues(t, 2, store.gets.Load(), "the store is tried again after the window")
	assert.Equal(t, 2, strings.Count(logs.String(), "failed to read the recorded role-binding key"))

	store.failing.Store(false)
	*clock = clock.Add(bindingKeyMemoTTL + time.Second)
	assert.Equal(t, rbcEmail, recordedKey(t, f.ex), "recovered")
	assert.NotContains(t, logs.String(), rbcEmail)
	assert.NotContains(t, logs.String(), rbcOpaqueSub)
}

// A write on this replica updates its memo, so its own reads see it at once.
func TestBindingKeyMemo_WriteUpdatesTheMemo(t *testing.T) {
	f, store, _ := memoFixture(t, "binding-key-memo-write")

	assert.Equal(t, rbcOpaqueSub, recordedKey(t, f.ex), "nothing recorded yet, memoized")
	f.login(t, true)
	assert.Equal(t, rbcEmail, recordedKey(t, f.ex))
	f.login(t, false)
	assert.Equal(t, rbcOpaqueSub, recordedKey(t, f.ex))
	assert.EqualValues(t, 1, store.gets.Load(), "the writes updated the memo; only the first read hit the store")
}

// forget drops sub's memoized key, so the test's next read goes to the
// store.
func (m *bindingKeyMemo) forget(sub string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.entries, sub)
}
