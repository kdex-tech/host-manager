package apitoken

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ctxCache records the context of the last Get. The mint's two reads run
// concurrently, hence the lock.
type ctxCache struct {
	cache.Cache
	mu  sync.Mutex
	got context.Context
}

func (c *ctxCache) Get(ctx context.Context, key string) (string, bool, bool, error) {
	c.mu.Lock()
	c.got = ctx
	c.mu.Unlock()
	return c.Cache.Get(ctx, key)
}

type ctxMarker struct{}

// The mint paths that have a caller's context read the revocation store with
// it: the mint handler's MintStatelessKeyExpiring and the token endpoint's
// MintClientKey (through Exchanger.MintResourcePAT). MintStatelessKey has no
// production caller and keeps context.Background().
func TestMint_ReadsTheStoreWithTheCallersContext(t *testing.T) {
	for name, mint := range map[string]func(ctx context.Context, tm *TokenManager) error{
		"MintStatelessKeyExpiring": func(ctx context.Context, tm *TokenManager) error {
			_, _, err := tm.MintStatelessKeyExpiring(ctx, capAud, "alice", "User", "laptop", "", time.Hour)
			return err
		},
		"MintClientKey": func(ctx context.Context, tm *TokenManager) error {
			_, err := tm.MintClientKey(ctx, capAud, "alice", "User", "mcp", "", "client", time.Hour)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			tm := capBackends["memory"](t)
			cc := &ctxCache{Cache: tm.revocationCache}
			tm.revocationCache = cc
			ctx := context.WithValue(t.Context(), ctxMarker{}, "caller")

			require.NoError(t, mint(ctx, tm))
			require.NotNil(t, cc.got, "the mint read the store")
			assert.Equal(t, "caller", cc.got.Value(ctxMarker{}))
		})
	}
}
