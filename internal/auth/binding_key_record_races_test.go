package auth

import (
	"context"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"kdex.dev/crds/api/v1alpha1"
)

// The #312 verification's V-1, V-2, V-3 and V-5: a read never overwrites a
// write in the memo, a write survives the request going away and, when it
// still fails, this replica serves what it resolved, a refresh writes only
// once its rotation landed, and a token exchange vetoes before it reads.

// gatedGetCache stalls each Get after it has read the store, until the test
// releases it.
type gatedGetCache struct {
	cache.Cache
	read    chan struct{}
	release chan struct{}
}

func (c *gatedGetCache) Get(ctx context.Context, k string) (string, bool, bool, error) {
	v, ok, cur, err := c.Cache.Get(ctx, k)
	c.read <- struct{}{}
	<-c.release
	return v, ok, cur, err
}

// V-1: a read that fetched the old email, then lost the race to a login
// that tombstoned the sub on this replica, does not put the email back in
// the memo: the write wins.
func TestBindingKeyMemo_StaleReadDoesNotOverwriteAWrite(t *testing.T) {
	cm, err := cache.NewCacheManager("", "binding-key-memo-stale-read", nil)
	require.NoError(t, err)
	f := newRecordFixture(t, cm, nil)
	f.login(t, true) // records the email
	f.ex.bindingKeyMemo.forget(rbcOpaqueSub)

	g := &gatedGetCache{Cache: f.ex.bindingKeyCache, read: make(chan struct{}), release: make(chan struct{})}
	f.ex.bindingKeyCache = g
	done := make(chan string)
	go func() { done <- recordedKey(t, f.ex) }()
	<-g.read // the reader holds the old email

	f.login(t, false) // tombstones the sub; Set is not gated
	close(g.release)
	<-done

	f.ex.bindingKeyCache = g.Cache
	assert.Equal(t, rbcOpaqueSub, recordedKey(t, f.ex), "the tombstone's memo entry stands")
}

// ctxHonouringCache fails a Set whose ctx is done, as a networked store does.
type ctxHonouringCache struct{ cache.Cache }

func (c ctxHonouringCache) Set(ctx context.Context, key, value string, opts ...cache.SetOption) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return c.Cache.Set(ctx, key, value, opts...)
}

// V-2: a client that disconnects once its login is minted does not cancel
// the record's write.
func TestBindingKeyRecord_CancelledRequestStillWrites(t *testing.T) {
	cm, err := cache.NewCacheManager("", "binding-key-record-cancelled", nil)
	require.NoError(t, err)
	f := newRecordFixture(t, cm, nil)
	f.ex.bindingKeyCache = ctxHonouringCache{f.ex.bindingKeyCache}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f.ex.recordBindingKey(ctx, rbcOpaqueSub, BindingSubject{Key: rbcEmail, Kind: v1alpha1.SubjectKindUser, Site: SiteRefresh})

	got, found := storedBindingKey(t, f.ex, rbcOpaqueSub)
	require.True(t, found, "the write landed")
	assert.Equal(t, rbcEmail, got)
}

// failingSetCache fails every Set and passes reads through.
type failingSetCache struct{ cache.Cache }

func (failingSetCache) Set(context.Context, string, string, ...cache.SetOption) error {
	return errCacheBackendDown
}

// V-2: a tombstone whose write fails twice still makes this replica bind on
// the sub for the memo window, instead of reading the old email back.
func TestBindingKeyRecord_FailedTombstoneServesTheSubLocally(t *testing.T) {
	logs := captureRoleBindingLog(t, 0)
	cm, err := cache.NewCacheManager("", "binding-key-record-failed-tomb", nil)
	require.NoError(t, err)
	f := newRecordFixture(t, cm, nil)
	f.login(t, true)
	require.Equal(t, rbcEmail, recordedKey(t, f.ex), "precondition")

	f.ex.bindingKeyCache = failingSetCache{f.ex.bindingKeyCache}
	f.login(t, false)

	got, _ := storedBindingKey(t, f.ex, rbcOpaqueSub)
	require.Equal(t, rbcEmail, got, "precondition: the store still holds the email")
	assert.Equal(t, rbcOpaqueSub, recordedKey(t, f.ex), "this replica serves the resolved key")
	assert.Contains(t, logs.String(), "failed to record a role-binding key", "the V(0) line stays")
}

// V-3: a refresh whose rotation fails returns an error and leaves the record.
func TestBindingKeyRecord_FailedRotationLeavesTheRecord(t *testing.T) {
	ctx := context.Background()
	ex := newAuthCodeRBCExchanger(t, "binding-key-record-failed-rotation", time.Hour)
	ts, err := ex.RedeemAuthorizationCode(ctx, rbcAuthCode(t, ex, jwt.MapClaims{
		"email": rbcEmail, "email_verified": true,
	}), rbcClientID, rbcRedirectURI, "")
	require.NoError(t, err)
	require.NoError(t, ex.bindingKeyCache.Set(ctx, rbcOpaqueSub, ""))
	ex.bindingKeyMemo.forget(rbcOpaqueSub)

	ex.refreshTokenCache = failingCache{Cache: ex.refreshTokenCache, failSet: true}
	_, err = ex.RedeemRefreshToken(ctx, ts.RefreshToken, rbcClientID)
	require.ErrorContains(t, err, "failed to rotate refresh token")

	got, _ := storedBindingKey(t, ex, rbcOpaqueSub)
	assert.Empty(t, got, "a refresh whose rotation failed does not write")
}

// V-5: a token exchange vetoes the FAT before it reads the record, and
// refuses a recorded key that names a client.
func TestBindingKeyRecord_TokenExchangeVetoesFirst(t *testing.T) {
	fat := func(t *testing.T, f recordFixture, sub string) string {
		t.Helper()
		cs := f.cfg.ActivePair.Private
		s, err := sign.NewSigner("https://fn-a.example", time.Hour, f.cfg.Issuer, &cs, f.cfg.ActivePair.KeyId, nil)
		require.NoError(t, err)
		tok, err := s.Sign(jwt.MapClaims{"sub": sub, ClaimSubjectKind: string(v1alpha1.SubjectKindUser)})
		require.NoError(t, err)
		return tok
	}

	t.Run("a vetoed subject is refused before any lookup", func(t *testing.T) {
		f, store, _ := memoFixture(t, "binding-key-record-exchange-veto")
		// A User FAT whose sub names a configured client.
		_, err := f.ex.ExchangeSubjectToken(fat(t, f, rbcClientID), permitAll("https://fn-b.example"))
		require.ErrorIs(t, err, ErrCredentialKindRefused)
		assert.ErrorContains(t, err, "invalid subject_token")
		assert.EqualValues(t, 0, store.gets.Load(), "the record is not read")
	})
	t.Run("a recorded key naming a client is refused", func(t *testing.T) {
		cm, err := cache.NewCacheManager("", "binding-key-record-exchange-client", nil)
		require.NoError(t, err)
		f := newRecordFixture(t, cm, nil)
		require.NoError(t, f.ex.bindingKeyCache.Set(context.Background(), rbcOpaqueSub, rbcClientID))

		_, err = f.ex.ExchangeSubjectToken(fat(t, f, rbcOpaqueSub), permitAll("https://fn-b.example"))
		require.ErrorIs(t, err, ErrSubjectNamesClient)
		assert.ErrorContains(t, err, "invalid subject_token")
	})
}
