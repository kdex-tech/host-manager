package auth

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-logr/logr"
	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"kdex.dev/crds/api/v1alpha1"
)

// The #312 quad's rulings on when and how the binding-key record is
// written (R1-R5): only after a login is accepted and its mint succeeded,
// never deleted (a key equal to the sub writes a tombstone), retried once,
// a password login tombstones its sub, a token exchange reads the record,
// and the record lives for max(maxSessionAge, the host's API-token maxTTL).

// storedBindingKey is the raw record for sub in ex's shared store.
func storedBindingKey(t *testing.T, ex *Exchanger, sub string) (string, bool) {
	t.Helper()
	v, found, _, err := ex.bindingKeyCache.Get(context.Background(), sub)
	require.NoError(t, err)
	return v, found
}

// denyLogins installs an enforcing login hook on ex that refuses every login.
func denyLogins(t *testing.T, ex *Exchanger) {
	t.Helper()
	deny := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":false,"reason":"denied"}`))
	}))
	t.Cleanup(deny.Close)
	ex.eventDispatcher = NewEventDispatcher("h", []*httpEventHook{
		hookTo(t, "deny", deny.URL, "login", "enforcing", nil),
	}, logr.Discard())
}

// breakSigner makes every mint of ex fail at signing: an Ed25519 key is one
// the signer does not handle.
func breakSigner(t *testing.T, ex *Exchanger) {
	t.Helper()
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	badCS := crypto.Signer(edPriv)
	bad, err := sign.NewSigner("test-aud", time.Hour, "test-iss", &badCS, "bad-kid", nil)
	require.NoError(t, err)
	ex.config.Signer = *bad
}

// R1: a login the enforcing gate denies writes nothing, so a record an
// earlier login wrote is left as it was.
func TestBindingKeyRecord_DeniedLoginLeavesTheRecord(t *testing.T) {
	cm, err := cache.NewCacheManager("", "binding-key-record-denied", nil)
	require.NoError(t, err)
	f := newRecordFixture(t, cm, nil)
	f.login(t, true)
	got, found := storedBindingKey(t, f.ex, rbcOpaqueSub)
	require.True(t, found)
	require.Equal(t, rbcEmail, got, "precondition")

	denyLogins(t, f.ex)
	ctx := context.Background()
	oidcTokens, err := f.ex.ExchangeCode(ctx, "rbc:"+rbcOpaqueSub+"|"+rbcEmail+"|false")
	require.NoError(t, err)
	_, err = f.ex.ExchangeToken(ctx, oidcTokens)
	require.Error(t, err, "the gate denies the login")

	got, found = storedBindingKey(t, f.ex, rbcOpaqueSub)
	require.True(t, found)
	assert.Equal(t, rbcEmail, got, "a denied login does not touch the record")
}

// R1: a login, redemption or refresh whose mint fails writes nothing.
func TestBindingKeyRecord_FailedMintWritesNothing(t *testing.T) {
	ctx := context.Background()

	t.Run("OIDC login", func(t *testing.T) {
		cm, err := cache.NewCacheManager("", "binding-key-record-failed-oidc", nil)
		require.NoError(t, err)
		f := newRecordFixture(t, cm, nil)
		breakSigner(t, f.ex)
		oidcTokens, err := f.ex.ExchangeCode(ctx, "rbc:"+rbcOpaqueSub+"|"+rbcEmail+"|true")
		require.NoError(t, err)
		_, err = f.ex.ExchangeToken(ctx, oidcTokens)
		require.Error(t, err)
		_, found := storedBindingKey(t, f.ex, rbcOpaqueSub)
		assert.False(t, found)
	})

	t.Run("authorization-code redemption", func(t *testing.T) {
		ex := newAuthCodeRBCExchanger(t, "binding-key-record-failed-authcode", time.Hour)
		code := rbcAuthCode(t, ex, jwt.MapClaims{"email": rbcEmail, "email_verified": true})
		breakSigner(t, ex)
		_, err := ex.RedeemAuthorizationCode(ctx, code, rbcClientID, rbcRedirectURI, "")
		require.Error(t, err)
		_, found := storedBindingKey(t, ex, rbcOpaqueSub)
		assert.False(t, found)
	})

	t.Run("refresh", func(t *testing.T) {
		ex := newAuthCodeRBCExchanger(t, "binding-key-record-failed-refresh", time.Hour)
		ts, err := ex.RedeemAuthorizationCode(ctx, rbcAuthCode(t, ex, jwt.MapClaims{
			"email": rbcEmail, "email_verified": true,
		}), rbcClientID, rbcRedirectURI, "")
		require.NoError(t, err)
		// Tombstone the record, as a later login on the sub would.
		require.NoError(t, ex.bindingKeyCache.Set(ctx, rbcOpaqueSub, ""))
		breakSigner(t, ex)
		_, err = ex.RedeemRefreshToken(ctx, ts.RefreshToken, rbcClientID)
		require.Error(t, err)
		got, _ := storedBindingKey(t, ex, rbcOpaqueSub)
		assert.Empty(t, got, "a refresh whose mint failed does not write")
	})
}

// R2: a key equal to the sub writes a tombstone, never a Delete, with the
// record's TTL; the PAT then binds on the sub.
func TestBindingKeyRecord_KeyOnSubWritesATombstone(t *testing.T) {
	s := miniredis.RunT(t)
	cm, err := cache.NewCacheManager(s.Addr(), "tomb-host", nil)
	require.NoError(t, err)
	f := newRecordFixture(t, cm, nil)

	f.login(t, true)
	require.Contains(t, patRoles(t, f.ex, f.userPAT(t, rbcOpaqueSub), SiteHostPAT), "acme-admin", "precondition")

	f.login(t, false)
	assert.NotContains(t, patRoles(t, f.ex, f.userPAT(t, rbcOpaqueSub), SiteHostPAT), "acme-admin")

	key := "{tomb-host:" + bindingKeyClass("email", true) + ":" + cache.SurvivingGeneration + "}:" + rbcOpaqueSub
	require.True(t, s.Exists(key), "the record is a tombstone, not deleted")
	got, err := s.Get(key)
	require.NoError(t, err)
	assert.Empty(t, got)
	assert.Equal(t, f.cfg.MaxSessionAge, s.TTL(key), "the tombstone lives as long as a record")
}

// flakySetCache fails the first Set, then passes every call through.
type flakySetCache struct {
	cache.Cache
	sets atomic.Int32
}

func (c *flakySetCache) Set(ctx context.Context, key, value string, opts ...cache.SetOption) error {
	if c.sets.Add(1) == 1 {
		return errCacheBackendDown
	}
	return c.Cache.Set(ctx, key, value, opts...)
}

// R2: a failed write is logged at V(0), naming no value, and retried once.
func TestBindingKeyRecord_FailedWriteRetriesOnce(t *testing.T) {
	logs := captureRoleBindingLog(t, 0)
	cm, err := cache.NewCacheManager("", "binding-key-record-flaky", nil)
	require.NoError(t, err)
	f := newRecordFixture(t, cm, nil)
	flaky := &flakySetCache{Cache: f.ex.bindingKeyCache}
	f.ex.bindingKeyCache = flaky

	f.login(t, true)
	assert.EqualValues(t, 2, flaky.sets.Load(), "one failure, one retry")
	assert.Contains(t, patRoles(t, f.ex, f.userPAT(t, rbcOpaqueSub), SiteHostPAT), "acme-admin")
	assert.Contains(t, logs.String(), "failed to record a role-binding key")
	assert.NotContains(t, logs.String(), rbcEmail)
	assert.NotContains(t, logs.String(), rbcOpaqueSub)
}

// localSubProvider authenticates any password login as rbcOpaqueSub.
type localSubProvider struct{ InternalIdentityProvider }

func (localSubProvider) FindInternal(string, string) (jwt.MapClaims, error) {
	return jwt.MapClaims{"sub": rbcOpaqueSub}, nil
}

// R3: a password login tombstones its sub, so after an OIDC login recorded
// an email the user's last login, a local one, leaves the PAT on the sub.
func TestBindingKeyRecord_LocalLoginTombstonesItsSub(t *testing.T) {
	cm, err := cache.NewCacheManager("", "binding-key-record-local", nil)
	require.NoError(t, err)
	f := newRecordFixture(t, cm, nil)
	f.login(t, true)
	require.Contains(t, patRoles(t, f.ex, f.userPAT(t, rbcOpaqueSub), SiteHostPAT), "acme-admin", "precondition")

	f.ex.sp = localSubProvider{f.ex.sp}
	_, err = f.ex.LoginLocal(context.Background(), "alice", "pw", "", "", AuthMethodLocal)
	require.NoError(t, err)

	got, found := storedBindingKey(t, f.ex, rbcOpaqueSub)
	require.True(t, found)
	assert.Empty(t, got, "the local login tombstones the sub")
	assert.NotContains(t, patRoles(t, f.ex, f.userPAT(t, rbcOpaqueSub), SiteHostPAT), "acme-admin")
}

// R4: a token exchange of a User FAT binds on the recorded key, so a FAT
// matches the PAT it came from; without a record it binds on the sub.
func TestBindingKeyRecord_TokenExchangeReadsTheRecord(t *testing.T) {
	exchange := func(t *testing.T, f recordFixture) []string {
		t.Helper()
		cs := f.cfg.ActivePair.Private
		fatSigner, err := sign.NewSigner("https://fn-a.example", time.Hour, f.cfg.Issuer, &cs, f.cfg.ActivePair.KeyId, nil)
		require.NoError(t, err)
		fat, err := fatSigner.Sign(jwt.MapClaims{
			"sub": rbcOpaqueSub, ClaimSubjectKind: string(v1alpha1.SubjectKindUser),
		})
		require.NoError(t, err)
		ts, err := f.ex.ExchangeSubjectToken(fat, permitAll("https://fn-b.example"))
		require.NoError(t, err)
		assert.Equal(t, rbcOpaqueSub, claimsOf(t, ts.AccessToken)["sub"], "identity stays the sub")
		return accessTokenRoles(t, ts.AccessToken)
	}

	t.Run("with a record", func(t *testing.T) {
		cm, err := cache.NewCacheManager("", "binding-key-record-exchange", nil)
		require.NoError(t, err)
		f := newRecordFixture(t, cm, nil)
		f.login(t, true)
		assert.Contains(t, exchange(t, f), "acme-admin")
	})
	t.Run("without a record", func(t *testing.T) {
		cm, err := cache.NewCacheManager("", "binding-key-record-exchange-none", nil)
		require.NoError(t, err)
		f := newRecordFixture(t, cm, nil)
		assert.NotContains(t, exchange(t, f), "acme-admin")
	})
}

// R5: a record lives for max(maxSessionAge, the host's API-token maxTTL),
// so a PAT minted at a login keeps its binding as long as it can live.
func TestBindingKeyRecord_TTL(t *testing.T) {
	assert.Equal(t, 24*time.Hour, bindingKeyRecordTTL(0, 0), "the default maxSessionAge")
	assert.Equal(t, 8*time.Hour, bindingKeyRecordTTL(8*time.Hour, 0), "an unbounded mint: maxSessionAge")
	assert.Equal(t, 8*time.Hour, bindingKeyRecordTTL(8*time.Hour, time.Hour))
	assert.Equal(t, 2160*time.Hour, bindingKeyRecordTTL(8*time.Hour, 2160*time.Hour))

	s := miniredis.RunT(t)
	cm, err := cache.NewCacheManager(s.Addr(), "ttl-host", nil)
	require.NoError(t, err)
	f := newRecordFixture(t, cm, nil)
	f.tm.WithMaxTTL(2160 * time.Hour)
	ex, err := NewExchanger(context.Background(), *f.cfg, cm, newRoleBindingScopeProvider(t, recBinding), nil)
	require.NoError(t, err)
	f.ex = ex
	f.login(t, true)

	key := "{ttl-host:" + bindingKeyClass("email", true) + ":" + cache.SurvivingGeneration + "}:" + rbcOpaqueSub
	assert.Equal(t, 2160*time.Hour, s.TTL(key))
	assert.True(t, strings.HasPrefix(ex.bindingKeyCache.Class(), "binding-keys."))
}
