package apitoken

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// kdex-tech/host-manager#250: a per-key revocation stores revokedAt = now +
// revocationSkewMargin (2 s), so a token minted on a replica whose clock
// runs ahead, just before the revoke, is still revoked. A re-mint of the
// same key inside the margin would be dead on arrival, so it is refused with
// a retryable ErrRevocationSettling. The subject-wide revocation gets no
// margin.

// clock is a settable clock for the TokenManager.now seam.
type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

// skewBase is the test's fixed "now", with sub-second precision zeroed so
// the arithmetic reads plainly.
func skewBase() time.Time { return time.Now().UTC().Truncate(time.Second) }

// replicasOnOneStore is two TokenManagers on one revocation store, each on
// its own clock.
func replicasOnOneStore(t *testing.T) (a, b *TokenManager, ca, cb *clock) {
	t.Helper()
	a = capBackends["memory"](t)
	b, err := NewTokenManager("test-issuer", GenerateDevmodeKeyPair(), a.revocationCache)
	require.NoError(t, err)
	base := skewBase()
	ca, cb = &clock{base}, &clock{base}
	a.now, b.now = ca.now, cb.now
	return a, b, ca, cb
}

// A token minted on replica B 1 s before the revoke on replica A, with B's
// clock 1.5 s ahead of A's, carries an iat 0.5 s after A's "now". Without
// the margin it would survive the revoke; with it, it is revoked. Every
// per-key revoke form takes the margin: metadata and token, self and any.
func TestRevocationSkew_ATokenMintedAheadIsRevoked(t *testing.T) {
	for name, revoke := range map[string]func(t *testing.T, tm *TokenManager, token string){
		"metadata self": func(t *testing.T, tm *TokenManager, _ string) {
			require.NoError(t, tm.RevokeByMetadata(t.Context(), capAud, "alice", "laptop", 0))
		},
		"metadata any": func(t *testing.T, tm *TokenManager, _ string) {
			require.NoError(t, tm.RevokeByMetadata(t.Context(), capAud, "alice", "laptop", 0, RevokeAny()))
		},
		"token self": func(t *testing.T, tm *TokenManager, token string) {
			require.NoError(t, tm.RevokeToken(t.Context(), token))
		},
		"token any": func(t *testing.T, tm *TokenManager, token string) {
			require.NoError(t, tm.RevokeToken(t.Context(), token, RevokeAny()))
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, b, ca, cb := replicasOnOneStore(t)
			base := ca.t
			cb.t = base.Add(-time.Second).Add(1500 * time.Millisecond)
			token, err := b.MintStatelessKey(capAud, "alice", "User", "laptop", "", time.Hour)
			require.NoError(t, err)

			revoke(t, a, token)

			stored, found, _, err := a.revocationCache.Get(t.Context(), GenerateJTI(capAud, "alice", "laptop"))
			require.NoError(t, err)
			require.True(t, found)
			assert.Equal(t, base.Add(revocationSkewMargin).Format(time.RFC3339Nano), stored,
				"the entry holds now + the margin")

			ca.t = base.Add(time.Second)
			_, err = a.ValidateToken(t.Context(), token, capAud)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "revoked")
		})
	}
}

// The counter pair's time is the entry's time: the margin goes into the
// shared now in revoke(), so compaction compares like with like.
func TestRevocationSkew_ThePairTakesTheEntrysTime(t *testing.T) {
	a, _, ca, _ := replicasOnOneStore(t)
	require.NoError(t, a.RevokeByMetadata(t.Context(), capAud, "alice", "laptop", 0))

	current, found, _, err := a.revocationCache.Get(t.Context(), revocationCountKey("alice"))
	require.NoError(t, err)
	require.True(t, found)
	set := decodeRevocationSet(current)
	require.Len(t, set, 1)
	assert.Equal(t, ca.t.Add(revocationSkewMargin).UnixNano(), set[0].at)
}

// A re-mint of the same (aud, sub, act) inside the margin is refused with
// ErrRevocationSettling, whose RetryAfter is what is left of the margin, on
// every mint path. Another key of the subject is not refused.
func TestMint_InsideTheRevocationMarginIsSettling(t *testing.T) {
	for name, mint := range map[string]func(tm *TokenManager, act string) error{
		"MintStatelessKey": func(tm *TokenManager, act string) error {
			_, err := tm.MintStatelessKey(capAud, "alice", "User", act, "", time.Hour)
			return err
		},
		"MintStatelessKeyExpiring": func(tm *TokenManager, act string) error {
			_, _, err := tm.MintStatelessKeyExpiring(t.Context(), capAud, "alice", "User", act, "", time.Hour)
			return err
		},
		"MintClientKey": func(tm *TokenManager, act string) error {
			_, err := tm.MintClientKey(t.Context(), capAud, "alice", "User", act, "", "client", time.Hour)
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			a, _, ca, _ := replicasOnOneStore(t)
			base := ca.t
			require.NoError(t, a.RevokeByMetadata(t.Context(), capAud, "alice", "laptop", 0))

			ca.t = base.Add(500 * time.Millisecond)
			err := mint(a, "laptop")
			require.ErrorIs(t, err, ErrRevocationSettling)
			var settling *RevocationSettlingError
			require.True(t, errors.As(err, &settling))
			assert.Equal(t, 1500*time.Millisecond, settling.RetryAfter)

			ca.t = base.Add(revocationSkewMargin)
			require.ErrorIs(t, mint(a, "laptop"), ErrRevocationSettling, "iat equal to revokedAt is still inside")

			require.NoError(t, mint(a, "phone"), "another key is not settling")
		})
	}
}

// A re-mint after the margin succeeds, and the new token validates.
func TestMint_AfterTheRevocationMarginSucceeds(t *testing.T) {
	a, _, ca, _ := replicasOnOneStore(t)
	base := ca.t
	require.NoError(t, a.RevokeByMetadata(t.Context(), capAud, "alice", "laptop", 0))

	ca.t = base.Add(revocationSkewMargin + time.Millisecond)
	token, err := a.MintStatelessKey(capAud, "alice", "User", "laptop", "", time.Hour)
	require.NoError(t, err)

	ca.t = base.Add(3 * time.Second)
	_, err = a.ValidateToken(t.Context(), token, capAud)
	assert.NoError(t, err)
}

// The subject-wide revocation (all) gets no margin: it stores now, and a
// re-login right after it mints a valid token.
func TestRevokeSubject_HasNoMargin(t *testing.T) {
	a, _, ca, _ := replicasOnOneStore(t)
	base := ca.t
	require.NoError(t, a.RevokeSubject(t.Context(), "alice", 0))

	stored, found, _, err := a.revocationCache.Get(t.Context(), subjectRevocationKey("alice"))
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, base.Format(time.RFC3339Nano), stored)

	ca.t = base.Add(time.Millisecond)
	revoked, err := a.SubjectRevokedSince(t.Context(), "alice", ca.t)
	require.NoError(t, err)
	assert.False(t, revoked, "an authentication just after the revoke is not cut off")
	token, err := a.MintStatelessKey(capAud, "alice", "User", "laptop", "", time.Hour)
	require.NoError(t, err)
	ca.t = base.Add(time.Second)
	_, err = a.ValidateToken(t.Context(), token, capAud)
	assert.NoError(t, err)
}

// Compaction compares the stored time with T: a per-key entry still inside
// its margin is stored after a revoke-all made within 2 s of it, so it
// survives (and stays counted); a later revoke-all compacts it.
func TestRevokeSubject_KeepsAnEntryInsideItsMargin(t *testing.T) {
	a, _, ca, _ := replicasOnOneStore(t)
	base := ca.t
	require.NoError(t, a.RevokeByMetadata(t.Context(), capAud, "alice", "laptop", 0))
	jti := GenerateJTI(capAud, "alice", "laptop")

	ca.t = base.Add(time.Second)
	require.NoError(t, a.RevokeSubject(t.Context(), "alice", 0))
	a.WaitForCompactions()
	settle(nil)
	assert.True(t, entryFound(t, a, jti), "stored at base+2s, after T = base+1s")
	requireCount(t, a, "alice", 1)

	ca.t = base.Add(3 * time.Second)
	require.NoError(t, a.RevokeSubject(t.Context(), "alice", 0))
	a.WaitForCompactions()
	settle(nil)
	assert.False(t, entryFound(t, a, jti), "stored at base+2s, at or before T = base+3s")
	requireCount(t, a, "alice", 0)
}
