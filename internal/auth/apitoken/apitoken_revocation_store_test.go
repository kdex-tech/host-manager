package apitoken

import (
	"context"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Revocations are state a request created, so they live in the scope that
// survives host generations; until v0.28.0 they lived in a cycled class and
// were abandoned by a reconfiguration. See kdex-tech/host-manager#245.

// valkeyTokenManager wires a TokenManager the way the controller does, from
// RevocationCache.
func valkeyTokenManager(t *testing.T) (*TokenManager, cache.CacheManager) {
	t.Helper()
	s := miniredis.RunT(t)
	cm, err := cache.NewCacheManager(s.Addr(), "host-a", nil)
	require.NoError(t, err)
	tm, err := NewTokenManager("test-issuer", GenerateDevmodeKeyPair(), RevocationCache(cm))
	require.NoError(t, err)
	return tm, cm
}

func TestRevocation_SurvivesHostReconfigurations(t *testing.T) {
	ctx := context.Background()
	tm, cm := valkeyTokenManager(t)
	token, err := tm.MintStatelessKey("aud", "alice", "User", "laptop", "", time.Hour)
	require.NoError(t, err)
	require.NoError(t, tm.RevokeByMetadata(ctx, "aud", "alice", "laptop", 0))

	for _, generation := range []string{"g1", "g2", "g3", "g3"} {
		require.NoError(t, cm.Cycle(generation, false))
	}

	_, err = tm.ValidateToken(ctx, token, "aud")
	assert.Error(t, err)
}

// The stored key is the jti under the revocation class's surviving prefix: a
// change to either strands every revocation already written.
func TestRevokeByMetadata_StoresTheJTIUnderTheRevocationClass(t *testing.T) {
	ctx := context.Background()
	s := miniredis.RunT(t)
	cm, err := cache.NewCacheManager(s.Addr(), "host-a", nil)
	require.NoError(t, err)
	tm, err := NewTokenManager("test-issuer", GenerateDevmodeKeyPair(), RevocationCache(cm))
	require.NoError(t, err)

	require.NoError(t, tm.RevokeByMetadata(ctx, "aud", "alice", "laptop", 0))

	want := "{host-a:" + RevocationClass + ":" + cache.SurvivingGeneration + "}:" + GenerateJTI("aud", "alice", "laptop")
	assert.Contains(t, s.Keys(), want)
}

func TestRevokeSubject_RevokesEveryTokenIssuedUpToIt(t *testing.T) {
	ctx := context.Background()
	tm, _ := valkeyTokenManager(t)
	mint := func(aud, sub, act string) string {
		t.Helper()
		token, err := tm.MintStatelessKey(aud, sub, "User", act, "", time.Hour)
		require.NoError(t, err)
		return token
	}
	laptop := mint("aud", "alice", "laptop")
	unrecorded := mint("aud", "alice", "never-recorded")
	resource := mint("https://host/mcp", "alice", "mcp")
	otherSubject := mint("aud", "bob", "laptop")

	require.NoError(t, tm.RevokeSubject(ctx, "alice", 0))
	time.Sleep(time.Millisecond)
	resignup := mint("aud", "alice", "laptop")

	for name, tc := range map[string]struct{ token, aud string }{
		"recorded act":      {laptop, "aud"},
		"unrecorded act":    {unrecorded, "aud"},
		"resource audience": {resource, "https://host/mcp"},
	} {
		_, err := tm.ValidateToken(ctx, tc.token, tc.aud)
		assert.Error(t, err, name)
	}
	_, err := tm.ValidateToken(ctx, otherSubject, "aud")
	assert.NoError(t, err, "another subject is untouched")
	_, err = tm.ValidateToken(ctx, resignup, "aud")
	assert.NoError(t, err, "a token minted after the cutoff (a re-signup) is valid")
}

// The paths that issue new credentials ask whether the authentication behind
// a request predates the subject's revocation.
func TestSubjectRevokedSince(t *testing.T) {
	ctx := context.Background()
	tm, _ := valkeyTokenManager(t)
	before := time.Now()

	revoked, err := tm.SubjectRevokedSince(ctx, "alice", before)
	require.NoError(t, err)
	assert.False(t, revoked, "never revoked")

	require.NoError(t, tm.RevokeSubject(ctx, "alice", 0))
	revoked, err = tm.SubjectRevokedSince(ctx, "alice", before)
	require.NoError(t, err)
	assert.True(t, revoked, "authenticated before the cutoff")

	revoked, err = tm.SubjectRevokedSince(ctx, "alice", time.Now().Add(time.Second))
	require.NoError(t, err)
	assert.False(t, revoked, "authenticated after the cutoff")

	revoked, err = tm.SubjectRevokedSince(ctx, "bob", before)
	require.NoError(t, err)
	assert.False(t, revoked)
}

func TestRevokeSubject_CannotBeShortenedOrMovedBack(t *testing.T) {
	ctx := context.Background()
	s := miniredis.RunT(t)
	cm, err := cache.NewCacheManager(s.Addr(), "host-a", nil)
	require.NoError(t, err)
	tm, err := NewTokenManager("test-issuer", GenerateDevmodeKeyPair(), RevocationCache(cm))
	require.NoError(t, err)
	key := subjectRevocationKey("alice")
	later := time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)
	require.NoError(t, tm.revocationCache.Set(ctx, key, later, cache.WithTTL(time.Minute)))

	require.NoError(t, tm.RevokeSubject(ctx, "alice", time.Millisecond))

	stored, found, _, err := tm.revocationCache.Get(ctx, key)
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, later, stored)
	full := ""
	for _, k := range s.Keys() {
		if len(k) > 3 && k[len(k)-len(key):] == key {
			full = k
		}
	}
	assert.Greater(t, s.TTL(full), RevocationHorizon/2, "the ttl is raised to the revocation lifetime")
}

func TestSubjectRevocationKey_CannotCollideWithAJTI(t *testing.T) {
	assert.NotEqual(t, subjectRevocationKey("alice"), GenerateJTI("", "alice", ""))
	assert.Regexp(t, `^sub:[0-9a-f]{64}$`, subjectRevocationKey("alice"))
}
