package apitoken

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// MintStatelessKeyExpiring returns the expiry the token carries, so a caller
// reporting it (the mint's audit line, #334) need not recompute it from the
// clock and drift from the token by up to a second.
func TestMintStatelessKeyExpiring_ReturnsTheTokensExp(t *testing.T) {
	tm := subjectlessTokenManager(t)
	before := time.Now()

	token, exp, err := tm.MintStatelessKeyExpiring(t.Context(), "aud", "alice", "User", "key-1", "", time.Hour)
	require.NoError(t, err)

	data, err := tm.ValidateToken(context.Background(), token, "aud")
	require.NoError(t, err)
	assert.Equal(t, data.Expiration, exp.Unix(), "the expiry returned is the token's exp")
	assert.WithinRange(t, exp, before.Add(time.Hour).Add(-time.Second), time.Now().Add(time.Hour))

	_, exp, err = tm.MintStatelessKeyExpiring(t.Context(), "aud", "", "User", "key-1", "", time.Hour)
	require.Error(t, err)
	assert.True(t, exp.IsZero(), "no expiry without a token")
}
