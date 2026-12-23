package apitoken

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// revocationSkewMargin is added to the time a per-key revocation stores
// (metadata and token forms, self and revoke-any), so a token minted on a
// replica whose clock runs up to this far ahead, just before the revoke, is
// still revoked. Replicas are assumed NTP-synced well inside it. The
// subject-wide revocation (RevokeSubject) takes none, or a re-login within
// the margin would read as a revoked session. See
// kdex-tech/host-manager#250.
const revocationSkewMargin = 2 * time.Second

// ErrRevocationSettling refuses a mint of a key whose per-key revocation is
// still inside its skew margin: the token would carry an iat at or before
// the stored revocation time and be revoked on arrival. It is retryable;
// the RevocationSettlingError it comes in says after how long.
var ErrRevocationSettling = errors.New("the key was revoked moments ago; retry after the revocation settles")

// RevocationSettlingError is ErrRevocationSettling with the time left until
// the revocation's margin has passed.
type RevocationSettlingError struct {
	RetryAfter time.Duration
}

func (e *RevocationSettlingError) Error() string {
	return fmt.Sprintf("%s (in %s)", ErrRevocationSettling, e.RetryAfter)
}

func (e *RevocationSettlingError) Is(target error) bool {
	return target == ErrRevocationSettling
}

// RetryAfterSeconds is RetryAfter for a Retry-After header: whole seconds,
// rounded up, at least 1.
func (e *RevocationSettlingError) RetryAfterSeconds() int {
	return max(1, int((e.RetryAfter+time.Second-1)/time.Second))
}

// refuseMint runs the store checks every mint takes, concurrently (valkey-go
// pipelines them into about one round trip): the subject's revocation cap
// (refuseMintAtRevocationCap) and the key's skew margin
// (refuseMintInsideRevocationMargin), for a mint at `at` of jti. When both
// refuse, the joined error carries both; ClassifyRefusal answers the cap,
// which every caller maps through it.
func (tm *TokenManager) refuseMint(ctx context.Context, sub, jti string, at time.Time) error {
	var capErr, settlingErr error
	var wg sync.WaitGroup
	wg.Go(func() { capErr = tm.refuseMintAtRevocationCap(ctx, sub) })
	wg.Go(func() { settlingErr = tm.refuseMintInsideRevocationMargin(ctx, jti, at) })
	wg.Wait()
	return errors.Join(capErr, settlingErr)
}

// refuseMintInsideRevocationMargin refuses, with a RevocationSettlingError,
// a mint at `at` of the key jti while jti's per-key revocation covers `at`
// (at <= revokedAt), i.e. inside the skew margin. An entry with no readable
// time revokes outright and is not settling, so it is not refused here; a
// store that cannot be read fails the mint.
func (tm *TokenManager) refuseMintInsideRevocationMargin(ctx context.Context, jti string, at time.Time) error {
	if tm.revocationCache == nil {
		return nil
	}
	stored, found, _, err := tm.revocationCache.Get(ctx, jti)
	if err != nil {
		return fmt.Errorf("failed to check the key's revocation: %w", err)
	}
	if !found {
		return nil
	}
	revokedAt, err := time.Parse(time.RFC3339Nano, stored)
	if err != nil || at.After(revokedAt) {
		return nil
	}
	return &RevocationSettlingError{RetryAfter: revokedAt.Sub(at)}
}
