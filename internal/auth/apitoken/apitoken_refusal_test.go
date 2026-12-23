package apitoken

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// ClassifyRefusal is the one error -> (status, reason, Retry-After) table
// the API token endpoints and the token endpoint share.
func TestClassifyRefusal(t *testing.T) {
	settling := &RevocationSettlingError{RetryAfter: 1500 * time.Millisecond}
	timeout := fmt.Errorf("failed to read the revocation count: %w", context.DeadlineExceeded)
	limit := Refusal{Status: http.StatusTooManyRequests, Reason: ReasonRevocationLimit}
	settled := Refusal{Status: http.StatusServiceUnavailable, Reason: ReasonRevocationSettling, RetryAfter: 2}
	for _, tc := range []struct {
		name string
		err  error
		want Refusal
		ok   bool
	}{
		{name: "nil"},
		{name: "other", err: errors.New("boom")},
		{name: "canceled", err: context.Canceled},
		{name: "limit", err: ErrRevocationLimit, want: limit, ok: true},
		{name: "settling", err: settling, want: settled, ok: true},
		{name: "contended", err: fmt.Errorf("x: %w", ErrRevocationContended), ok: true,
			want: Refusal{Status: http.StatusServiceUnavailable, Reason: ReasonRevocationContended, RetryAfter: 1}},
		{name: "timeout", err: timeout, ok: true,
			want: Refusal{Status: http.StatusServiceUnavailable, Reason: ReasonRevocationStoreTimeout, RetryAfter: 1}},
		{name: "the cap beats the others", err: errors.Join(timeout, ErrRevocationLimit, settling), want: limit, ok: true},
		{name: "settling beats a timeout", err: errors.Join(timeout, settling), want: settled, ok: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := ClassifyRefusal(tc.err)
			assert.Equal(t, tc.ok, ok)
			assert.Equal(t, tc.want, got)
		})
	}
}
