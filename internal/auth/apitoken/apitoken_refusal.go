package apitoken

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// RevocationStoreTimeout bounds the revocation-store work one API token
// request does while its handler holds the host's read lock: the revoke and
// mint handlers and the token endpoint's resource-PAT pre-check. A store
// that hangs past it fails the request (ReasonRevocationStoreTimeout)
// rather than pinning the lock, which would stall every other request of
// the host once a host reconfiguration waits on it.
const RevocationStoreTimeout = 5 * time.Second

// The machine-readable reasons of a refused revoke or mint, the same on
// every endpoint: the `reason` of /-/apitokens/* JSON refusals and the
// `error` extension code (RFC 6749 8.5) of the token endpoint.
const (
	// ReasonRevocationLimit: the subject is at RevocationCap
	// (ErrRevocationLimit). A 429 with no Retry-After (#261).
	ReasonRevocationLimit = "revocation_limit"
	// ReasonRevocationSettling: the key's revocation is inside its skew
	// margin (RevocationSettlingError). A 503 with the time left (#250).
	ReasonRevocationSettling = "revocation_settling"
	// ReasonRevocationContended: the subject's counter kept changing under
	// concurrent revokes (ErrRevocationContended). A 503, Retry-After 1.
	ReasonRevocationContended = "revocation_contended"
	// ReasonRevocationStoreTimeout: the revocation store did not answer
	// within RevocationStoreTimeout. A 503, Retry-After 1.
	ReasonRevocationStoreTimeout = "revocation_store_timeout"
)

// Refusal is how an endpoint answers a refused revoke or mint: its status,
// its reason, and its Retry-After in seconds (0 for none).
type Refusal struct {
	Status     int
	Reason     string
	RetryAfter int
}

// ClassifyRefusal is the one mapping from a TokenManager error to the
// refusal every endpoint answers with, and false for an error that is no
// such refusal (nil included). The cap wins when it and another refusal
// both apply (refuseMint joins them): both refuse the mint, and only the
// cap does not pass on a retry. A store timeout is a context deadline
// anywhere in err (the caller's RevocationStoreTimeout).
func ClassifyRefusal(err error) (Refusal, bool) {
	var settling *RevocationSettlingError
	switch {
	case errors.Is(err, ErrRevocationLimit):
		return Refusal{Status: http.StatusTooManyRequests, Reason: ReasonRevocationLimit}, true
	case errors.As(err, &settling):
		return Refusal{Status: http.StatusServiceUnavailable, Reason: ReasonRevocationSettling, RetryAfter: settling.RetryAfterSeconds()}, true
	case errors.Is(err, ErrRevocationContended):
		return Refusal{Status: http.StatusServiceUnavailable, Reason: ReasonRevocationContended, RetryAfter: 1}, true
	case errors.Is(err, context.DeadlineExceeded):
		return Refusal{Status: http.StatusServiceUnavailable, Reason: ReasonRevocationStoreTimeout, RetryAfter: 1}, true
	}
	return Refusal{}, false
}
