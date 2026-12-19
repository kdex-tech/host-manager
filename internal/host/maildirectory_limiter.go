package host

import (
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Abuse guardrail for /-/directory/credentials.
//
// Threat model. The endpoint is gated -- a caller holds
// maildirectory:<domain>:read -- so this is not the open-registration problem
// register_limiter.go solves. What it is: the one endpoint in this deployment
// that answers "is this password right", and it answers it as fast as it is
// asked. A caller with the mail server's grant (the mail server itself, a
// stolen copy of its token, or anything else that reached the control plane
// with it) could walk a domain's whole password space at HTTP speed, and each
// attempt costs this process more than a comparison: a password-less existence
// probe against the subject store -- LDAP, over the network -- and then a
// verification that fires a login-failed event to every subscribed hook, one
// goroutine and one outbound HTTP request apiece. Unthrottled, the cheapest
// request a caller can make is one of the most expensive ones we serve.
//
// So the limiter is in front of all of it, and the budget is spent before the
// probe rather than after the verdict.
//
// Shape. A token bucket per subject, and a token bucket for the endpoint. It
// is deliberately NOT a lockout: a lockout keyed on a name an attacker chooses
// is a denial-of-service primitive -- anyone holding the grant could lock a
// person out of their own submission by guessing wrong at them. A bucket
// refills, so the worst an attacker does to a third party is slow them down
// for a few seconds, and the mail server turns the 429 into a 454 that the
// client retries. Nothing here can wedge submission permanently.
const (
	// credentialSubjectRate is the sustained ceiling per subject. A submitting
	// client authenticates once per connection, so one per second is orders of
	// magnitude above any legitimate pattern while being a crawl for guessing.
	credentialSubjectRate  rate.Limit = 1
	credentialSubjectBurst int        = 10

	// credentialGlobalRate bounds the endpoint as a whole, so spraying one
	// guess each at ten thousand subjects does not escape the per-subject
	// limit. It depends on no caller-supplied value.
	credentialGlobalRate  rate.Limit = 20
	credentialGlobalBurst int        = 100

	// Advisory Retry-After values, in seconds.
	credentialSubjectRetryAfter = 5
	credentialGlobalRetryAfter  = 10

	credentialEvictionInterval    = 10 * time.Minute
	credentialEvictionMaxIdleTime = 10 * time.Minute
)

// credentialLimiter bundles the endpoint-wide and per-subject limiters.
type credentialLimiter struct {
	global *rate.Limiter

	mu         sync.Mutex
	perSubject map[string]*perSubjectEntry
	lastGC     time.Time
	nowFunc    func() time.Time // injectable for tests; defaults to time.Now
}

type perSubjectEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

func newCredentialLimiter() *credentialLimiter {
	return &credentialLimiter{
		global:     rate.NewLimiter(credentialGlobalRate, credentialGlobalBurst),
		perSubject: map[string]*perSubjectEntry{},
		nowFunc:    time.Now,
	}
}

func (cl *credentialLimiter) now() time.Time {
	if cl.nowFunc != nil {
		return cl.nowFunc()
	}
	return time.Now()
}

// allow reports whether both buckets admit one check, and spends a token in
// each only if both do.
//
// Both halves of that matter. Checking them in sequence with Allow spent the
// subject's token before the global bucket was consulted, so an endpoint-wide
// flood -- which is the global bucket's whole purpose -- drained every innocent
// subject's own allowance as a side effect, and the first thing a legitimate
// user did after the flood subsided was get throttled.
//
// Reserve and Cancel look like the fix and are not: a reservation whose time to
// act has already passed cannot be given back, which is every reservation that
// was immediately available. So each bucket is read without consuming first,
// and the tokens are spent only once both have passed. The global token is
// spent before the subject's, so that a loss of the race between the read and
// the spend costs the shared bucket rather than one user's.
//
// Idle per-subject entries are evicted periodically so a spraying caller
// cannot turn the map into the memory leak the rate limit was supposed to
// prevent -- and a request the global bucket has already refused never reaches
// the map at all, so a flood of invented addresses allocates nothing.
//
// It returns the Retry-After to send, which is the refusing bucket's.
func (cl *credentialLimiter) allow(subject string) (ok bool, retryAfter int) {
	if cl.global.Tokens() < 1 {
		return false, credentialGlobalRetryAfter
	}
	if subject == "" {
		// Nothing to key on; the global bucket is the whole limit.
		if !cl.global.Allow() {
			return false, credentialGlobalRetryAfter
		}
		return true, 0
	}

	cl.mu.Lock()
	defer cl.mu.Unlock()

	now := cl.now()
	cl.gcLocked(now)

	e, found := cl.perSubject[subject]
	if !found {
		e = &perSubjectEntry{limiter: rate.NewLimiter(credentialSubjectRate, credentialSubjectBurst)}
		cl.perSubject[subject] = e
	}
	e.lastSeen = now

	if e.limiter.Tokens() < 1 {
		return false, credentialSubjectRetryAfter
	}
	if !cl.global.Allow() {
		return false, credentialGlobalRetryAfter
	}
	if !e.limiter.Allow() {
		// Lost the race against another request for this same subject. One
		// global token is spent on a refusal, which is the direction to lose
		// in: a rate limit may admit one extra under a race, never refuse a
		// login for one.
		return false, credentialSubjectRetryAfter
	}
	return true, 0
}

// gcLocked evicts idle per-subject entries. The caller holds cl.mu.
func (cl *credentialLimiter) gcLocked(now time.Time) {
	if now.Sub(cl.lastGC) < credentialEvictionInterval {
		return
	}
	cl.lastGC = now
	for subject, e := range cl.perSubject {
		if now.Sub(e.lastSeen) > credentialEvictionMaxIdleTime {
			delete(cl.perSubject, subject)
		}
	}
}
