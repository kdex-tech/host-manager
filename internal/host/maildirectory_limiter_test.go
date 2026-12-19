package host

import (
	"fmt"
	"testing"
	"time"
)

// An endpoint-wide flood must not cost innocent subjects their own allowance.
//
// Checking the two buckets in sequence with Allow spent the subject's token
// first and only then asked the global bucket, so every legitimate user who
// happened to try during a flood had their own bucket drained by requests the
// endpoint refused anyway -- and was still throttled after the flood stopped.
func TestAGlobalFloodDoesNotDrainAnInnocentSubjectsBucket(t *testing.T) {
	cl := newCredentialLimiter()

	// The flood: distinct subjects, so no per-subject bucket is what runs out.
	var refused int
	for i := range 400 {
		if ok, _ := cl.allow(fmt.Sprintf("spray-%d@example.com", i)); !ok {
			refused++
		}
	}
	if refused == 0 {
		t.Fatal("the global bucket never refused anything; the flood did not flood")
	}

	const innocent = "pierre@example.com"
	for range credentialSubjectBurst + 5 {
		if ok, retry := cl.allow(innocent); ok {
			t.Fatal("the global bucket admitted a request during the flood")
		} else if retry != credentialGlobalRetryAfter {
			t.Errorf("Retry-After is %d, want the global bucket's %d", retry, credentialGlobalRetryAfter)
		}
	}

	// Its own allowance must be untouched: an absent bucket is untouched by
	// definition, and a present one must be full.
	if e, found := cl.perSubject[innocent]; found {
		if got := e.limiter.Tokens(); got < float64(credentialSubjectBurst)-1 {
			t.Errorf("the innocent subject has %.1f tokens left of %d: the flood spent them",
				got, credentialSubjectBurst)
		}
	}

	// The property that matters: once the global bucket refills, the user who
	// did nothing wrong is served at once. With their bucket drained by the
	// flood they would have had to wait out a second per token of their own.
	time.Sleep(100 * time.Millisecond) // ~2 global tokens at 20/s
	if ok, retry := cl.allow(innocent); !ok {
		t.Errorf("an innocent subject is still throttled (Retry-After %d) after the flood subsided", retry)
	}
}

// ...and a subject that is itself the problem still runs out, with its own
// Retry-After.
func TestASubjectsOwnBucketStillRunsOut(t *testing.T) {
	cl := newCredentialLimiter()
	const subject = "target@example.com"

	var refused, retryAfter int
	for range credentialSubjectBurst + 5 {
		if ok, retry := cl.allow(subject); !ok {
			refused++
			retryAfter = retry
		}
	}
	if refused == 0 {
		t.Fatal("a subject hammering one address was never throttled")
	}
	if retryAfter != credentialSubjectRetryAfter {
		t.Errorf("Retry-After is %d, want the subject bucket's %d", retryAfter, credentialSubjectRetryAfter)
	}
}
