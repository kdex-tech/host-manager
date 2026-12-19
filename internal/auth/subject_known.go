package auth

import (
	"context"
	"errors"
	"fmt"
)

// ErrSubjectUnknowable means a configured Lookup cannot answer whether a
// subject exists at all -- not that it answered no.
//
// It exists because the two must not collapse. A caller that treats "I cannot
// say" as "no such subject" refuses a real person; the mail directory turns
// this error into a 503 and a deferred message, where a no would be a
// permanent refusal.
var ErrSubjectUnknowable = errors.New("subject existence is unknowable with the configured lookups")

// SubjectKnower is the optional capability of answering, WITHOUT a credential,
// whether a Lookup knows a subject.
//
// This is deliberately not ResolveClaims and deliberately not on the Lookup
// interface.
//
// Not ResolveClaims, because that answers a different question -- "what
// data-driven grants does this subject have right now" -- which a static store
// correctly has nothing to say about (#138). secretLookup returns nil there and
// that is right: its claims are already in the token, and nothing about them is
// fresh. Reading that nil as "this subject does not exist" is what made the
// mail directory 404 every user of a Secret-backed deployment. Widening
// ResolveClaims to fix it would also change what the provisioned-subject mint
// reads for ownership, which is an authorization decision and has no business
// moving for a mail feature.
//
// Not on the Lookup interface, because an interface change breaks every
// implementation and every test stub for a capability only one caller needs.
// Callers probe for it, as they already do for RoleLister and
// ResolveClaimsWithError.
type SubjectKnower interface {
	// KnowsSubject reports whether this lookup knows the subject. It returns
	// ErrSubjectUnknowable when this backend cannot answer the question, and an
	// ErrLookupUnavailable-wrapped error when it could not be reached.
	//
	// The context is the caller's: this runs on the mail directory's HTTP
	// path, which an SMTP server abandons at its own timeout, and a backend
	// that holds a socket after the caller has gone is how unauthenticated
	// inbound mail turns into leaked file descriptors here.
	KnowsSubject(ctx context.Context, subject string) (bool, error)
}

var (
	_ SubjectKnower = (*secretLookup)(nil)
	_ SubjectKnower = (*httpLookup)(nil)
	_ SubjectKnower = (*ldapLookup)(nil)
)

// KnowsSubject matches on sub or email, exactly as FindInternal does, minus the
// password check. The Secret set IS the subject set, so this lookup's no is
// definitive.
func (sl *secretLookup) KnowsSubject(ctx context.Context, subject string) (bool, error) {
	if subject == "" {
		return false, nil
	}
	for _, secret := range sl.secrets {
		if sub, ok := secret.Data["sub"]; ok && string(sub) == subject {
			return true, nil
		}
		if email, ok := secret.Data["email"]; ok && string(email) == subject {
			return true, nil
		}
	}
	return false, nil
}

// KnowsSubject asks the password-less resolve endpoint. Claims for a subject
// mean the backend knows it; no claims mean it does not.
//
// Without resolve-url there is no password-less question to ask -- the
// credential-check endpoint needs a password -- so this backend cannot answer
// rather than answering no.
func (hl *httpLookup) KnowsSubject(ctx context.Context, subject string) (bool, error) {
	if hl.resolveURL == "" {
		return false, ErrSubjectUnknowable
	}
	claims, err := hl.resolveClaims(ctx, subject)
	if err != nil {
		return false, fmt.Errorf("%w: httpLookup: %w", ErrLookupUnavailable, err)
	}
	return len(claims) > 0, nil
}

// KnowsSubject searches the directory with the service account and stops short
// of the user bind.
//
// FindInternal's steps 1 to 3 -- dial, bind as the service account, search for
// the subject -- establish existence and need no credential of the user's; only
// step 4's bind does. So this is a real answer rather than a shrug, and the
// failure classification is FindInternal's, for its reasons: a search failure
// is not a nonexistent user.
func (ll *ldapLookup) KnowsSubject(ctx context.Context, subject string) (bool, error) {
	if subject == "" {
		return false, nil
	}
	// The same dial, the same service bind and the same search FindInternal
	// runs, from the same code: when these were written twice, a change to the
	// filter, the base DN, the scope or the timeouts would have made mail
	// disagree with the browser about who exists, and nothing would have
	// failed to compile.
	l, release, err := ll.dialBound(ctx)
	if err != nil {
		return false, err
	}
	defer release()

	// Only the DN is needed, and asking for no other attributes keeps a
	// subject's profile out of a question that is about existence.
	entry, err := ll.searchSubject(l, subject, []string{"dn"})
	if err != nil {
		return false, err
	}
	// Exactly FindInternal's test: more than one match is ambiguous, and
	// ambiguous is not a subject.
	return entry != nil, nil
}

// KnowsSubject asks each configured Lookup in turn and fails CLOSED toward
// deferral.
//
//   - Any lookup that knows the subject settles it: true.
//   - A lookup that could not be reached settles it too, as an error: the
//     subject may well exist, and the caller must retry rather than conclude.
//   - Otherwise the answer is no -- but only if every lookup could actually
//     answer the question. If any could not, the honest answer is
//     ErrSubjectUnknowable, because a backend that cannot be asked may hold the
//     subject.
func (rp *scopeProvider) KnowsSubject(ctx context.Context, subject string) (bool, error) {
	if subject == "" {
		return false, nil
	}
	unknowable := false
	for _, lookup := range rp.lookups {
		// A checked assertion, not a bare one: a Lookup from outside this
		// package (or a test stub) need not implement the capability, and a
		// panic in a mail lookup would take the host down.
		knower, ok := lookup.(SubjectKnower)
		if !ok {
			unknowable = true
			continue
		}
		known, err := knower.KnowsSubject(ctx, subject)
		switch {
		case errors.Is(err, ErrSubjectUnknowable):
			unknowable = true
		case err != nil:
			return false, err
		case known:
			return true, nil
		}
	}
	if unknowable {
		return false, ErrSubjectUnknowable
	}
	return false, nil
}

// KnowsSubject answers through the identity provider when it can.
//
// A provider that does not implement the capability -- a test stub, or a
// provider written before it existed -- yields ErrSubjectUnknowable rather than
// a confident no, for the reason this whole file exists: a wrong no refuses a
// real person's mail.
func (e *Exchanger) KnowsSubject(ctx context.Context, subject string) (bool, error) {
	if e == nil || e.sp == nil || subject == "" {
		return false, ErrSubjectUnknowable
	}
	if knower, ok := e.sp.(SubjectKnower); ok {
		return knower.KnowsSubject(ctx, subject)
	}
	return false, ErrSubjectUnknowable
}
