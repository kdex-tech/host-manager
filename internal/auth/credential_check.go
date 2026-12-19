package auth

import (
	"context"
	"fmt"

	"github.com/kdex-tech/host-manager/internal/sign"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
)

// AuthMethodSMTP labels a credential check made on behalf of the mail server.
//
// It is only ever an event label: this path mints nothing, so the value never
// reaches a token's auth_method claim. It exists so that a submission login
// shows up in the event stream as what it was rather than as a web login.
const AuthMethodSMTP AuthMethod = "smtp"

// VerifyPassword reports whether these credentials resolve, minting nothing.
//
// It is for a caller that authenticates somebody else's protocol -- SMTP
// submission -- and needs the yes or no without a token, a session or a
// refresh lineage to clean up afterwards. One SMTP AUTH per message would
// otherwise leave one orphan session per message.
//
// (false, nil) means the credentials did not resolve. It does NOT distinguish a
// wrong password from a credential backend that could not be reached, because
// the chain does not: scopeProvider.FindInternal folds a backend's transport
// failure and its explicit "these credentials are wrong" into one error, which
// LoginLocal's own comment records and leaves to the repo owner. **A caller
// that must tell those apart establishes existence first, with KnowsSubject,
// which is password-less and does distinguish** -- a known subject plus a
// false here is a wrong password, and an unknowable subject is a backend to
// defer on. That is the order internal/host's mail credential endpoint uses.
//
// An error is this deployment's own failure and not the caller's: local auth
// off, or a credential source that vouched for the login without naming a
// subject.
//
// **Enforcing login hooks do not run here.** In LoginLocal they are entangled
// with the mint -- they are passed the granted scope and the payload of the
// token about to be issued, and a veto is an OAuth error shape -- and a
// verification has neither. So a hook that refuses a login in the browser does
// not refuse a submission. What does still apply, because it is the directory's
// to report rather than the gate's, is an account's own login_disabled and a
// revoked subject; both are on the mail account endpoint, and the mail server
// checks them. A hook-based policy that must cover submission is the gap to
// close next, by factoring the gate out of the mint rather than by copying it
// here.
func (e *Exchanger) VerifyPassword(ctx context.Context, subject, password string, authMethod AuthMethod) (bool, error) {
	if e == nil || !e.config.IsAuthEnabled() {
		// A deployment fact, not anything the caller presented.
		return false, fmt.Errorf("%w: local auth not configured", ErrServerError)
	}
	if subject == "" || password == "" {
		// Not an error: an empty credential is a failed check, and SASL lets a
		// client send one.
		return false, nil
	}

	signingContext, _, err := e.findInternalWithSource(subject, password)
	if err != nil {
		e.eventDispatcher.NotifyLoginFailed(ctx, EventPayload{
			Event:      EventLoginFailed,
			Subject:    subject,
			LoginName:  subject,
			AuthMethod: string(authMethod),
			Reason:     err.Error(),
		})
		return false, nil
	}

	// FAIL CLOSED, exactly as the mint does: a source that vouched for the
	// login without naming a subject is an operator misconfiguration, and
	// half-succeeding would authenticate somebody nobody can name.
	sub, serr := signingContext.GetSubject()
	if serr != nil || sub == "" {
		logf.FromContext(ctx).Error(sign.ErrSubjectlessCredential,
			"a credential source vouched for a submission login but named no subject; "+sign.SubjectlessRemedy,
			"subject", subject, "authMethod", string(authMethod))
		return false, fmt.Errorf("%w: %w", ErrServerError, sign.ErrSubjectlessCredential)
	}

	// A subject that names a client is not a person, and a client's
	// credentials are not a mailbox's. Refused here for the same reason the
	// mint refuses it.
	if cerr := e.refuseClientNamedIdentity(sub, subject); cerr != nil {
		logf.FromContext(ctx).Error(cerr, "refusing a submission login whose subject names a client", "subject", subject)
		e.eventDispatcher.NotifyLoginFailed(ctx, EventPayload{
			Event: EventLoginFailed, Subject: sub, LoginName: subject,
			AuthMethod: string(authMethod), Reason: cerr.Error(),
		})
		return false, nil
	}

	e.eventDispatcher.NotifyLoginSuccess(ctx, EventPayload{
		Event: EventLogin, Subject: sub, LoginName: subject,
		AuthMethod: string(authMethod),
	})
	return true, nil
}
