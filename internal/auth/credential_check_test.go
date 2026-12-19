/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0
*/

package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/keys"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/require"
)

// smtpStubProvider vouches for one subject and one password, and counts how
// often it was asked -- VerifyPassword must not ask it about a credential it
// can rule out itself.
type smtpStubProvider struct {
	subject, password string
	named             string // the subject the store names, when it differs
	asked             *atomic.Int32
}

func (p smtpStubProvider) FindInternal(subject, password string) (jwt.MapClaims, error) {
	if p.asked != nil {
		p.asked.Add(1)
	}
	if subject != p.subject || password != p.password {
		// One error for a wrong password and for a store that could not be
		// reached: this fold is why the mail endpoint establishes existence
		// before it asks.
		return nil, ErrGrantFailure
	}
	named := p.named
	if named == "" {
		named = subject
	}
	return jwt.MapClaims{"sub": named}, nil
}

func (smtpStubProvider) FindInternalRolesAndEntitlements(BindingSubject, *BindingNames) ([]string, []string, error) {
	return nil, nil, nil
}

func newSMTPVerifyExchanger(t *testing.T, d *EventDispatcher, sp InternalIdentityProvider) *Exchanger {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cs := crypto.Signer(priv)
	signer, err := sign.NewSigner("test-aud", time.Hour, "test-iss", &cs, "test-kid", nil)
	require.NoError(t, err)

	cfg := Config{
		Issuer:     "test-iss",
		Audience:   "test-aud",
		Signer:     *signer,
		ActivePair: &keys.KeyPair{ActiveKey: true, KeyId: "test-kid", Private: cs},
		Clients:    map[string]AuthClient{"mail-client": {ClientID: "mail-client"}},
	}

	cm, err := cache.NewCacheManager("", "smtp-verify-test", nil)
	require.NoError(t, err)
	ex, err := NewExchanger(context.Background(), cfg, cm, sp, d)
	require.NoError(t, err)
	return ex
}

func smtpProvider(asked *atomic.Int32) smtpStubProvider {
	return smtpStubProvider{subject: "alice", password: "pw", asked: asked}
}

func TestVerifyPassword(t *testing.T) {
	ex := newSMTPVerifyExchanger(t, nil, smtpProvider(nil))
	ctx := context.Background()

	ok, err := ex.VerifyPassword(ctx, "alice", "pw", AuthMethodSMTP)
	require.NoError(t, err)
	require.True(t, ok)

	// A wrong password is (false, nil) and not an error: an error here is this
	// deployment's own failure, and a wrong password is the caller's answer.
	ok, err = ex.VerifyPassword(ctx, "alice", "nope", AuthMethodSMTP)
	require.NoError(t, err)
	require.False(t, ok)

	ok, err = ex.VerifyPassword(ctx, "ghost", "pw", AuthMethodSMTP)
	require.NoError(t, err)
	require.False(t, ok)
}

// An empty credential is ruled out without asking the store. SASL lets a
// client send one, and a credential store should not have to field it.
func TestVerifyPasswordRulesOutAnEmptyCredentialItself(t *testing.T) {
	var asked atomic.Int32
	ex := newSMTPVerifyExchanger(t, nil, smtpProvider(&asked))

	for _, c := range [][2]string{{"alice", ""}, {"", "pw"}, {"", ""}} {
		ok, err := ex.VerifyPassword(context.Background(), c[0], c[1], AuthMethodSMTP)
		require.NoError(t, err)
		require.False(t, ok)
	}
	require.Zero(t, asked.Load(), "the credential store must not be asked about an empty credential")
}

// The two deployment failures are errors rather than a false verdict, so the
// caller can defer instead of telling somebody their password is wrong.
func TestVerifyPasswordErrorsAreThisDeploymentsOwn(t *testing.T) {
	// Local auth off: no signing key, so nothing here is configured to
	// authenticate anybody.
	cm, err := cache.NewCacheManager("", "smtp-verify-unconfigured", nil)
	require.NoError(t, err)
	off, err := NewExchanger(context.Background(), Config{}, cm, smtpProvider(nil), nil)
	require.NoError(t, err)
	ok, err := off.VerifyPassword(context.Background(), "alice", "pw", AuthMethodSMTP)
	require.False(t, ok)
	require.ErrorIs(t, err, ErrServerError)

	// A nil exchanger is the same fact reached a different way.
	var nilEx *Exchanger
	ok, err = nilEx.VerifyPassword(context.Background(), "alice", "pw", AuthMethodSMTP)
	require.False(t, ok)
	require.ErrorIs(t, err, ErrServerError)

	// A credential source that vouched without naming a subject. Minting
	// fails closed on this; so does verifying, because authenticating somebody
	// nobody can name is worse than refusing a real login.
	ex := newSMTPVerifyExchanger(t, nil, subjectlessStubProvider{})
	ok, err = ex.VerifyPassword(context.Background(), "nobody@example.test", "pw", AuthMethodSMTP)
	require.False(t, ok)
	require.ErrorIs(t, err, ErrServerError)
	require.ErrorIs(t, err, sign.ErrSubjectlessCredential)
}

// A client's credentials are not a mailbox's, so a subject that names a client
// cannot authenticate a submission -- the same refusal the mint makes (#243).
func TestVerifyPasswordRefusesAClientNamedIdentity(t *testing.T) {
	ex := newSMTPVerifyExchanger(t, nil,
		smtpStubProvider{subject: "mail-client", password: "pw"})
	ok, err := ex.VerifyPassword(context.Background(), "mail-client", "pw", AuthMethodSMTP)
	require.NoError(t, err, "a refused identity is a verdict, not a deployment failure")
	require.False(t, ok)
}

// The verification is visible in the event stream as what it was. Operators
// read these to see who logged in; a submission that logged in silently, or
// logged in looking like a browser session, is a hole in that record.
func TestVerifyPasswordIsVisibleAsASubmissionLogin(t *testing.T) {
	type got struct {
		payload EventPayload
		ok      bool
	}
	seen := make(chan got, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p EventPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		seen <- got{payload: p, ok: true}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	d := NewEventDispatcher("h", []*httpEventHook{
		hookTo(t, "a", srv.URL, "login,login-failed", "advisory", nil),
	}, logr.Discard())

	ex := newSMTPVerifyExchanger(t, d, smtpProvider(nil))
	ok, err := ex.VerifyPassword(context.Background(), "alice", "pw", AuthMethodSMTP)
	require.NoError(t, err)
	require.True(t, ok)

	select {
	case g := <-seen:
		require.Equal(t, EventLogin, g.payload.Event)
		require.Equal(t, "alice", g.payload.Subject)
		require.Equal(t, string(AuthMethodSMTP), g.payload.AuthMethod,
			"a submission login must not be recorded as a web login")
	case <-time.After(2 * time.Second):
		t.Fatal("a successful verification fired no login event")
	}

	ok, err = ex.VerifyPassword(context.Background(), "alice", "wrong", AuthMethodSMTP)
	require.NoError(t, err)
	require.False(t, ok)
	select {
	case g := <-seen:
		require.Equal(t, EventLoginFailed, g.payload.Event)
		require.Equal(t, string(AuthMethodSMTP), g.payload.AuthMethod)
	case <-time.After(2 * time.Second):
		t.Fatal("a failed verification fired no login-failed event")
	}
}

// THE DOCUMENTED GAP, pinned so that closing it is a test change and not a
// surprise: an ENFORCING login hook that denies does not stop a submission
// login, because the gate is entangled with the mint (it is handed the granted
// scope and the payload of the token about to be issued) and a verification
// has neither. If this test starts failing because the deny took effect, the
// gate was factored out of the mint -- delete the test and the paragraph in
// VerifyPassword's doc comment that describes the gap.
func TestVerifyPasswordDoesNotRunEnforcingLoginHooks(t *testing.T) {
	var hit atomic.Int32
	deny := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit.Add(1)
		_, _ = w.Write([]byte(`{"ok":false,"reason":"risk"}`))
	}))
	defer deny.Close()
	d := NewEventDispatcher("h", []*httpEventHook{
		hookTo(t, "a", deny.URL, "login", "enforcing", nil),
	}, logr.Discard())

	ex := newSMTPVerifyExchanger(t, d, smtpProvider(nil))
	ok, err := ex.VerifyPassword(context.Background(), "alice", "pw", AuthMethodSMTP)
	require.NoError(t, err)
	require.True(t, ok, "the gap: an enforcing deny does not reach submission")

	// And LoginLocal on the same exchanger is refused, which is what makes the
	// gap a gap rather than a deployment with no policy.
	_, lerr := ex.LoginLocal(context.Background(), "alice", "pw", "", "mail-client", AuthMethodLocal)
	require.Error(t, lerr, "the same hook must still deny a browser login")
}
