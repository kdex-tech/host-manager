package host

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"github.com/golang-jwt/jwt/v5"
	"github.com/kdex-tech/host-manager/internal/auth"
	"github.com/kdex-tech/host-manager/internal/auth/apitoken"
	"github.com/kdex-tech/host-manager/internal/cache"
	"github.com/kdex-tech/host-manager/internal/keys"
	"github.com/kdex-tech/host-manager/internal/mail"
	ko "github.com/kdex-tech/host-manager/internal/openapi"
	"github.com/kdex-tech/host-manager/internal/sign"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

// The mail directory answers an SMTP server mid-transaction, so the tests
// below are mostly about which status code a given unknown is: a 404 refuses
// the mail for good, and anything we are merely unsure about must not be one.

const mailTestDoc = `
domains:
  example.com:
    mailbox: Inbox
    localpart_catchall_separators: ["+"]
    addresses:
      abuse:
        account: ops@example.com
        mailbox: Abuse
    aliases:
      team:
        allow_msg_from: true
        members:
          - address: pierre@example.com
            account: pierre@example.com
  tagged.example:
    catchall: catchall@tagged.example
  suspended.example:
    disabled: true
accounts:
  ops@example.com:
    login_disabled: "role account"
    fromid_login_addresses: [ops@example.com]
`

// mailIDP is the subject store: it knows the subjects in claims, reports an
// outage when err is set, and refuses to answer the question at all when
// unknowable is set (a backend with no password-less lookup).
type mailIDP struct {
	claims     map[string]jwt.MapClaims
	err        error
	unknowable bool
	// lookups counts KnowsSubject calls, so a test can assert that a request
	// refused up front never reached the subject store.
	lookups *int
}

func (mailIDP) FindInternal(string, string) (jwt.MapClaims, error) { return nil, nil }

func (mailIDP) FindInternalRolesAndEntitlements(auth.BindingSubject, *auth.BindingNames) ([]string, []string, error) {
	return nil, nil, nil
}

func (m mailIDP) KnowsSubject(ctx context.Context, subject string) (bool, error) {
	if m.lookups != nil {
		*m.lookups++
	}
	if m.err != nil {
		return false, m.err
	}
	if m.unknowable {
		return false, auth.ErrSubjectUnknowable
	}
	_, ok := m.claims[subject]
	return ok, nil
}

// claimlessIDP is a Secret-backed store's shape: it knows subjects but
// supplies no data-driven claims for them. Reading its empty claims as "no
// such subject" is the bug KnowsSubject exists to prevent, so the fixture
// below asserts a person still resolves.
type claimlessIDP struct{ subjects []string }

func (claimlessIDP) FindInternal(string, string) (jwt.MapClaims, error) { return nil, nil }

func (claimlessIDP) FindInternalRolesAndEntitlements(auth.BindingSubject, *auth.BindingNames) ([]string, []string, error) {
	return nil, nil, nil
}

func (claimlessIDP) ResolveClaimsWithError(string) (jwt.MapClaims, error) { return nil, nil }

func (c claimlessIDP) KnowsSubject(ctx context.Context, subject string) (bool, error) {
	return slices.Contains(c.subjects, subject), nil
}

// capabilityLessIDP implements neither, which must defer rather than refuse.
type capabilityLessIDP struct{}

func (capabilityLessIDP) FindInternal(string, string) (jwt.MapClaims, error) { return nil, nil }

func (capabilityLessIDP) FindInternalRolesAndEntitlements(auth.BindingSubject, *auth.BindingNames) ([]string, []string, error) {
	return nil, nil, nil
}

type mailFixture struct {
	hh  *HostHandler
	mux *http.ServeMux
	tm  *apitoken.TokenManager
}

func newMailFixture(t *testing.T, idp auth.InternalIdentityProvider) *mailFixture {
	t.Helper()
	cm, err := cache.NewCacheManager("", "mail-directory-test", nil)
	require.NoError(t, err)

	hh := NewHostHandler(nil, "test-host", "default", logr.Discard(), cm)
	hh.scheme = "https"
	hh.host = &kdexv1alpha1.KDexHostSpec{Routing: kdexv1alpha1.Routing{Domains: []string{"mail.example"}}}
	hh.authChecker = auth.NewAuthorizationChecker(nil, logr.Discard())

	tm, err := apitoken.NewTokenManager("https://mail.example",
		apitoken.GenerateDevmodeKeyPair(), cm.GetCache("revocation", cache.CacheOptions{}))
	require.NoError(t, err)
	hh.authConfig = &auth.Config{TokenManager: tm}

	// The exchanger is given a signing key because the credential endpoint
	// refuses to verify anything when local auth is not configured, and
	// "configured" means there is a key to sign with. Nothing here mints a
	// token; the key is what makes the check reachable.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cs := crypto.Signer(priv)
	signer, err := sign.NewSigner("mail-test", time.Hour, "https://mail.example", &cs, "mail-kid", nil)
	require.NoError(t, err)
	ex, err := auth.NewExchanger(t.Context(), auth.Config{
		Issuer:     "https://mail.example",
		Audience:   "mail-test",
		Signer:     *signer,
		ActivePair: &keys.KeyPair{ActiveKey: true, KeyId: "mail-kid", Private: cs},
	}, cm, idp, nil)
	require.NoError(t, err)
	hh.authExchanger = ex

	dir, err := mail.Load(corev1.Secret{Data: map[string][]byte{mail.DirectoryKey: []byte(mailTestDoc)}})
	require.NoError(t, err)
	hh.SetMailDirectory(dir)

	f := &mailFixture{hh: hh, mux: http.NewServeMux(), tm: tm}
	paths := map[string]ko.PathInfo{}
	hh.mailDirectoryHandler(f.mux, paths)
	for _, p := range []string{mailDirectoryDomainPath, mailDirectoryAddressPath, mailDirectoryAccountPath, mailDirectoryCredentialsPath} {
		require.Contains(t, paths, p, "endpoint must be registered in the OpenAPI document")
	}
	return f
}

// get issues a request as a caller holding held. A nil held is an
// unauthenticated caller.
func (f *mailFixture) get(t *testing.T, target string, held []string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("GET", target, nil)
	if held != nil {
		req = req.WithContext(auth.SetAuthContext(req.Context(),
			auth.AuthContext{"sub": "smtp", "entitlements": held}))
	}
	rr := httptest.NewRecorder()
	f.mux.ServeHTTP(rr, req)
	var body map[string]any
	if rr.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &body))
	}
	return rr.Code, body
}

func exampleGrant() []string { return []string{"maildirectory:example.com:read"} }

func TestMailDomain(t *testing.T) {
	f := newMailFixture(t, mailIDP{})

	code, body := f.get(t, mailDirectoryDomainPath+"?domain=example.com", exampleGrant())
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "example.com", body["domain"])
	require.Equal(t, []any{"+"}, body["localpart_catchall_separators"])
	// omitempty: a domain that is not disabled says nothing rather than false.
	require.NotContains(t, body, "disabled")

	// A domain we do not host is a 404, which is what lets the SMTP server
	// tell a relay attempt from one of its own recipients.
	code, _ = f.get(t, mailDirectoryDomainPath+"?domain=nope.example",
		[]string{"maildirectory:nope.example:read"})
	require.Equal(t, http.StatusNotFound, code)

	code, _ = f.get(t, mailDirectoryDomainPath, exampleGrant())
	require.Equal(t, http.StatusBadRequest, code)
}

// A disabled domain must answer 200 with disabled set, NOT 404: the SMTP
// server refuses temporarily for a suspended tenant and permanently for one
// that does not exist.
func TestMailDomainDisabled(t *testing.T) {
	f := newMailFixture(t, mailIDP{})
	code, body := f.get(t, mailDirectoryDomainPath+"?domain=suspended.example",
		[]string{"maildirectory:suspended.example:read"})
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, true, body["disabled"])
}

func TestMailDomainCaseAndGrant(t *testing.T) {
	f := newMailFixture(t, mailIDP{})

	// A caller may send the domain in any case; the grant is on the lowercase
	// name, as entitlement values are case-folded anyway.
	code, body := f.get(t, mailDirectoryDomainPath+"?domain=EXAMPLE.COM", exampleGrant())
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "example.com", body["domain"])
}

func TestMailDomainDKIM(t *testing.T) {
	doc := "domains:\n  example.com:\n    dkim:\n      - selector: 2026a\n        hash: sha256\n        header_relaxed: true\n        private_key_ref: k.pem\n"
	dir, err := mail.Load(corev1.Secret{Data: map[string][]byte{
		mail.DirectoryKey: []byte(doc),
		"k.pem":           []byte("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"),
	}})
	require.NoError(t, err)

	f := newMailFixture(t, mailIDP{})
	f.hh.SetMailDirectory(dir)

	code, body := f.get(t, mailDirectoryDomainPath+"?domain=example.com", exampleGrant())
	require.Equal(t, http.StatusOK, code)
	keys, ok := body["dkim"].([]any)
	require.True(t, ok, "dkim: %#v", body["dkim"])
	require.Len(t, keys, 1)
	sel := keys[0].(map[string]any)
	require.Equal(t, "2026a", sel["selector"])
	require.Equal(t, true, sel["header_relaxed"])
	// The selector metadata is routing-ish and rides on :read. The key does
	// not -- see the next test.
	require.NotContains(t, sel, "private_key_pem",
		"an ordinary domain lookup must not carry a signing key: the mail server makes this call on the inbound path, once per recipient domain, and caches what comes back")
}

// A DKIM private key is the authority to BE the domain, and it is no longer
// one of the things maildirectory:<domain>:read answers.
//
// Two gates, because each catches a different mistake. The query flag stops a
// caller that does not sign from carrying keys it never asked for -- which is
// what the mail server's recipient path was doing, on every RCPT TO. The verb
// stops a caller that asks anyway from getting them on the strength of a grant
// that was only ever meant to answer where mail goes.
func TestMailDomainDKIMKeysAreOptInAndSeparatelyGated(t *testing.T) {
	f := newMailFixture(t, mailIDP{})
	f.hh.SetMailDirectory(dkimTestDirectory(t))

	const target = mailDirectoryDomainPath + "?domain=example.com&dkim=1"

	// Asking without the verb is refused outright. NOT answered without keys:
	// mail that leaves unsigned because a grant was missed fails DMARC at the
	// far end, days later, as somebody else's bounce. Fail where it is cheap
	// to read.
	code, _ := f.get(t, target, exampleGrant())
	require.Equal(t, http.StatusForbidden, code)

	// The dkim verb alone is not the read verb either: the gate is still per
	// domain and per verb.
	code, _ = f.get(t, mailDirectoryDomainPath+"?domain=example.com",
		[]string{"maildirectory:example.com:dkim"})
	require.Equal(t, http.StatusForbidden, code)

	code, body := f.get(t, target,
		[]string{"maildirectory:example.com:read", "maildirectory:example.com:dkim"})
	require.Equal(t, http.StatusOK, code)
	sel := body["dkim"].([]any)[0].(map[string]any)
	require.Equal(t, "2026a", sel["selector"])
	require.Contains(t, sel["private_key_pem"], "BEGIN PRIVATE KEY")
}

func dkimTestDirectory(t *testing.T) *mail.Directory {
	t.Helper()
	doc := "domains:\n  example.com:\n    dkim:\n      - selector: 2026a\n        hash: sha256\n        header_relaxed: true\n        private_key_ref: k.pem\n"
	dir, err := mail.Load(corev1.Secret{Data: map[string][]byte{
		mail.DirectoryKey: []byte(doc),
		"k.pem":           []byte("-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n"),
	}})
	require.NoError(t, err)
	return dir
}

// The whole point of the design: a person's address resolves with no mail
// configuration naming them, because the subject store is the authority.
func TestMailAddressFromSubjectStore(t *testing.T) {
	f := newMailFixture(t, mailIDP{claims: map[string]jwt.MapClaims{
		"pierre@example.com": {"email": "pierre@example.com"},
	}})

	code, body := f.get(t, mailDirectoryAddressPath+"?addr=pierre@example.com", exampleGrant())
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "pierre@example.com", body["canonical_address"])
	require.Equal(t, "pierre@example.com", body["account"])
	require.Equal(t, "Inbox", body["mailbox"], "the domain's default mailbox applies")
	require.NotContains(t, body, "alias")

	// A localpart nobody owns, in a domain with no catchall, does not exist.
	code, _ = f.get(t, mailDirectoryAddressPath+"?addr=ghost@example.com", exampleGrant())
	require.Equal(t, http.StatusNotFound, code)
}

// The separator is applied before the identity lookup: the subject store
// knows the person, not their tags.
func TestMailAddressCanonicalization(t *testing.T) {
	f := newMailFixture(t, mailIDP{claims: map[string]jwt.MapClaims{
		"pierre@example.com": {"email": "pierre@example.com"},
	}})
	for _, addr := range []string{"pierre+lists@example.com", "Pierre@example.com", "PIERRE+Lists@EXAMPLE.com"} {
		// url.QueryEscape, not the raw string: a '+' in a query value means a
		// space. The client encodes properly, and so must this test.
		code, body := f.get(t, mailDirectoryAddressPath+"?addr="+url.QueryEscape(addr), exampleGrant())
		require.Equal(t, http.StatusOK, code, addr)
		require.Equal(t, "pierre@example.com", body["canonical_address"], addr)
	}
}

func TestMailAddressConfigured(t *testing.T) {
	f := newMailFixture(t, mailIDP{})
	code, body := f.get(t, mailDirectoryAddressPath+"?addr=abuse@example.com", exampleGrant())
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "ops@example.com", body["account"])
	require.Equal(t, "Abuse", body["mailbox"])
}

// An alias is written down on purpose, so it wins over a subject of the same
// name -- otherwise a new person could silently take a list's mail.
func TestMailAddressAliasBeatsSubject(t *testing.T) {
	f := newMailFixture(t, mailIDP{claims: map[string]jwt.MapClaims{
		"team@example.com": {"email": "team@example.com"},
	}})
	code, body := f.get(t, mailDirectoryAddressPath+"?addr=team@example.com", exampleGrant())
	require.Equal(t, http.StatusOK, code)
	require.NotContains(t, body, "account")
	alias, ok := body["alias"].(map[string]any)
	require.True(t, ok, "alias: %#v", body["alias"])
	require.Equal(t, "team", alias["localpart"])
	require.Equal(t, "example.com", alias["domain"])
	require.Equal(t, true, alias["allow_msg_from"])
	require.Len(t, alias["members"], 1)
}

func TestMailAddressCatchall(t *testing.T) {
	f := newMailFixture(t, mailIDP{})
	code, body := f.get(t, mailDirectoryAddressPath+"?addr=anything@tagged.example",
		[]string{"maildirectory:tagged.example:read"})
	require.Equal(t, http.StatusOK, code)
	// The canonical address is the catchall's own, which is what makes every
	// unmatched localpart converge on one corpus row rather than one each.
	require.Equal(t, "@tagged.example", body["canonical_address"])
	require.Equal(t, "catchall@tagged.example", body["account"])
}

// The case this endpoint exists to get right: the subject store is down. A
// 404 would refuse the mail for good; a 503 makes the sender retry.
func TestMailAddressSubjectStoreOutageDefers(t *testing.T) {
	f := newMailFixture(t, mailIDP{err: errors.New("lookup unavailable")})
	code, _ := f.get(t, mailDirectoryAddressPath+"?addr=pierre@example.com", exampleGrant())
	require.Equal(t, http.StatusServiceUnavailable, code)
}

// ...but a configured address must still answer during that outage: it does
// not depend on the subject store at all.
func TestMailAddressConfiguredSurvivesOutage(t *testing.T) {
	f := newMailFixture(t, mailIDP{err: errors.New("lookup unavailable")})
	code, body := f.get(t, mailDirectoryAddressPath+"?addr=abuse@example.com", exampleGrant())
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "ops@example.com", body["account"])
}

func TestMailAddressMalformed(t *testing.T) {
	f := newMailFixture(t, mailIDP{})
	for _, addr := range []string{"", "nodomain", "@example.com", "pierre@"} {
		code, _ := f.get(t, mailDirectoryAddressPath+"?addr="+url.QueryEscape(addr), exampleGrant())
		require.Equal(t, http.StatusBadRequest, code, addr)
	}
}

func TestMailAccount(t *testing.T) {
	f := newMailFixture(t, mailIDP{claims: map[string]jwt.MapClaims{
		"pierre@example.com": {"email": "pierre@example.com"},
	}})

	// A configured account carries its policy.
	code, body := f.get(t, mailDirectoryAccountPath+"?name=ops@example.com", exampleGrant())
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "role account", body["login_disabled"])
	require.Equal(t, []any{"ops@example.com"}, body["fromid_login_addresses"])

	// A person with no configured policy exists and is not disabled.
	code, body = f.get(t, mailDirectoryAccountPath+"?name=pierre@example.com", exampleGrant())
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "pierre@example.com", body["name"])
	require.NotContains(t, body, "login_disabled")

	code, _ = f.get(t, mailDirectoryAccountPath+"?name=ghost@example.com", exampleGrant())
	require.Equal(t, http.StatusNotFound, code)

	code, _ = f.get(t, mailDirectoryAccountPath, exampleGrant())
	require.Equal(t, http.StatusBadRequest, code)
}

// One revocation, in one place, must stop submission too -- rather than
// leaving a second switch for an operator to remember.
func TestMailAccountRevokedSubjectCannotSubmit(t *testing.T) {
	f := newMailFixture(t, mailIDP{claims: map[string]jwt.MapClaims{
		"pierre@example.com": {"email": "pierre@example.com"},
	}})
	require.NoError(t, f.tm.RevokeSubject(t.Context(), "pierre@example.com", time.Hour))

	code, body := f.get(t, mailDirectoryAccountPath+"?name=pierre@example.com", exampleGrant())
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "subject revoked", body["login_disabled"])
}

func TestMailAccountStoreOutageDefers(t *testing.T) {
	f := newMailFixture(t, mailIDP{err: errors.New("lookup unavailable")})
	code, _ := f.get(t, mailDirectoryAccountPath+"?name=pierre@example.com", exampleGrant())
	require.Equal(t, http.StatusServiceUnavailable, code)
}

// Every endpoint is gated, and the gate runs BEFORE the lookup so a denial
// never reveals whether we host the domain.
func TestMailDirectoryGate(t *testing.T) {
	f := newMailFixture(t, mailIDP{claims: map[string]jwt.MapClaims{
		"pierre@example.com": {"email": "pierre@example.com"},
	}})

	targets := []string{
		mailDirectoryDomainPath + "?domain=example.com",
		mailDirectoryAddressPath + "?addr=pierre@example.com",
		mailDirectoryAccountPath + "?name=pierre@example.com",
	}
	for _, target := range targets {
		code, _ := f.get(t, target, nil)
		require.Equal(t, http.StatusUnauthorized, code, "unauthenticated: %s", target)

		code, _ = f.get(t, target, []string{"maildirectory:other.example:read"})
		require.Equal(t, http.StatusForbidden, code, "wrong domain: %s", target)

		code, _ = f.get(t, target, []string{"maildirectory:example.com:write"})
		require.Equal(t, http.StatusForbidden, code, "wrong verb: %s", target)
	}

	// A domain we do not host answers the same 403 as one we do when the
	// caller lacks the grant: the gate cannot be used to enumerate domains.
	code, _ := f.get(t, mailDirectoryDomainPath+"?domain=secret.example", exampleGrant())
	require.Equal(t, http.StatusForbidden, code)
}

// A deployment with no mail directory registers the endpoints and DEFERS the
// questions only the directory can answer -- it does not refuse them.
//
// This asserted 404 until it was tested against a live gateway. The reasoning
// then was "404 rather than 500 on a nil directory", which is right about the
// 500 and wrong about the 404: on this endpoint a 404 is FINAL. The SMTP caller
// turns it into a 5xx and the sender never retries, so a gateway whose mail
// Secret was missing, malformed or merely not reconciled yet bounced mail for
// domains it really does serve -- permanently, and visibly nowhere but the
// sender's inbox. That contradicted this file's own stated contract
// (mailDirectoryHandler: "a directory that cannot answer returns 503").
//
// An ACCOUNT is different and still answers 200: whether an account exists is
// the subject store's fact, and the directory only adds optional policy. That
// distinction was the original test's real finding and it is kept.
func TestMailDirectoryAbsent(t *testing.T) {
	f := newMailFixture(t, mailIDP{claims: map[string]jwt.MapClaims{
		"pierre@example.com": {"email": "pierre@example.com"},
	}})
	f.hh.SetMailDirectory(nil)

	// Deferred, not refused: the sender retries and the mail survives.
	code, _ := f.get(t, mailDirectoryDomainPath+"?domain=example.com", exampleGrant())
	require.Equal(t, http.StatusServiceUnavailable, code,
		"an absent directory must defer; 404 is final and would bounce mail for a domain we may well serve")
	code, _ = f.get(t, mailDirectoryAddressPath+"?addr=pierre@example.com", exampleGrant())
	require.Equal(t, http.StatusServiceUnavailable, code,
		"an absent directory must defer; 404 here permanently refuses the recipient")

	// An account is still answerable: it is the subject store's fact, not the
	// directory's. This must NOT become a 503 along with the others.
	code, body := f.get(t, mailDirectoryAccountPath+"?name=pierre@example.com", exampleGrant())
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, "pierre@example.com", body["name"])

	// And the gate still runs first, so deferring leaks nothing: an
	// unauthenticated or wrongly-scoped caller cannot use the 503 to learn that
	// this deployment has no directory.
	code, _ = f.get(t, mailDirectoryDomainPath+"?domain=example.com", nil)
	require.Equal(t, http.StatusUnauthorized, code)
	code, _ = f.get(t, mailDirectoryDomainPath+"?domain=example.com", []string{"maildirectory:other.example:read"})
	require.Equal(t, http.StatusForbidden, code)
}

func TestSplitMailAddress(t *testing.T) {
	cases := []struct {
		in, lp, dom string
		ok          bool
	}{
		{in: "pierre@example.com", lp: "pierre", dom: "example.com", ok: true},
		{in: "pierre@EXAMPLE.COM", lp: "pierre", dom: "example.com", ok: true},
		// A quoted localpart may legitimately contain '@', so the split is on
		// the last one.
		{in: `"a@b"@example.com`, lp: `"a@b"`, dom: "example.com", ok: true},
		{in: "nodomain"},
		{in: "@example.com"},
		{in: "pierre@"},
		{in: ""},
	}
	for _, tc := range cases {
		lp, dom, ok := splitMailAddress(tc.in)
		if ok != tc.ok || lp != tc.lp || dom != tc.dom {
			t.Errorf("splitMailAddress(%q) = %q, %q, %v; want %q, %q, %v", tc.in, lp, dom, ok, tc.lp, tc.dom, tc.ok)
		}
	}
}

// The case that made this a bug rather than a footnote: this appliance's only
// backend is subject Secrets (scripts/add-user.py), which supply no
// data-driven claims. A person must still resolve.
func TestMailAddressClaimlessSubjectStore(t *testing.T) {
	f := newMailFixture(t, claimlessIDP{subjects: []string{"pierre@example.com"}})

	code, body := f.get(t, mailDirectoryAddressPath+"?addr=pierre@example.com", exampleGrant())
	require.Equal(t, http.StatusOK, code, "a Secret-backed subject must resolve without claims")
	require.Equal(t, "pierre@example.com", body["account"])

	code, _ = f.get(t, mailDirectoryAddressPath+"?addr=ghost@example.com", exampleGrant())
	require.Equal(t, http.StatusNotFound, code, "and an unknown one is still a definite no")
}

// A backend that cannot answer the question is not a backend answering no: it
// defers, so a person whose store we cannot interrogate keeps their mail.
func TestMailAddressUnknowableDefers(t *testing.T) {
	f := newMailFixture(t, mailIDP{unknowable: true})
	code, _ := f.get(t, mailDirectoryAddressPath+"?addr=pierre@example.com", exampleGrant())
	require.Equal(t, http.StatusServiceUnavailable, code)

	code, _ = f.get(t, mailDirectoryAccountPath+"?name=pierre@example.com", exampleGrant())
	require.Equal(t, http.StatusServiceUnavailable, code)

	// A configured address needs no subject store, so it still answers.
	code, _ = f.get(t, mailDirectoryAddressPath+"?addr=abuse@example.com", exampleGrant())
	require.Equal(t, http.StatusOK, code)
}

// A provider predating the capability, or a stub that never gained it, must
// defer rather than refuse everyone.
func TestMailAddressProviderWithoutCapabilityDefers(t *testing.T) {
	f := newMailFixture(t, capabilityLessIDP{})
	code, _ := f.get(t, mailDirectoryAddressPath+"?addr=pierre@example.com", exampleGrant())
	require.Equal(t, http.StatusServiceUnavailable, code)
}

// --- credentials

// mailCredIDP is a subject store that can also check a password, which the
// others cannot: mailIDP answers FindInternal with (nil, nil), the shape of a
// store that vouched for a login and named nobody.
type mailCredIDP struct {
	mailIDP
	passwords map[string]string
}

func (m mailCredIDP) FindInternal(subject, password string) (jwt.MapClaims, error) {
	want, ok := m.passwords[subject]
	if !ok || password == "" || password != want {
		// One error for both, which is the fold this endpoint works around by
		// establishing existence before it asks.
		return nil, errors.New("credentials did not resolve")
	}
	return jwt.MapClaims{"sub": subject, "email": subject}, nil
}

func credIDP() mailCredIDP {
	return mailCredIDP{
		mailIDP: mailIDP{claims: map[string]jwt.MapClaims{
			"pierre@example.com": {"email": "pierre@example.com"},
		}},
		passwords: map[string]string{"pierre@example.com": "correct horse"},
	}
}

// post issues a credential check as a caller holding held.
func (f *mailFixture) post(t *testing.T, target string, held []string, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest("POST", target, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if held != nil {
		req = req.WithContext(auth.SetAuthContext(req.Context(),
			auth.AuthContext{"sub": "smtp", "entitlements": held}))
	}
	rr := httptest.NewRecorder()
	f.mux.ServeHTTP(rr, req)
	var reply map[string]any
	if rr.Code == http.StatusOK {
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &reply))
	}
	return rr.Code, reply
}

func TestMailCredentialsVerified(t *testing.T) {
	f := newMailFixture(t, credIDP())
	code, body := f.post(t, mailDirectoryCredentialsPath, exampleGrant(),
		`{"addr":"pierre@example.com","password":"correct horse"}`)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, true, body["ok"])
	require.Equal(t, "pierre@example.com", body["account"])
}

// A wrong password is 200 {ok:false} and not a status, because the caller has
// to tell it apart from a store it could not reach -- which is a 503 -- and
// mapping either onto 401 would make them the same answer.
func TestMailCredentialsWrongPasswordIsAVerdictNotAStatus(t *testing.T) {
	f := newMailFixture(t, credIDP())
	code, body := f.post(t, mailDirectoryCredentialsPath, exampleGrant(),
		`{"addr":"pierre@example.com","password":"wrong"}`)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, false, body["ok"])
	require.NotContains(t, body, "account", "a failed check names nobody")

	// An empty password is a failed check and not a bad request: SASL lets a
	// client send one.
	code, body = f.post(t, mailDirectoryCredentialsPath, exampleGrant(),
		`{"addr":"pierre@example.com","password":""}`)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, false, body["ok"])
}

// Three things cannot log in, and all three are 404 rather than a wrong
// password: nobody owns the address, it is a list, or it is a configured
// address that routes mail but is nobody's credential.
func TestMailCredentialsWhatCannotLogIn(t *testing.T) {
	f := newMailFixture(t, credIDP())
	for _, addr := range []string{"ghost@example.com", "team@example.com", "abuse@example.com"} {
		code, _ := f.post(t, mailDirectoryCredentialsPath, exampleGrant(),
			`{"addr":"`+addr+`","password":"correct horse"}`)
		require.Equal(t, http.StatusNotFound, code, addr)
	}

	// Nor a domain we do not host, even with a grant for it.
	code, _ := f.post(t, mailDirectoryCredentialsPath, []string{"maildirectory:elsewhere.test:read"},
		`{"addr":"pierre@elsewhere.test","password":"correct horse"}`)
	require.Equal(t, http.StatusNotFound, code)
}

// The case this ordering exists for. The subject store is down, so whether
// this person exists is unknown -- and an unknown existence must not be
// reported as a wrong password, which would tell the user to change it.
func TestMailCredentialsOutageDefersRatherThanRefusing(t *testing.T) {
	idp := credIDP()
	idp.mailIDP.err = errors.New("lookup unavailable")
	f := newMailFixture(t, idp)
	code, _ := f.post(t, mailDirectoryCredentialsPath, exampleGrant(),
		`{"addr":"pierre@example.com","password":"correct horse"}`)
	require.Equal(t, http.StatusServiceUnavailable, code)

	// A backend with no password-less lookup cannot answer the existence
	// question either, and is treated the same way.
	idp = credIDP()
	idp.mailIDP.unknowable = true
	f = newMailFixture(t, idp)
	code, _ = f.post(t, mailDirectoryCredentialsPath, exampleGrant(),
		`{"addr":"pierre@example.com","password":"correct horse"}`)
	require.Equal(t, http.StatusServiceUnavailable, code)
}

// A credential source that vouches for a login without naming a subject is an
// operator misconfiguration, and must not authenticate somebody nobody can
// name.
func TestMailCredentialsSubjectlessSourceIsRefused(t *testing.T) {
	f := newMailFixture(t, mailIDP{claims: map[string]jwt.MapClaims{
		"pierre@example.com": {"email": "pierre@example.com"},
	}})
	code, _ := f.post(t, mailDirectoryCredentialsPath, exampleGrant(),
		`{"addr":"pierre@example.com","password":"anything"}`)
	require.Equal(t, http.StatusServiceUnavailable, code)
}

// The localpart is canonicalized before the lookup, so a tagged address logs
// in as the person who owns it -- the subject store knows the person, not
// their tags.
func TestMailCredentialsCanonicalizesTheLoginAddress(t *testing.T) {
	f := newMailFixture(t, credIDP())
	code, body := f.post(t, mailDirectoryCredentialsPath, exampleGrant(),
		`{"addr":"pierre+phone@example.com","password":"correct horse"}`)
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, true, body["ok"])
	require.Equal(t, "pierre@example.com", body["account"], "the account is the person's, not the tag's")
}

func TestMailCredentialsGate(t *testing.T) {
	f := newMailFixture(t, credIDP())
	const body = `{"addr":"pierre@example.com","password":"correct horse"}`

	code, _ := f.post(t, mailDirectoryCredentialsPath, nil, body)
	require.Equal(t, http.StatusUnauthorized, code)

	code, _ = f.post(t, mailDirectoryCredentialsPath, []string{"maildirectory:other.example:read"}, body)
	require.Equal(t, http.StatusForbidden, code)

	code, _ = f.post(t, mailDirectoryCredentialsPath, []string{"maildirectory:example.com:write"}, body)
	require.Equal(t, http.StatusForbidden, code)
}

func TestMailCredentialsMalformed(t *testing.T) {
	f := newMailFixture(t, credIDP())
	for _, body := range []string{"", "not json", `{"addr":"nodomain","password":"x"}`, `{"addr":"","password":"x"}`} {
		code, _ := f.post(t, mailDirectoryCredentialsPath, exampleGrant(), body)
		require.Equal(t, http.StatusBadRequest, code, body)
	}
}

// The endpoint is a POST so the password is in the body. A GET must not work
// at all, or a credential would end up in access logs and shell history.
func TestMailCredentialsRefusesAGet(t *testing.T) {
	f := newMailFixture(t, credIDP())
	req := httptest.NewRequest("GET", mailDirectoryCredentialsPath+"?addr=pierre@example.com&password=correct+horse", nil)
	req = req.WithContext(auth.SetAuthContext(req.Context(),
		auth.AuthContext{"sub": "smtp", "entitlements": exampleGrant()}))
	rr := httptest.NewRecorder()
	f.mux.ServeHTTP(rr, req)
	require.Equal(t, http.StatusMethodNotAllowed, rr.Code)
}

// The credential endpoint is the one place here that answers "is this password
// right", and before this it answered as fast as it was asked. Every answer
// costs a network round trip to the subject store and a login event fanned out
// to every subscribed hook, so the cheapest request a caller could make was
// one of the most expensive ones we serve.
//
// The budget is spent in front of all that: a throttled check never reaches
// the subject store at all.
func TestMailCredentialsAreRateLimited(t *testing.T) {
	var lookups int
	idp := credIDP()
	idp.mailIDP.lookups = &lookups
	f := newMailFixture(t, idp)

	const body = `{"addr":"pierre@example.com","password":"wrong"}`
	for i := range credentialSubjectBurst {
		code, _ := f.post(t, mailDirectoryCredentialsPath, exampleGrant(), body)
		require.Equal(t, http.StatusOK, code, "attempt %d is within the burst", i)
	}
	require.Equal(t, credentialSubjectBurst, lookups, "every admitted attempt asks the subject store once")

	req := httptest.NewRequest("POST", mailDirectoryCredentialsPath, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(auth.SetAuthContext(req.Context(),
		auth.AuthContext{"sub": "smtp", "entitlements": exampleGrant()}))
	rr := httptest.NewRecorder()
	f.mux.ServeHTTP(rr, req)

	// 429 and not 404, and not a {"ok":false}: both of those are verdicts
	// about the credential, and we did not look. The mail server turns
	// anything that is neither 200 nor 404 into a 454, so the client is told
	// to come back rather than told its password is wrong.
	require.Equal(t, http.StatusTooManyRequests, rr.Code)
	require.Equal(t, strconv.Itoa(credentialSubjectRetryAfter), rr.Header().Get("Retry-After"))
	require.Equal(t, credentialSubjectBurst, lookups, "a throttled check must not reach the subject store")

	// The budget is per subject, so throttling one person does not throttle
	// the rest of the domain -- which is also why this is a token bucket and
	// not a lockout: a lockout keyed on a name the caller chooses is a way to
	// keep somebody else off their own mail.
	code, _ := f.post(t, mailDirectoryCredentialsPath, exampleGrant(),
		`{"addr":"someone.else@example.com","password":"wrong"}`)
	require.Equal(t, http.StatusNotFound, code, "a different subject has its own budget")
}

// Tagged addresses are one person's budget, not one per tag: the limiter is
// keyed on the canonical address, which is the thing a password belongs to.
func TestMailCredentialsRateLimitIsKeyedOnTheCanonicalAddress(t *testing.T) {
	f := newMailFixture(t, credIDP())
	for i := range credentialSubjectBurst {
		code, _ := f.post(t, mailDirectoryCredentialsPath, exampleGrant(),
			`{"addr":"pierre+`+strconv.Itoa(i)+`@example.com","password":"wrong"}`)
		require.Equal(t, http.StatusOK, code)
	}
	code, _ := f.post(t, mailDirectoryCredentialsPath, exampleGrant(),
		`{"addr":"pierre+last@example.com","password":"wrong"}`)
	require.Equal(t, http.StatusTooManyRequests, code,
		"pierre+1@ and pierre+2@ are pierre@, and one password protects all of them")
}
