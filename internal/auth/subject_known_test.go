package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kdexv1alpha1 "kdex.dev/crds/api/v1alpha1"
)

func subjectSecret(sub, email string) corev1.Secret {
	data := map[string][]byte{"password": []byte("$2a$12$notarealhash")}
	if sub != "" {
		data["sub"] = []byte(sub)
	}
	if email != "" {
		data["email"] = []byte(email)
	}
	return corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "user-" + sub + email,
			Annotations: map[string]string{"kdex.dev/secret-type": "subject"},
		},
		Data: data,
	}
}

// The store this appliance actually uses: scripts/add-user.py writes one
// subject Secret per person, with sub and email both set to their address.
func TestSecretLookupKnowsSubject(t *testing.T) {
	sl := NewSecretLookup(kdexv1alpha1.Secrets{
		subjectSecret("pierre@example.com", "pierre@example.com"),
		subjectSecret("by-sub-only", ""),
		subjectSecret("", "by-email-only@example.com"),
		// Not a subject Secret: NewSecretLookup filters it out, so it must not
		// make a subject out of an unrelated credential.
		{ObjectMeta: metav1.ObjectMeta{Name: "other"}, Data: map[string][]byte{"sub": []byte("imposter")}},
	})

	cases := []struct {
		subject string
		want    bool
	}{
		{"pierre@example.com", true},
		{"by-sub-only", true},
		{"by-email-only@example.com", true},
		{"ghost@example.com", false},
		{"imposter", false},
		{"", false},
	}
	for _, tc := range cases {
		got, err := sl.KnowsSubject(t.Context(), tc.subject)
		if err != nil {
			t.Errorf("KnowsSubject(%q): %v", tc.subject, err)
			continue
		}
		if got != tc.want {
			t.Errorf("KnowsSubject(%q) = %v, want %v", tc.subject, got, tc.want)
		}
	}
}

// A Secret-backed store supplies no data-driven claims, and that must NOT read
// as "this subject does not exist" -- the conflation that 404'd every user.
func TestSecretLookupResolveClaimsIsNotExistence(t *testing.T) {
	sl := NewSecretLookup(kdexv1alpha1.Secrets{subjectSecret("pierre@example.com", "pierre@example.com")})

	claims, err := sl.ResolveClaims("pierre@example.com")
	if err != nil || len(claims) != 0 {
		t.Fatalf("ResolveClaims = %v, %v; want no claims and no error", claims, err)
	}
	known, err := sl.KnowsSubject(t.Context(), "pierre@example.com")
	if err != nil || !known {
		t.Fatalf("KnowsSubject = %v, %v; want true -- the subject exists despite having no claims", known, err)
	}
}

func httpLookupFor(t *testing.T, resolveURL string) *httpLookup {
	t.Helper()
	hl, err := NewHTTPLookup(corev1.Secret{Data: map[string][]byte{
		"url":           []byte("http://example.invalid/check"),
		"resolve-url":   []byte(resolveURL),
		"shared-secret": []byte("0123456789012345678901234567890123456789"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	return hl
}

func TestHTTPLookupKnowsSubject(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Subject string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		out := resolveClaimsResponse{}
		if req.Subject == "pierre@example.com" {
			out.Claims = map[string]any{"email": req.Subject}
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer srv.Close()

	hl := httpLookupFor(t, srv.URL)
	if known, err := hl.KnowsSubject(t.Context(), "pierre@example.com"); err != nil || !known {
		t.Errorf("known subject: %v, %v", known, err)
	}
	if known, err := hl.KnowsSubject(t.Context(), "ghost@example.com"); err != nil || known {
		t.Errorf("unknown subject: %v, %v", known, err)
	}
}

// Without resolve-url there is no password-less question to ask, so the lookup
// must say it cannot answer rather than answer no.
func TestHTTPLookupWithoutResolveURLIsUnknowable(t *testing.T) {
	hl := httpLookupFor(t, "")
	if _, err := hl.KnowsSubject(t.Context(), "pierre@example.com"); !errors.Is(err, ErrSubjectUnknowable) {
		t.Fatalf("got %v, want ErrSubjectUnknowable", err)
	}
}

func TestHTTPLookupOutageIsNotAbsence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	defer srv.Close()

	_, err := httpLookupFor(t, srv.URL).KnowsSubject(t.Context(), "pierre@example.com")
	if !errors.Is(err, ErrLookupUnavailable) {
		t.Fatalf("got %v, want ErrLookupUnavailable", err)
	}
	if errors.Is(err, ErrSubjectUnknowable) {
		t.Error("a reachable-but-broken backend is unavailable, not unknowable")
	}
}

// An unreachable LDAP cannot answer, and must not be read as "no such user".
func TestLDAPLookupOutageIsNotAbsence(t *testing.T) {
	ll := NewLDAPLookup(corev1.Secret{Data: map[string][]byte{
		"addr":        []byte("ldap://127.0.0.1:1"),
		"base-dn":     []byte("dc=example,dc=com"),
		"user-filter": []byte("(uid=%s)"),
	}})
	if _, err := ll.KnowsSubject(t.Context(), "pierre@example.com"); !errors.Is(err, ErrLookupUnavailable) {
		t.Fatalf("got %v, want ErrLookupUnavailable", err)
	}
}

// knowerLookup is a Lookup that answers the capability from a set.
type knowerLookup struct {
	known      map[string]bool
	unknowable bool
	err        error
}

func (knowerLookup) FindInternal(string, string) (bool, jwt.MapClaims, error) { return false, nil, nil }
func (knowerLookup) ResolveClaims(string) (jwt.MapClaims, error)              { return nil, nil }
func (knowerLookup) Type() string                                             { return "knower" }

func (k knowerLookup) KnowsSubject(ctx context.Context, subject string) (bool, error) {
	if k.err != nil {
		return false, k.err
	}
	if k.unknowable {
		return false, ErrSubjectUnknowable
	}
	return k.known[subject], nil
}

// plainLookup implements no capability at all.
type plainLookup struct{}

func (plainLookup) FindInternal(string, string) (bool, jwt.MapClaims, error) { return false, nil, nil }
func (plainLookup) ResolveClaims(string) (jwt.MapClaims, error)              { return nil, nil }
func (plainLookup) Type() string                                             { return "plain" }

func TestScopeProviderKnowsSubjectChain(t *testing.T) {
	yes := knowerLookup{known: map[string]bool{"pierre@example.com": true}}
	no := knowerLookup{known: map[string]bool{}}
	cantSay := knowerLookup{unknowable: true}
	broken := knowerLookup{err: errors.New("boom")}

	cases := []struct {
		name      string
		lookups   []Lookup
		want      bool
		wantErrIs error
		wantNoErr bool
	}{{
		name:      "one lookup knows it",
		lookups:   []Lookup{no, yes},
		want:      true,
		wantNoErr: true,
	}, {
		// Every lookup could answer and none knew: a definite no, which
		// refuses the mail. This is the only path to a 404.
		name:      "all answer no",
		lookups:   []Lookup{no, no},
		wantNoErr: true,
	}, {
		// A backend that cannot be asked may hold the subject, so no is not
		// available as an answer.
		name:      "one cannot answer",
		lookups:   []Lookup{no, cantSay},
		wantErrIs: ErrSubjectUnknowable,
	}, {
		// ...unless another lookup already settled it positively.
		name:      "a yes outranks an unknowable",
		lookups:   []Lookup{yes, cantSay},
		want:      true,
		wantNoErr: true,
	}, {
		name:      "a Lookup without the capability is unknowable",
		lookups:   []Lookup{no, plainLookup{}},
		wantErrIs: ErrSubjectUnknowable,
	}, {
		name:      "an outage propagates",
		lookups:   []Lookup{broken, yes},
		wantErrIs: nil, // checked below: any error, not a sentinel
	}}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rp := &scopeProvider{lookups: tc.lookups}
			got, err := rp.KnowsSubject(t.Context(), "pierre@example.com")
			switch {
			case tc.wantErrIs != nil:
				if !errors.Is(err, tc.wantErrIs) {
					t.Fatalf("got %v, want %v", err, tc.wantErrIs)
				}
			case tc.wantNoErr:
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
			default:
				if err == nil {
					t.Fatal("expected an error")
				}
			}
			if got != tc.want {
				t.Errorf("KnowsSubject = %v, want %v", got, tc.want)
			}
		})
	}

	// An empty subject is nobody, and asking the backends about it is noise.
	rp := &scopeProvider{lookups: []Lookup{broken}}
	if known, err := rp.KnowsSubject(t.Context(), ""); known || err != nil {
		t.Errorf(`KnowsSubject("") = %v, %v; want false, nil`, known, err)
	}
}

// A nil Exchanger, or one whose provider lacks the capability, must defer
// rather than refuse.
func TestExchangerKnowsSubjectWithoutCapability(t *testing.T) {
	var e *Exchanger
	if _, err := e.KnowsSubject(t.Context(), "pierre@example.com"); !errors.Is(err, ErrSubjectUnknowable) {
		t.Fatalf("nil exchanger: got %v, want ErrSubjectUnknowable", err)
	}
}

// A directory that accepts the connection and then says nothing must not hold
// this process's goroutine and socket forever.
//
// go-ldap's DialURL bounds the dial and leaves the request timeout at zero,
// arming its timer only when that is non-zero -- so Bind and Search had no
// timeout at all. The mail directory asks this on every RCPT TO cache miss, so
// an unauthenticated sender's retries each leaked one goroutine and one socket
// here. Both halves are tested: the timeout, and the caller's context.
func TestLDAPExistenceLookupIsBounded(t *testing.T) {
	// A listener that accepts and then stalls. Nothing is ever written back,
	// so the dial succeeds and the service bind never gets an answer.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	accepted := make(chan net.Conn, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c // Held open deliberately.
		}
	}()

	defer func(d, r time.Duration) { ldapDialTimeout, ldapRequestTimeout = d, r }(ldapDialTimeout, ldapRequestTimeout)
	ldapDialTimeout = 200 * time.Millisecond
	ldapRequestTimeout = 200 * time.Millisecond

	// bindUser/bindPass must be non-empty or this test proves nothing: with
	// them empty, go-ldap rejects the empty bind locally and returns before
	// anything reaches the wire, so the lookup fails fast for an unrelated
	// reason and this test passes whether or not the timeout is applied.
	ll := &ldapLookup{
		addr:       "ldap://" + ln.Addr().String(),
		baseDN:     "dc=example,dc=com",
		userFilter: "(uid=%s)",
		bindUser:   "cn=svc,dc=example,dc=com",
		bindPass:   "svc-password",
	}

	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, err := ll.KnowsSubject(context.Background(), "pierre@example.com")
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrLookupUnavailable) {
			t.Errorf("err = %v, want it marked ErrLookupUnavailable: a stalled directory is not a nonexistent subject", err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("took %s, want the request timeout to bound it", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a stalled directory held the lookup open: the request timeout is not applied")
	}

	// And the caller's context ends it early, which is what makes an
	// abandoned HTTP request release the socket rather than hold it for the
	// full timeout.
	ldapRequestTimeout = time.Minute
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		_, err := ll.KnowsSubject(ctx, "pierre@example.com")
		done <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a cancelled lookup reported an answer")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancelling the caller's context did not end the lookup")
	}
}
