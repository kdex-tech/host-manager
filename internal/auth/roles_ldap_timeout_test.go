package auth

import (
	"errors"
	"net"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
)

// TestLDAPFindInternalIsBounded proves the request timeout is applied.
//
// Without SetTimeout, go-ldap arms no timer for a bind or a search: this test
// hangs for the full five seconds and fails, which is what the production
// symptom looks like with no upper bound at all.
func TestLDAPFindInternalIsBounded(t *testing.T) {
	// A listener that accepts and then stalls. Nothing is ever written back,
	// so the dial succeeds and the service bind never gets an answer.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer func() { _ = c.Close() }() // Held open deliberately.
		}
	}()

	defer func(d, r time.Duration) { ldapDialTimeout, ldapRequestTimeout = d, r }(ldapDialTimeout, ldapRequestTimeout)
	ldapDialTimeout = 200 * time.Millisecond
	ldapRequestTimeout = 200 * time.Millisecond

	// A real service-account bind: with no bind-user/bind-pass go-ldap
	// rejects the empty bind locally and returns before anything reaches the
	// wire, so the test would pass whether or not the timeout is applied.
	ll := NewLDAPLookup(corev1.Secret{Data: map[string][]byte{
		"addr":        []byte("ldap://" + ln.Addr().String()),
		"base-dn":     []byte("dc=example,dc=com"),
		"user-filter": []byte("(uid=%s)"),
		"bind-user":   []byte("cn=svc,dc=example,dc=com"),
		"bind-pass":   []byte("svc-password"),
	}})

	done := make(chan error, 1)
	start := time.Now()
	go func() {
		_, _, err := ll.FindInternal("pierre@example.com", "irrelevant")
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrLookupUnavailable) {
			t.Errorf("err = %v, want it marked ErrLookupUnavailable: a stalled directory says nothing about the credential", err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("took %s, want the request timeout to bound it", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a stalled directory held the lookup open: the request timeout is not applied")
	}
}
