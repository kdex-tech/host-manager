package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kdex-tech/host-manager/internal/utils"
)

// pastTheAuthHookBound is a JSON response that would be accepted, its string
// field padded so the whole is one byte past maxAuthHookResponseBytes; head
// opens that field and tail closes it and the rest.
func pastTheAuthHookBound(head, tail string) string {
	return head + strings.Repeat("a", maxAuthHookResponseBytes+1-len(head)-len(tail)) + tail
}

// serveJSON serves body to every request, for the life of the test.
func serveJSON(t *testing.T, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// An auth hook's response is read into memory, so it is bounded: an
// operator-configured endpoint that answers slowly and at length cannot hold
// heap past the bound, and a response past it is an error, not a decision.
func TestAuthHookResponsesAreBounded(t *testing.T) {
	t.Run("credential check", func(t *testing.T) {
		url := serveJSON(t, pastTheAuthHookBound(`{"ok":true,"claims":{"sub":"alice","pad":"`, `"}}`))
		lookup, err := NewHTTPLookup(makeHTTPLookupSecret(t, url, "5000", make([]byte, 32)))
		if err != nil {
			t.Fatal(err)
		}
		ok, _, err := lookup.FindInternal("alice", "pw")
		if ok || !errors.Is(err, utils.ErrTooLarge) {
			t.Errorf("a credential check response past %d bytes = ok %v, %v; want not ok, too large",
				maxAuthHookResponseBytes, ok, err)
		}
	})

	t.Run("resolve claims", func(t *testing.T) {
		url := serveJSON(t, pastTheAuthHookBound(`{"claims":{"sub":"alice","pad":"`, `"}}`))
		secret := makeHTTPLookupSecret(t, url, "5000", make([]byte, 32))
		secret.Data["resolve-url"] = []byte(url)
		lookup, err := NewHTTPLookup(secret)
		if err != nil {
			t.Fatal(err)
		}
		claims, err := lookup.ResolveClaims("alice")
		if claims != nil || !errors.Is(err, utils.ErrTooLarge) {
			t.Errorf("a resolve response past %d bytes = %d claims, %v; want none, too large",
				maxAuthHookResponseBytes, len(claims), err)
		}
	})

	t.Run("event hook", func(t *testing.T) {
		url := serveJSON(t, pastTheAuthHookBound(`{"ok":true,"reason":"`, `"}`))
		h, err := NewHTTPEventHook(makeEventHookSecret("h", url, map[string]string{
			"events": "login", "mode": "enforcing", "timeout-ms": "5000",
		}))
		if err != nil {
			t.Fatal(err)
		}
		ok, _, err := h.call(context.Background(), EventPayload{Event: EventLogin})
		if ok || !errors.Is(err, utils.ErrTooLarge) {
			t.Errorf("an event hook response past %d bytes = ok %v, %v; want not ok, too large",
				maxAuthHookResponseBytes, ok, err)
		}
	})

	t.Run("a response within the bound still decides", func(t *testing.T) {
		url := serveJSON(t, `{"ok":true,"claims":{"sub":"alice"}}`+"\n")
		lookup, err := NewHTTPLookup(makeHTTPLookupSecret(t, url, "5000", make([]byte, 32)))
		if err != nil {
			t.Fatal(err)
		}
		ok, claims, err := lookup.FindInternal("alice", "pw")
		if !ok || err != nil || claims["sub"] != "alice" {
			t.Errorf("a credential check within the bound = ok %v, claims %v, %v", ok, claims, err)
		}
	})
}
