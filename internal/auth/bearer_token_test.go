package auth

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestBearerToken: the one parser of `Authorization: Bearer <token>`. The
// scheme is case-insensitive (RFC 7235 §2.1); another scheme or no header is
// no bearer credential; anything but exactly "<scheme> <credential>" is
// malformed (WithAuthentication answers 400 for it).
func TestBearerToken(t *testing.T) {
	for name, tc := range map[string]struct {
		header string // "" sets no header
		token  string
		err    error
	}{
		"Bearer":          {"Bearer tok", "tok", nil},
		"bearer":          {"bearer tok", "tok", nil},
		"BEARER":          {"BEARER tok", "tok", nil},
		"no header":       {"", "", nil},
		"basic":           {"Basic dXNlcjpwYXNz", "", nil},
		"empty token":     {"Bearer ", "", nil},
		"no credential":   {"Bearer", "", ErrMalformedAuthorization},
		"two spaces":      {"Bearer  tok", "", ErrMalformedAuthorization},
		"three fields":    {"Bearer tok extra", "", ErrMalformedAuthorization},
		"scheme prefixed": {"Bearerx tok", "", nil},
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			if tc.header != "" {
				r.Header.Set("Authorization", tc.header)
			}
			token, err := BearerToken(r)
			assert.Equal(t, tc.token, token)
			assert.ErrorIs(t, err, tc.err)
		})
	}
}
