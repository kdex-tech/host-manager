package utils_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/kdex-tech/host-manager/internal/utils"
	"github.com/stretchr/testify/assert"
)

// TruncateUTF8 cuts to at most limit bytes, backing off to a rune boundary so
// the prefix stays well-formed UTF-8.
func TestTruncateUTF8(t *testing.T) {
	for name, tc := range map[string]struct {
		s     string
		limit int
		want  string
	}{
		"shorter than limit":               {"abc", 5, "abc"},
		"exactly limit":                    {"abcde", 5, "abcde"},
		"ascii cut":                        {"abcdef", 4, "abcd"},
		"cut inside a two-byte rune":       {"aé", 2, "a"},
		"cut after a two-byte rune":        {"aéb", 3, "aé"},
		"cut inside a three-byte rune":     {"€€", 4, "€"},
		"cut on the second byte of a rune": {"€", 2, ""},
		"zero limit":                       {"abc", 0, ""},
		"negative limit":                   {"abc", -1, ""},
		"empty":                            {"", 3, ""},
	} {
		t.Run(name, func(t *testing.T) {
			got := utils.TruncateUTF8(tc.s, tc.limit)
			assert.Equal(t, tc.want, got)
			assert.True(t, utf8.ValidString(got))
			assert.LessOrEqual(t, len(got), max(tc.limit, 0))
		})
	}
	long := strings.Repeat("é", 4096)
	got := utils.TruncateUTF8(long, 1025)
	assert.Len(t, got, 1024, "an odd cap inside a two-byte rune backs off one byte")
	assert.True(t, utf8.ValidString(got))
}
