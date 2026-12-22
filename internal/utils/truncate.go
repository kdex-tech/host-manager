package utils

import "unicode/utf8"

// TruncateUTF8 returns s cut to at most limit bytes, backing off to a rune
// boundary so the prefix stays well-formed UTF-8. It adds no marker: a caller
// that wants one (an ellipsis, the original length) appends it. A limit of
// zero or less returns "".
func TruncateUTF8(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	if limit <= 0 {
		return ""
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}
