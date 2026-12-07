package event

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// SafeText replaces control characters other than newline and tab,
// bidirectional overrides and invalid UTF-8 before stored text reaches a
// terminal (`netmore show`) or a browser (`netmore-web`). The store quotes
// what clients sent; stores from before NetMore cleaned that text, or edited
// by whoever can write the store, could otherwise carry escape sequences or
// text that reads differently from what it is.
func SafeText(s string) string {
	if utf8.ValidString(s) && !strings.ContainsFunc(s, unsafeRune) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if unsafeRune(r) {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
}

func unsafeRune(r rune) bool {
	return r != '\n' && r != '\t' && unicode.IsControl(r) || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069
}
