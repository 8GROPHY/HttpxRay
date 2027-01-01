// Package textutil holds small string helpers shared by the parsers, the
// engine and the reporters.
package textutil

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// StripANSI removes terminal escape sequences, such as the colours httpx adds
// to its text output.
func StripANSI(s string) string {
	if strings.IndexByte(s, 0x1b) < 0 {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] != 0x1b {
			b.WriteByte(s[i])
			i++
			continue
		}
		i++
		if i >= len(s) {
			break
		}
		switch s[i] {
		case '[': // CSI: parameters, then a final byte in @..~
			i++
			for i < len(s) && (s[i] < '@' || s[i] > '~') {
				i++
			}
			i++
		case ']': // OSC: runs to BEL or ESC \
			for i < len(s) && s[i] != 0x07 && s[i] != 0x1b {
				i++
			}
			if i < len(s) && s[i] == 0x07 {
				i++
			}
		default:
			i++
		}
	}
	return b.String()
}

// Clean makes untrusted text safe to print on one line: escape sequences,
// control characters and invisible or direction-changing runes are dropped,
// and runs of whitespace become one space. Page titles are chosen by whoever
// runs the remote site, so they must never reach a terminal unfiltered.
func Clean(s string) string {
	ok := true
	prevSpace := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x7f || (c == ' ' && prevSpace) {
			ok = false
			break
		}
		prevSpace = c == ' '
	}
	if ok && !prevSpace {
		return s
	}
	s = StripANSI(s)
	var b strings.Builder
	b.Grow(len(s))
	space := false
	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			space = b.Len() > 0
			continue
		case r == utf8.RuneError, unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Truncate shortens s to at most n runes, marking the cut with "...".
func Truncate(s string, n int) string {
	if n <= 0 || len(s) <= n || utf8.RuneCountInString(s) <= n {
		return s
	}
	if n <= 3 {
		return string([]rune(s)[:n])
	}
	return string([]rune(s)[:n-3]) + "..."
}

// Mask redacts the secrets wherever they occur in s. Very short ones are left
// alone, since they would match ordinary text.
func Mask(s string, secrets []string) string {
	for _, v := range secrets {
		if len(v) >= 6 {
			s = strings.ReplaceAll(s, v, Redact(v))
		}
	}
	return s
}

// Redact keeps just enough of a secret to recognise it.
func Redact(s string) string {
	r := []rune(s)
	if len(r) <= 8 {
		return strings.Repeat("*", len(r))
	}
	keep := 4
	if len(r) < 16 {
		keep = 2
	}
	return string(r[:keep]) + strings.Repeat("*", 6) + string(r[len(r)-keep:])
}
