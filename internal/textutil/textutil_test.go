package textutil

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"plain": "plain", "  a \n\t b  ": "a b", "\x1b[31mred\x1b[0m": "red", "a\x1b]0;evil\x07b": "ab", "a\u202eb\u200bc": "abc",
		"x\x00y\x7f": "xy", "Café — ok": "Café — ok", "": "", " ": "", "bad\xffutf": "badutf",
	} {
		if got := Clean(in); got != want {
			t.Errorf("Clean(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzClean(f *testing.F) {
	f.Add("\x1b[1;2mhi\x1b]x")
	f.Fuzz(func(t *testing.T, s string) {
		c := Clean(s)
		if !utf8.ValidString(c) || strings.ContainsAny(c, "\x1b\r\n\x00\x07") {
			t.Fatalf("Clean(%q) = %q", s, c)
		}
	})
}

func TestTruncateAndRedact(t *testing.T) {
	if got := Truncate("héllo world", 8); got != "héllo..." {
		t.Errorf("%q", got)
	}
	if got := Truncate("short", 8); got != "short" {
		t.Errorf("%q", got)
	}
	secret := "AKIAABCDEFGHIJKLMNOP"
	if got := Redact(secret); got != "AKIA******MNOP" {
		t.Errorf("%q", got)
	}
	if got := Redact("short"); got != "*****" {
		t.Errorf("%q", got)
	}
}
