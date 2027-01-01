package input

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestReadScope(t *testing.T) {
	p := filepath.Join(t.TempDir(), "scope.txt")
	read := func(s string) ([]string, []string, error) {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return ReadScope(p)
	}
	in, out, err := read("\xef\xbb\xbf# Programme\r\nExample.com\r\n\r\n*.api.example.net # all of it\r\nhttps://shop.example.org:8443/\r\n192.0.2.7\r\n! status.example.com\r\n")
	if err != nil || !reflect.DeepEqual(in, []string{"example.com", "*.api.example.net", "shop.example.org", "192.0.2.7"}) ||
		!reflect.DeepEqual(out, []string{"status.example.com"}) {
		t.Errorf("%q %q %v", in, out, err)
	}
	// PowerShell's ">" writes UTF-16.
	if in, _, err := read("\xff\xfea\x00.\x00i\x00o\x00"); err != nil || !reflect.DeepEqual(in, []string{"a.io"}) {
		t.Errorf("UTF-16: %q %v", in, err)
	}
	for text, want := range map[string]string{
		"":                                    "names no domain",
		"# nothing\n":                         "names no domain",
		"a.example.com\n!example.com/blog":    ":2: ",
		"192.0.2.0/24":                        "network",
		"- example.com":                       "not a domain",
		"com.example.app, an Android program": "not a domain",
	} {
		if _, _, err := read(text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
}
