package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBaselineAndScopeFlags(t *testing.T) {
	sample, err := os.ReadFile(filepath.Join(data, "sample.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	write := func(name string, b []byte) {
		if err := os.WriteFile(name, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var old [][]byte
	for _, l := range bytes.Split(sample, []byte("\n")) {
		if !bytes.Contains(l, []byte("jenkins.dev")) {
			old = append(old, l)
		}
	}
	write("new.jsonl", sample)
	write("old.jsonl", bytes.Join(old, []byte("\n")))
	write("scope.txt", []byte("example.com\n!dev.example.com\n"))

	if code, out, e := exec(t, "", "-q", "-baseline", "old.jsonl", "-only-new", "-stdout", "urls", "new.jsonl"); code != 0 || out != "https://jenkins.dev.example.com/\n" {
		t.Errorf("code %d %s\n%s", code, e, out)
	}
	if code, _, _ := exec(t, "", "-q", "-baseline", "new.jsonl", "-only-new", "-fail-on", "info", "new.jsonl"); code != 0 {
		t.Errorf("no news, but code %d", code)
	}
	if code, out, e := exec(t, "", "-q", "-scope", "scope.txt", "-stdout", "urls", "new.jsonl"); code != 0 || strings.Contains(out, "jenkins.dev") ||
		strings.Contains(out, "example.net") || !strings.Contains(out, "gitlab.example.com") {
		t.Errorf("scope: code %d %s\n%s", code, e, out)
	}
	for _, bad := range [][]string{{"-only-new", "new.jsonl"}, {"-baseline", "-", "new.jsonl"}, {"-fingerprint", "-baseline", "old.jsonl", "new.jsonl"},
		{"-scope", "missing.txt", "new.jsonl"}, {"-format", "urls", "-o", "r", "new.jsonl"}} {
		if code, _, _ := exec(t, "", bad...); code != 2 {
			t.Errorf("%v: code %d, want 2", bad, code)
		}
	}
	if code, _, _ := exec(t, "", "-baseline", "missing.jsonl", "new.jsonl"); code != 1 {
		t.Errorf("missing baseline: code %d", code)
	}

	// Reports must never replace the scans they are made from.
	for _, args := range [][]string{{"-o", ".", "-name", "new", "new.jsonl"}, {"-o", ".", "-name", "old", "-baseline", "old.jsonl", "new.jsonl"}} {
		if code, _, e := exec(t, "", args...); code != 2 || !strings.Contains(e, "overwrite") {
			t.Errorf("%v: code %d %s", args, code, e)
		}
	}
	if now, _ := os.ReadFile("new.jsonl"); !bytes.Equal(now, sample) {
		t.Error("the scan was overwritten")
	}
}
