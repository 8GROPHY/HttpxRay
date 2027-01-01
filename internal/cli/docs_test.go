package cli

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const root = "../.."

func readDoc(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r\n", "\n")
}

func TestEveryFlagIsDocumented(t *testing.T) {
	code, out, e := exec(t, "", "help", "analyze")
	if code != 0 {
		t.Fatal(e)
	}
	// The help always lists every flag there is, so it is what the documents must match.
	if strings.Contains(out, ungrouped) {
		t.Error("a flag is missing from flagGroups")
	}
	shown := map[string]int{}
	for _, m := range regexp.MustCompile(`(?m)^  -(\S+)`).FindAllStringSubmatch(out, -1) {
		shown[m[1]]++
	}
	if len(shown) < 35 {
		t.Fatalf("help analyze shows only %d flags", len(shown))
	}
	ref, readme := readDoc(t, "docs/cli.md"), readDoc(t, "README.md")
	for n, times := range shown {
		if times != 1 {
			t.Errorf("-%s is in %d groups", n, times)
		}
		if !strings.Contains(ref, "\n### `-"+n+"`\n") {
			t.Errorf("docs/cli.md has no section for -%s", n)
		}
		if !regexp.MustCompile("\n\\| `-" + n + "[ `]").MatchString(readme) {
			t.Errorf("README.md does not list -%s", n)
		}
	}
	for _, m := range regexp.MustCompile("(?m)^### `-([a-zA-Z-]+)`$").FindAllStringSubmatch(ref, -1) {
		if shown[m[1]] == 0 {
			t.Errorf("docs/cli.md describes -%s, which does not exist", m[1])
		}
	}
}

// Every example in the reference runs, in a copy of the files it uses.
func TestReferenceExamples(t *testing.T) {
	ref := readDoc(t, "docs/cli.md")
	dir := t.TempDir()
	for _, d := range []string{"testdata", "examples"} {
		if err := os.CopyFS(filepath.Join(dir, d), os.DirFS(filepath.Join(root, d))); err != nil {
			t.Fatal(err)
		}
	}
	text, err := os.ReadFile(filepath.Join(dir, "testdata", "sample.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "scan.txt"), text, 0o600); err != nil {
		t.Fatal(err)
	}
	sample := readDoc(t, "testdata/sample.jsonl")
	t.Chdir(dir)
	n := 0
	for _, block := range regexp.MustCompile("(?s)```sh\n(.*?)```").FindAllStringSubmatch(ref, -1) {
		for _, line := range strings.Split(strings.TrimSpace(block[1]), "\n") {
			cmd, _, _ := strings.Cut(line, " | jq")
			cmd = strings.TrimPrefix(cmd, "cat testdata/sample.jsonl | ")
			args := strings.Fields(strings.ReplaceAll(cmd, `"`, ""))
			if len(args) == 0 || args[0] != "httpxray" {
				t.Errorf("unexpected example: %s", line)
				continue
			}
			want := 0
			if strings.Contains(line, "-fail-on") {
				want = 3
			}
			if code, _, e := exec(t, sample, args[1:]...); code != want {
				t.Errorf("%s\nexit code %d, want %d: %s", line, code, want, e)
			}
			n++
		}
	}
	if n < 45 {
		t.Errorf("only %d examples", n)
	}
}

func TestDocumentationLinks(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, filepath.Join(root, "README.md"), filepath.Join(root, "CONTRIBUTING.md"))
	anchors := func(text string) map[string]bool {
		out := map[string]bool{}
		for _, m := range regexp.MustCompile(`(?m)^#+ (.*)$`).FindAllStringSubmatch(text, -1) {
			s := regexp.MustCompile(`[^a-z0-9 _-]`).ReplaceAllString(strings.ToLower(m[1]), "")
			out[strings.ReplaceAll(s, " ", "-")] = true
		}
		return out
	}
	link := regexp.MustCompile(`\]\(([^)\s]+)\)|(?:href|src|srcset)="([^"]+)"`)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range link.FindAllStringSubmatch(string(b), -1) {
			target := m[1] + m[2]
			if strings.Contains(target, "://") {
				continue
			}
			path, anchor, _ := strings.Cut(target, "#")
			to := f
			if path != "" {
				to = filepath.Join(filepath.Dir(f), path)
			}
			c, err := os.ReadFile(to)
			if st, e := os.Stat(to); e == nil && st.IsDir() {
				continue
			}
			if err != nil {
				t.Errorf("%s: %s does not exist", filepath.Base(f), target)
			} else if anchor != "" && !anchors(strings.ReplaceAll(string(c), "\r\n", "\n"))[anchor] {
				t.Errorf("%s: %s has no such heading", filepath.Base(f), target)
			}
		}
	}
}

func TestHelp(t *testing.T) {
	for _, c := range []string{"analyze", "inspect", "rules", "fingerprints", "config", "version"} {
		if code, out, e := exec(t, "", "help", c); code != 0 || !strings.Contains(out, "Usage:") || e != "" {
			t.Errorf("help %s: code %d, output %q, errors %q", c, code, out, e)
		}
	}
	if code, _, _ := exec(t, "", "help", "nope"); code != 2 {
		t.Errorf("help nope: code %d", code)
	}
}

func TestFingerprintOnly(t *testing.T) {
	in, err := filepath.Abs(filepath.Join(data, "sample.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	code, out, e := exec(t, "", "-fingerprint", in)
	if code != 0 || !strings.Contains(out, "Web servers") || !strings.Contains(out, "Nginx") || strings.Contains(out, "Full list:") {
		t.Errorf("code %d %s\n%s", code, e, out)
	}
	dir := t.TempDir()
	if code, _, e := exec(t, "", "-q", "-fingerprint", "-o", dir, in); code != 0 {
		t.Fatal(e)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "fingerprints" {
		t.Errorf("-fingerprint -o wrote %v %v", entries, err)
	}
	for format, want := range map[string]string{"json": `"technologies"`, "csv": "url,"} {
		if code, out, e := exec(t, "", "-q", "-fingerprint", "-stdout", format, in); code != 0 || !strings.Contains(out, want) {
			t.Errorf("-stdout %s: code %d %s", format, code, e)
		}
	}
	for _, bad := range [][]string{{"-fingerprint", "-no-fingerprints", in}, {"-fingerprint", "-stdout", "jsonl", in}} {
		if code, _, _ := exec(t, "", bad...); code != 2 {
			t.Errorf("%v: code %d, want 2", bad, code)
		}
	}
	// Findings still decide the exit code.
	if code, _, _ := exec(t, "", "-q", "-fingerprint", "-fail-on", "critical", in); code != 3 {
		t.Errorf("-fail-on with -fingerprint: code %d", code)
	}
}
