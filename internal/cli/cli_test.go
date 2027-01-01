package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/8GROPHY/httpxray/internal/config"
)

var data = filepath.Join("..", "..", "testdata")

func exec(t *testing.T, stdin string, args ...string) (code int, out, errOut string) {
	t.Helper()
	var o, e bytes.Buffer
	code = Run(context.Background(), args, strings.NewReader(stdin), &o, &e)
	return code, o.String(), e.String()
}

func TestReportsAreWritten(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "new", "dir")
	code, out, errOut := exec(t, "", filepath.Join(data, "sample.jsonl"), "-o", dir, "-name", "scan")
	if code != 0 || !strings.Contains(out, "Jenkins") || !strings.Contains(errOut, "Analysed 110 records") {
		t.Fatalf("code %d\n%s\n%s", code, out, errOut)
	}
	for _, ext := range []string{"json", "jsonl", "csv", "txt", "md", "html"} {
		if st, err := os.Stat(filepath.Join(dir, "scan."+ext)); err != nil || st.Size() == 0 {
			t.Errorf("%s: %v", ext, err)
		}
	}
}

func TestStdinStdoutAndFilters(t *testing.T) {
	in, err := os.ReadFile(filepath.Join(data, "sample.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	code, out, errOut := exec(t, string(in), "-stdout", "jsonl", "-q", "-severity", "critical,high", "-category", "exposed-panel", "-")
	if code != 0 || errOut != "" {
		t.Fatalf("code %d, stderr %q", code, errOut)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) < 3 {
		t.Fatalf("only %d lines", len(lines))
	}
	for _, l := range lines {
		var a struct {
			Findings []struct{ Category, Severity string }
		}
		if err := json.Unmarshal([]byte(l), &a); err != nil {
			t.Fatal(err)
		}
		for _, f := range a.Findings {
			if f.Category != "exposed-panel" || (f.Severity != "high" && f.Severity != "critical") {
				t.Errorf("unfiltered finding %+v", f)
			}
		}
	}
}

func TestExitCodes(t *testing.T) {
	sample := filepath.Join(data, "sample.jsonl")
	for _, c := range []struct {
		want int
		args []string
	}{
		{2, nil}, {0, []string{"help"}}, {0, []string{"version"}}, {0, []string{"analyze", "-h"}}, {2, []string{"analyze"}},
		{2, []string{"-nope", sample}}, {2, []string{"-stdout", "xml", sample}}, {2, []string{"-min-severity", "huge", sample}},
		{2, []string{"-status", "abc", sample}}, {2, []string{"-category", "nope", sample}}, {2, []string{"-name", "../x", sample}},
		{1, []string{"missing.jsonl"}}, {3, []string{"-q", "-fail-on", "high", sample}},
		{0, []string{"-q", "-fail-on", "high", "-category", "hostname", sample}}, {2, []string{"rules"}}, {2, []string{"rules", "nope"}},
		{2, []string{"config"}}, {2, []string{"-config", "missing.yaml", sample}}, {1, []string{"rules", "show", "no-such-rule"}},
	} {
		if code, _, errOut := exec(t, "", c.args...); code != c.want {
			t.Errorf("%v: exit %d, want %d (%s)", c.args, code, c.want, errOut)
		}
	}
}

func TestRulesAndInspect(t *testing.T) {
	if code, out, _ := exec(t, "", "rules", "list", "-category", "takeover"); code != 0 || !strings.Contains(out, "takeover-heroku") || strings.Contains(out, "panel-") {
		t.Errorf("list: %d\n%s", code, out)
	}
	if code, out, _ := exec(t, "", "rules", "show", "analysis-*"); code != 0 || !strings.Contains(out, "analysis-outlier") {
		t.Errorf("show: %d\n%s", code, out)
	}
	if code, out, errOut := exec(t, "", "rules", "validate", filepath.Join("..", "..", "signatures"), filepath.Join("..", "..", "examples", "signatures")); code != 0 || !strings.HasPrefix(out, "OK:") {
		t.Errorf("validate: %d %s %s", code, out, errOut)
	}
	if code, out, _ := exec(t, "", "inspect", filepath.Join(data, "sample.csv")); code != 0 || !strings.Contains(out, "format      csv") || !strings.Contains(out, "title") {
		t.Errorf("inspect: %d\n%s", code, out)
	}
}

func TestConfig(t *testing.T) {
	// The documented example must equal the real defaults.
	got, err := config.Parse(exampleConfig)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(config.Default())
	norm := strings.NewReplacer("null", "_", "[]", "_", "{}", "_")
	if norm.Replace(string(a)) != norm.Replace(string(b)) {
		t.Errorf("example and defaults differ:\n%s\n%s", a, b)
	}

	dir := t.TempDir()
	p := filepath.Join(dir, "c.yaml")
	if code, _, _ := exec(t, "", "config", "init", p); code != 0 {
		t.Error("init failed")
	}
	if code, _, _ := exec(t, "", "config", "init", p); code != 1 {
		t.Error("init overwrote a file")
	}
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("mine.yaml", "version: 1\nrules:\n  - {id: my-rule, name: Mine, category: custom, severity: low, match: [{field: title, contains: [example shop]}]}\n")
	write("run.yaml", "version: 1\nsignatures: {builtin: false, paths: [mine.yaml], severity: {my-*: critical}}\nscope: {domains: [example.com]}\n")
	code, out, errOut := exec(t, "", "-config", filepath.Join(dir, "run.yaml"), "-stdout", "jsonl", "-q", "-no-outliers", "-no-origins", filepath.Join(data, "sample.jsonl"))
	if code != 0 || strings.Count(out, "\n") != 2 || !strings.Contains(out, `"severity":"critical"`) {
		t.Errorf("code %d\n%s\n%s", code, out, errOut)
	}
	write("bad.yaml", "version: 1\nscoep: {}\n")
	if code, _, _ := exec(t, "", "-config", filepath.Join(dir, "bad.yaml"), "x"); code != 2 {
		t.Errorf("misspelt key: exit %d", code)
	}
}

func TestMixedFlags(t *testing.T) {
	dir := t.TempDir()
	odd := filepath.Join(dir, "-odd.txt")
	if err := os.WriteFile(odd, []byte("https://dev.example.com [200] [Hi]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	if code, out, errOut := exec(t, "", "-q", "-stdout", "jsonl", "--", "-odd.txt"); code != 0 || !strings.Contains(out, "host-nonprod") {
		t.Errorf("%d %s %s", code, out, errOut)
	}
}

func TestFingerprintOptions(t *testing.T) {
	in := filepath.Join(data, "sample.jsonl")
	dir := t.TempDir()
	if code, _, e := exec(t, "", in, "-o", dir, "-q"); code != 0 {
		t.Fatal(e)
	}
	for _, f := range []string{"report.txt", "fingerprints.json", "assets.csv", "technologies/web-servers/nginx.txt", "indicators/vulnerabilities.csv", "indicators/data-exposure.csv"} {
		if st, err := os.Stat(filepath.Join(dir, "fingerprints", f)); err != nil || st.Size() == 0 {
			t.Errorf("%s: %v", f, err)
		}
	}
	dir = t.TempDir()
	if code, _, e := exec(t, "", in, "-o", dir, "-q", "-no-fingerprints"); code != 0 {
		t.Fatal(e)
	}
	if _, err := os.Stat(filepath.Join(dir, "fingerprints")); err == nil {
		t.Error("-no-fingerprints still wrote the inventory")
	}
	if code, _, e := exec(t, "", in, "-o", dir, "-q", "-fingerprint-modules", "nope"); code != 2 || !strings.Contains(e, "nope") {
		t.Errorf("unknown module: code %d, %s", code, e)
	}
	if code, out, _ := exec(t, "", "fingerprints", "list"); code != 0 || !strings.Contains(out, "Jenkins") || !strings.Contains(out, "server") {
		t.Errorf("list: code %d", code)
	}
	if code, out, e := exec(t, "", "fingerprints", "validate", filepath.Join("..", "..", "fingerprints"), filepath.Join("..", "..", "examples", "fingerprints")); code != 0 || !strings.Contains(out, "OK:") {
		t.Errorf("validate: code %d %s", code, e)
	}
}

func TestHTMLReport(t *testing.T) {
	in := filepath.Join(data, "sample.jsonl")
	path := filepath.Join(t.TempDir(), "new", "report.html")
	code, out, e := exec(t, "", "-oT", path, in)
	if code != 0 || !strings.Contains(e, "Wrote "+path) || !strings.Contains(out, "Look at these first") {
		t.Fatalf("code %d %s", code, e)
	}
	page, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"<!DOCTYPE html>", `id="t-services"`, "23 critical and high findings on 17 URLs", "example.net"} {
		if !strings.Contains(string(page), want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Errorf("-oT wrote %d files, want 1", len(entries))
	}
	if code, _, e := exec(t, "", "-q", "-no-fingerprints", "-oT", path, in); code != 0 {
		t.Error(e)
	}
	if page, _ = os.ReadFile(path); strings.Contains(string(page), `id="t-services"`) {
		t.Error("-no-fingerprints left the inventory in")
	}
	// A forgotten file name must not overwrite the scan.
	if code, _, e := exec(t, "", "-oT", in, in); code != 2 || !strings.Contains(e, ".html") {
		t.Errorf("code %d %s", code, e)
	}
}

func TestResultsFlag(t *testing.T) {
	sample := filepath.Join(data, "sample.jsonl")
	dir := filepath.Join(t.TempDir(), "new", "results")
	if code, _, e := exec(t, "", "-results", dir, sample); code != 0 || !strings.Contains(e, "URL lists") {
		t.Fatalf("code %d: %s", code, e)
	}
	php := filepath.Join(dir, "php-urls.txt")
	for _, f := range []string{php, filepath.Join(dir, "jenkins-urls.txt"), filepath.Join(dir, "takeover-urls.txt")} {
		if st, err := os.Stat(f); err != nil || st.Size() == 0 {
			t.Errorf("%s: %v", f, err)
		}
	}
	// A list may be the input of another run, but that run must not delete it.
	if code, _, _ := exec(t, "", "-q", "-results", dir, php); code != 2 {
		t.Errorf("replacing the input: code %d, want 2", code)
	}
	if code, _, e := exec(t, "", "-q", "-results", dir, "-no-fingerprints", sample); code != 0 {
		t.Error(e)
	}
	if _, err := os.Stat(php); err == nil {
		t.Error("-no-fingerprints still lists technologies")
	}
}
