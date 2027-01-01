package report

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/8GROPHY/httpxray/fingerprints"
	"github.com/8GROPHY/httpxray/internal/analyze"
	"github.com/8GROPHY/httpxray/internal/fingerprint"
	"github.com/8GROPHY/httpxray/internal/model"
	"github.com/8GROPHY/httpxray/internal/signature"
	"github.com/8GROPHY/httpxray/signatures"
)

func inventory(t *testing.T, filter analyze.Filter, lines ...string) *analyze.Result {
	t.Helper()
	var s signature.Set
	if err := s.LoadFS(signatures.FS); err != nil {
		t.Fatal(err)
	}
	e, err := signature.Compile(&s, signature.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	c, err := fingerprint.Load(fingerprints.FS, nil, &s)
	if err != nil {
		t.Fatal(err)
	}
	r, err := analyze.Run(context.Background(), analyze.Options{Engine: e, Catalogue: c, Filter: filter},
		[]analyze.Source{{Name: "mem", Open: strings.NewReader(strings.Join(lines, "\n"))}})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func renderResult(t *testing.T, format string, r *analyze.Result) string {
	t.Helper()
	var b strings.Builder
	if err := Write(&b, format, r, Options{}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// tree returns every file below dir.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		out[filepath.ToSlash(rel)] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func write(t *testing.T, dir string, r *analyze.Result) map[string]string {
	t.Helper()
	n, err := WriteFingerprints(dir, r, Options{Generated: time.Unix(0, 0), ToolVersion: "test"})
	if err != nil {
		t.Fatal(err)
	}
	files := tree(t, dir)
	var m manifest
	if err := json.Unmarshal([]byte(files[manifestName]), &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Files) != n {
		t.Errorf("%d files reported, %d in the manifest", n, len(m.Files))
	}
	for _, f := range m.Files {
		if _, ok := files[f]; !ok {
			t.Errorf("%s is in the manifest but was not written", f)
		}
	}
	return files
}

func TestFingerprintFiles(t *testing.T) {
	files := write(t, t.TempDir(), inventory(t, analyze.Filter{},
		`{"url":"https://a.example.com","status_code":200,"title":"Hi","webserver":"Apache/2.4.49 (Ubuntu)","tech":["PHP:7.4.1","Ubuntu"]}`,
		`{"url":"http://b.example.com:8080","status_code":404,"webserver":"=cmd/1.0","tech":["C++","C#","CON"]}`,
		`{"url":"https://c.example.com","status_code":200,"cpe":[{"cpe":"cpe:2.3:a:x:thing_y:*"}]}`))
	for name, want := range map[string]string{
		"technologies/web-servers/apache-http-server.txt": "https://a.example.com/ [200] [2.4.49] [Hi]\n",
		"technologies/operating-systems/ubuntu.txt":       "https://a.example.com/ [200] [Hi]\n",
		"technologies/languages/php.txt":                  "https://a.example.com/ [200] [7.4.1] [Hi]\n",
		"technologies/unclassified/cplusplus.txt":         "http://b.example.com:8080/ [404]\n",
		"technologies/unclassified/csharp.txt":            "http://b.example.com:8080/ [404]\n",
		"technologies/unclassified/con-tech.txt":          "http://b.example.com:8080/ [404]\n",
		"technologies/unconfirmed/thing-y.txt":            "https://c.example.com/ [200]\n",
		"ports/8080-http.txt":                             "http://b.example.com:8080/ [404]\n",
	} {
		if files[name] != want {
			t.Errorf("%s: %q, want %q", name, files[name], want)
		}
	}
	for _, want := range []string{"!   8080 http", "Apache HTTP Server path traversal", "2.4.49 (1)", "[MEDIUM] End-of-life PHP"} {
		if !strings.Contains(files["report.txt"], want) {
			t.Errorf("report.txt lacks %q:\n%s", want, files["report.txt"])
		}
	}
	rows, err := csv.NewReader(strings.NewReader(files["assets.csv"])).ReadAll()
	if err != nil || len(rows) != 4 {
		t.Fatalf("assets.csv: %v %v", err, rows)
	}
	for _, row := range rows {
		for _, c := range row {
			if strings.HasPrefix(c, "=") {
				t.Errorf("formula in assets.csv: %q", c)
			}
		}
	}
	if !strings.Contains(files["indicators/vulnerabilities.csv"], "vuln-apache-2449") {
		t.Error("vulnerabilities.csv lacks the Apache indicator")
	}
}

func TestRerunReplacesOnlyItsOwnFiles(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, inventory(t, analyze.Filter{}, `{"url":"https://a.example.com","status_code":200,"webserver":"nginx"}`))
	own := filepath.Join(dir, "technologies", "web-servers", "notes.txt")
	if err := os.WriteFile(own, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	files := write(t, dir, inventory(t, analyze.Filter{}, `{"url":"https://a.example.com","status_code":200,"tech":["PHP"]}`))
	if _, ok := files["technologies/web-servers/nginx.txt"]; ok {
		t.Error("a technology of the earlier run is still listed")
	}
	if files["technologies/web-servers/notes.txt"] != "mine" {
		t.Error("the user's own file is gone")
	}
}

func TestForeignManifestIsRefused(t *testing.T) {
	r := inventory(t, analyze.Filter{}, `{"url":"https://a.example.com","status_code":200}`)
	for _, text := range []string{`{"name":"something else"}`, `not json`, `{"tool":"httpxray","files":["../victim.txt"]}`} {
		root := t.TempDir()
		dir := filepath.Join(root, "out")
		victim := filepath.Join(root, "victim.txt")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for p, c := range map[string]string{victim: "x", filepath.Join(dir, manifestName): text} {
			if err := os.WriteFile(p, []byte(c), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := WriteFingerprints(dir, r, Options{}); err == nil {
			t.Errorf("%s: no error", text)
		}
		if _, err := os.Stat(victim); err != nil {
			t.Errorf("%s: a file outside the directory was deleted", text)
		}
	}
}

// Hiding the finding must not uncover the secret in URLs and titles.
func TestSecretsStayMaskedWhenFiltered(t *testing.T) {
	key := "AIza" + strings.Repeat("Sy4", 11) + "Ab"
	line := `{"url":"https://a.example.com/?key=` + key + `","status_code":302,"title":"` + key + `","location":"/login?apiKey=` + key + `&mode=login","tech":["PHP:7.1"]}`
	for name, f := range map[string]analyze.Filter{"all": {}, "without secrets": {ExcludeCategories: []string{"secrets"}}, "critical only": {MinSeverity: model.Critical}} {
		r := inventory(t, f, line)
		if name == "all" && !strings.Contains(renderResult(t, "csv", r), "secrets") {
			t.Fatal("the key was not recognised, so this test proves nothing")
		}
		for file, text := range write(t, t.TempDir(), r) {
			if strings.Contains(text, key) {
				t.Errorf("%s: %s leaks the key", name, file)
			}
		}
		for _, format := range Formats {
			if strings.Contains(renderResult(t, format, r), key) {
				t.Errorf("%s: %s report leaks the key", name, format)
			}
		}
	}
}

func TestManyUnknownNamesShareAFile(t *testing.T) {
	defer func(n int) { maxCustomFiles = n }(maxCustomFiles)
	maxCustomFiles = 20
	var lines []string
	for i := 0; i < maxCustomFiles+50; i++ {
		n := strconv.Itoa(i)
		lines = append(lines, `{"url":"https://h`+n+`.example.com","status_code":200,"webserver":"inhouse`+n+`"}`)
	}
	files := write(t, t.TempDir(), inventory(t, analyze.Filter{}, lines...))
	if len(files) > maxCustomFiles+20 || strings.Count(files["technologies/custom-servers/_other.txt"], "\n") != 50 {
		t.Errorf("%d files, %d lines in the shared one", len(files), strings.Count(files["technologies/custom-servers/_other.txt"], "\n"))
	}
}
