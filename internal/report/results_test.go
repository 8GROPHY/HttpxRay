package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/8GROPHY/httpxray/internal/analyze"
	"github.com/8GROPHY/httpxray/internal/model"
)

func results(t *testing.T, dir string, r *analyze.Result) map[string]string {
	t.Helper()
	n, err := WriteResults(dir, r, Options{})
	if err != nil {
		t.Fatal(err)
	}
	files := tree(t, dir)
	var index struct{ Lists []urlList }
	if err := json.Unmarshal([]byte(files[resultsIndex]), &index); err != nil || len(index.Lists) != n {
		t.Fatalf("index: %v, %d lists, want %d", err, len(index.Lists), n)
	}
	for _, l := range index.Lists {
		if got := strings.Count(files[l.File], "\n"); got != l.Count || got == 0 {
			t.Errorf("%s has %d lines, the index says %d", l.File, got, l.Count)
		}
	}
	return files
}

func TestResults(t *testing.T) {
	lines := []string{
		`{"url":"https://b.example.com","status_code":200,"title":"Dashboard [Jenkins]","tech":["Jenkins","PHP:7.4.1","C++"]}`,
		`{"url":"https://a.example.com","status_code":200,"tech":["PHP:8.3","CON","../../evil:x","Exposed Panel","日本"]}`,
		`{"url":"https://c.example.com","status_code":200,"cpe":[{"cpe":"cpe:2.3:a:x:thing_y:*"}]}`,
	}
	files := results(t, t.TempDir(), inventory(t, analyze.Filter{}, lines...))
	a, b := "https://a.example.com/\n", "https://b.example.com/\n"
	for name, want := range map[string]string{
		"php-urls.txt":                      a + b,
		"jenkins-urls.txt":                  b,
		"cplusplus-urls.txt":                b,
		"con-tech-urls.txt":                 a,
		"evil-x-urls.txt":                   a,
		"exposed-panel-urls.txt":            b, // the finding category
		"exposed-panel-technology-urls.txt": a,
		"other-technologies-urls.txt":       a,
		"thing-y-urls.txt":                  "", // only a guess
	} {
		if files[name] != want {
			t.Errorf("%s: %q, want %q", name, files[name], want)
		}
	}

	// Filters hide finding categories, not technologies.
	files = results(t, t.TempDir(), inventory(t, analyze.Filter{MinSeverity: model.Critical}, lines...))
	if files["exposed-panel-urls.txt"] != a || files["php-urls.txt"] != a+b {
		t.Errorf("filtered: %q", files)
	}
}

func TestResultsRerun(t *testing.T) {
	dir := t.TempDir()
	nginx := inventory(t, analyze.Filter{}, `{"url":"https://a.example.com","status_code":200,"webserver":"nginx"}`)
	php := inventory(t, analyze.Filter{}, `{"url":"https://a.example.com","status_code":200,"tech":["PHP"]}`)
	results(t, dir, nginx)
	results(t, dir, nginx)
	own := filepath.Join(dir, "php-urls.txt")
	if err := os.WriteFile(own, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteResults(dir, php, Options{}); err == nil {
		t.Error("a file of the user was replaced")
	}
	if files := tree(t, dir); files["php-urls.txt"] != "mine" || files["nginx-urls.txt"] == "" {
		t.Errorf("a refused run changed the directory: %q", files)
	}
	if err := os.Rename(own, filepath.Join(dir, "notes.txt")); err != nil {
		t.Fatal(err)
	}
	files := results(t, dir, php)
	if files["nginx-urls.txt"] != "" || files["notes.txt"] != "mine" || files["php-urls.txt"] == "" {
		t.Errorf("after the second scan: %q", files)
	}
}

func TestResultsMaskSecrets(t *testing.T) {
	key := "AIza" + strings.Repeat("Sy4", 11) + "Ab"
	r := inventory(t, analyze.Filter{},
		`{"url":"https://a.example.com/?key=`+key+`","status_code":200,"tech":["PHP"]}`,
		`{"url":"https://a.example.com/?n=1&key=`+key+`","status_code":200,"tech":["PHP"]}`)
	files := results(t, t.TempDir(), r)
	if files["php-urls.txt"] != "https://a.example.com/\n" || files["secrets-urls.txt"] == "" {
		t.Errorf("%q", files)
	}
	for name, text := range files {
		if strings.Contains(text, key) {
			t.Errorf("%s leaks the key", name)
		}
	}
}

func TestResultsLimitUnknownNames(t *testing.T) {
	defer func(n int) { maxCustomFiles = n }(maxCustomFiles)
	maxCustomFiles = 20
	var lines []string
	for i := 0; i < maxCustomFiles+50; i++ {
		n := strconv.Itoa(i)
		lines = append(lines, `{"url":"https://h`+n+`.example.com","status_code":200,"webserver":"inhouse`+n+`"}`)
	}
	files := results(t, t.TempDir(), inventory(t, analyze.Filter{}, lines...))
	if n := strings.Count(files["other-technologies-urls.txt"], "\n"); n != 50 {
		t.Errorf("%d lines in the shared file", n)
	}
}

// Keys are recognised by their form, whatever the parameter is called, and by
// the parameter's name, whatever they look like.
func TestKeysInQueryStrings(t *testing.T) {
	for _, q := range []string{
		"key=AIza" + strings.Repeat("Sy4", 11) + "Ab",
		"id=AKIA" + strings.Repeat("Q7", 8),
		"t=ghp_" + strings.Repeat("a1", 18),
		"x=sk_" + "live_" + strings.Repeat("b2", 12),
		"x=xoxb-" + strings.Repeat("c3", 8),
		"client_secret=made0up1value",
		"access_key=made0up1value",
	} {
		_, key, _ := strings.Cut(q, "=")
		r := inventory(t, analyze.Filter{}, `{"url":"https://a.example.com/p?n=1&`+q+`","status_code":200,"tech":["PHP"]}`)
		for _, format := range append([]string{URLs}, Formats...) {
			if strings.Contains(renderResult(t, format, r), key) {
				t.Errorf("%s: %s leaks the key", q, format)
			}
		}
		if got := renderResult(t, URLs, r); got != "https://a.example.com/p\n" {
			t.Errorf("%s: list %q", q, got)
		}
		if got := results(t, t.TempDir(), r)["php-urls.txt"]; got != "https://a.example.com/p\n" {
			t.Errorf("%s: results %q", q, got)
		}
		var b strings.Builder
		if err := Write(&b, URLs, r, Options{ShowSecrets: true}); err != nil || !strings.Contains(b.String(), key) {
			t.Errorf("%s: -show-secrets hides the key: %q", q, b.String())
		}
	}
	// An ordinary query stays as it is.
	r := inventory(t, analyze.Filter{}, `{"url":"https://a.example.com/login?key=home&page=2","status_code":200,"title":"Login","tech":["PHP"]}`)
	if got := renderResult(t, URLs, r); got != "https://a.example.com/login?key=home&page=2\n" {
		t.Errorf("ordinary query: %q", got)
	}
}
