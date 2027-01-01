package report

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/8GROPHY/httpxray/internal/analyze"
	"github.com/8GROPHY/httpxray/internal/model"
)

func result() *analyze.Result {
	rule := &model.RuleMeta{ID: "r1", Name: "Rule, one", Category: "cat", Severity: model.High, Confidence: model.Firm, NextSteps: "Check \"it\"."}
	sec := &model.RuleMeta{ID: "r2", Name: "Secret", Category: "secrets", Severity: model.Critical}
	a := &model.Asset{URL: "https://a.example.com/", Host: "a.example.com", Root: "example.com", Title: "=cmd|' /C calc'!A0", StatusCode: 200, Class: "live", Score: 60,
		Tech: []string{"Nginx"}, Findings: []model.Finding{{Rule: rule, Field: "title", Evidence: "\x1b[31mx<y>"}}}
	b := &model.Asset{URL: "https://b.example.com/?access_token=SUPERSECRETVALUE", Host: "b.example.com", Root: "example.com", StatusCode: 302, Class: "redirect", Score: 50,
		Location: "https://c.example.com/#SUPERSECRETVALUE", Secrets: []string{"SUPERSECRETVALUE"}, Findings: []model.Finding{{Rule: sec, Field: "path", Evidence: "\x00SUPERSECRETVALUE"}}}
	return &analyze.Result{
		Summary:  analyze.Summary{Records: 2, Assets: 2, Findings: 2, FlaggedAssets: 2, Groups: 2, BySeverity: map[string]int{"high": 1, "critical": 1}},
		Assets:   []*model.Asset{a, b},
		All:      &analyze.Inventory{Assets: []analyze.InventoryAsset{{Asset: a}, {Asset: b}}},
		Clusters: []analyze.Cluster{{Domain: "example.com", Count: 2, Title: "key SUPERSECRETVALUE", Example: b.URL, Secrets: b.Secrets}},
		Groups: []analyze.Group{{Rule: sec, Domain: "example.com", Hits: []analyze.Hit{{Asset: b, Finding: &b.Findings[0]}}},
			{Rule: rule, Domain: "example.com", Hits: []analyze.Hit{{Asset: a, Finding: &a.Findings[0]}}}},
	}
}

func render(t *testing.T, format string, opt Options) string {
	t.Helper()
	var b bytes.Buffer
	opt.Generated = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if err := Write(&b, format, result(), opt); err != nil {
		t.Fatal(err)
	}
	if format == "html" {
		return b.String() + string(bytes.Join(unpackHTML(t, b.String()), nil))
	}
	return b.String()
}

func TestSecretsAreMasked(t *testing.T) {
	for _, f := range append([]string{URLs}, Formats...) {
		if out := render(t, f, Options{}); strings.Contains(out, "SUPERSECRET") {
			t.Errorf("%s leaks the secret:\n%s", f, out)
		}
		if out := render(t, f, Options{ShowSecrets: true}); !strings.Contains(out, "SUPERSECRETVALUE") {
			t.Errorf("%s hides the secret although asked to show it", f)
		}
	}
}

func TestUntrustedTextIsNeutralised(t *testing.T) {
	for _, f := range []string{"csv", "txt", "md", URLs} {
		if out := render(t, f, Options{}); strings.ContainsAny(out, "\x1b\x00") {
			t.Errorf("%s holds control characters", f)
		}
	}
	rows, err := csv.NewReader(strings.NewReader(render(t, "csv", Options{}))).ReadAll()
	if err != nil || len(rows) != 3 {
		t.Fatalf("%d rows, %v", len(rows), err)
	}
	if got := rows[2][10]; !strings.HasPrefix(got, "'=") {
		t.Errorf("formula not escaped: %q", got)
	}
	if rows[2][17] != `Check "it".` || rows[2][5] != "Rule, one" {
		t.Errorf("row: %q", rows[2])
	}
}

func TestJSON(t *testing.T) {
	var doc struct {
		Tool   string
		Schema int `json:"schema_version"`
		Rules  []struct{ ID, Severity string }
		Groups []struct {
			Rule  string
			Count int
			URLs  []string
		}
		Assets []struct {
			URL      string
			Findings []struct{ Rule, Evidence string }
		}
	}
	if err := json.Unmarshal([]byte(render(t, "json", Options{})), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Tool != "httpxray" || doc.Schema != SchemaVersion || len(doc.Rules) != 2 || doc.Rules[0].Severity != "critical" ||
		len(doc.Groups) != 2 || doc.Groups[0].Count != 1 || len(doc.Assets) != 2 || doc.Assets[0].Findings[0].Rule != "r1" {
		t.Errorf("%+v", doc)
	}
	var b bytes.Buffer
	if err := Write(&b, "json", &analyze.Result{}, Options{}); err != nil || !json.Valid(b.Bytes()) {
		t.Errorf("empty result: %v, %s", err, b.String())
	}
	for _, l := range strings.Split(strings.TrimSpace(render(t, "jsonl", Options{})), "\n") {
		if !json.Valid([]byte(l)) {
			t.Errorf("bad line %s", l)
		}
	}
}

func TestTextLimitsAndColor(t *testing.T) {
	if out := render(t, "txt", Options{MaxGroups: 1}); !strings.Contains(out, "1 more groups") {
		t.Errorf("group limit:\n%s", out)
	}
	if !strings.Contains(render(t, "txt", Options{Color: true}), "\x1b[1;31m") {
		t.Error("no colour")
	}
	if Number(1234567) != "1,234,567" || Number(12) != "12" {
		t.Error("Number")
	}
}

func TestWriteFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "r.json")
	for range 2 { // the second write replaces the first
		if err := WriteFile(p, "json", result(), Options{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := WriteFile(filepath.Join(dir, "r.x"), "nope", result(), Options{}); err == nil {
		t.Error("unknown format accepted")
	}
	if e, _ := os.ReadDir(dir); len(e) != 1 {
		t.Errorf("%d files left behind", len(e))
	}
}

func TestFirstLook(t *testing.T) {
	var in []*model.Asset
	for i, root := range []string{"a", "a", "a", "b", "a", "c"} {
		in = append(in, &model.Asset{Root: root, Score: 90 - i})
	}
	scores := func(l []*model.Asset) (out []int) {
		for _, a := range l {
			out = append(out, a.Score)
		}
		return out
	}
	if got := scores(firstLook(in, 4, 2)); !slices.Equal(got, []int{90, 89, 87, 85}) {
		t.Errorf("capped: %v", got)
	}
	if got := scores(firstLook(in, 9, 1)); !slices.Equal(got, []int{90, 89, 88, 87, 86, 85}) {
		t.Errorf("with room left: %v", got)
	}
}

// A rule that is not about secrets may quote the same text as one that is.
func TestOtherEvidenceDoesNotLeakSecrets(t *testing.T) {
	const key = "SUPERSECRETVALUE"
	other := &model.RuleMeta{ID: "other", Name: "Other"}
	a := &model.Asset{URL: "https://a.example.com/", Title: "page " + key, Secrets: []string{key}, Findings: []model.Finding{
		{Rule: &model.RuleMeta{ID: "sec"}, Field: "location", Evidence: "\x00" + key},
		{Rule: other, Field: "location", Evidence: "/?apiKey=" + key + "&mode=login"},
		{Rule: other, Field: "location", Evidence: "login?key=SUPERSECR"},
		{Rule: other, Field: "body", Evidence: "var k='" + key + "'"},
		{Rule: other, Field: "webserver", Evidence: "nginx"},
	}}
	for i := range a.Findings {
		if got := evidence(a, &a.Findings[i], Options{}); strings.Contains(got, "SUPERSECR") {
			t.Errorf("finding %d leaks: %q", i, got)
		}
	}
	if got := maskText(a.Title, a, Options{}); strings.Contains(got, key) {
		t.Errorf("title leaks: %q", got)
	}
	if got := evidence(a, &a.Findings[4], Options{}); got != "nginx" {
		t.Errorf("harmless evidence changed: %q", got)
	}
	if got := evidence(a, &a.Findings[1], Options{ShowSecrets: true}); got != "/?apiKey="+key+"&mode=login" {
		t.Errorf("show-secrets: %q", got)
	}
}

func TestChangesInReports(t *testing.T) {
	r := result()
	a := r.Assets[0]
	a.Change, a.Was = analyze.ChangeChanged, "[403] `old` \x1b[31m"
	a.Findings[0].New = true
	r.Changes, r.Summary.Changes = []*model.Asset{a}, &analyze.Changes{Changed: 1, NewFindings: 1}
	for format, want := range map[string][]string{
		"json": {`"changes":[`, `"change":"changed"`, `"new":true`, `"new_findings":1`}, "jsonl": {`"change":"changed"`, `"new":true`},
		"csv": {",changed,yes"}, "txt": {"New and changed since the baseline", "(new finding)", "1 changed"},
		"md": {"(was `[403] 'old'`)", "(new)"}, "html": {`id="changes"`, `<span class="flag new">changed</span>`},
	} {
		var b bytes.Buffer
		if err := Write(&b, format, r, Options{}); err != nil {
			t.Fatal(err)
		}
		for _, w := range want {
			if !strings.Contains(b.String(), w) {
				t.Errorf("%s lacks %q:\n%.1500s", format, w, b.String())
			}
		}
	}
}

// A page title must not become an image that a notes application loads.
func TestMarkdownIsInert(t *testing.T) {
	r := result()
	r.Assets[0].Title = "` ![x](https://evil.example/p.png) <img src=x>"
	var b bytes.Buffer
	if err := Write(&b, "md", r, Options{}); err != nil {
		t.Fatal(err)
	}
	if want := "`' ![x](https://evil.example/p.png) <img src=x>`"; !strings.Contains(b.String(), want) {
		t.Errorf("no %q in\n%s", want, b.String())
	}
}
