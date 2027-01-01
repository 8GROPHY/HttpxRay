package report

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"

	"github.com/8GROPHY/httpxray/internal/analyze"
	"github.com/8GROPHY/httpxray/internal/fingerprint"
	"github.com/8GROPHY/httpxray/internal/model"
)

func htmlReport(t *testing.T, r *analyze.Result, opt Options) (string, htmlData) {
	t.Helper()
	var b bytes.Buffer
	if err := Write(&b, "html", r, opt); err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(b.String(), `<script type="application/json" id="data">`)
	raw, _, ok := strings.Cut(rest, "</script>")
	var d htmlData
	if err := json.Unmarshal([]byte(raw), &d); !ok || err != nil {
		t.Fatalf("data: %v in %.200s", err, raw)
	}
	return b.String(), d
}

// Everything a scanned site controls must stay text.
func TestHTMLUntrustedText(t *testing.T) {
	const bad = `</script><script>alert(1)</script><img src=x onerror=alert(1)>"'` + "\u2028{{.}}"
	rule := &model.RuleMeta{ID: "r", Name: bad, Category: bad, Severity: model.High, Description: bad, NextSteps: bad, References: []string{bad}}
	a := &model.Asset{URL: "https://a.example.com/" + bad, Host: bad, Root: bad, IP: bad, Title: bad, WebServer: bad, Tech: []string{bad}, Location: bad,
		CDNName: bad, Class: bad, StatusCode: 200, Score: 70, Findings: []model.Finding{{Rule: rule, Field: "title", Evidence: bad}}}
	tech := &fingerprint.Tech{Name: bad, Category: bad}
	r := &analyze.Result{
		Summary: analyze.Summary{Records: 1, Assets: 1, Findings: 1, FlaggedAssets: 1, Domains: 1, ByStatus: map[string]int{"200": 1},
			ByClass: map[string]int{bad: 1}, FieldCoverage: map[string]int{"title": 1}, Hints: []string{bad}},
		Assets: []*model.Asset{a}, Groups: []analyze.Group{{Rule: rule, Domain: bad, Hits: []analyze.Hit{{Asset: a, Finding: &a.Findings[0]}}}},
		Clusters: []analyze.Cluster{{Domain: bad, Count: 20, Class: bad, Title: bad, Server: bad, Example: bad}},
		Targets:  []analyze.Target{{Domain: bad, Assets: 1, Hosts: 1}},
		Inventory: &analyze.Inventory{Catalogue: &fingerprint.Catalogue{}, Assets: []analyze.InventoryAsset{{Asset: a, Scheme: bad, Port: bad}},
			Techs: []analyze.TechUse{{Tech: tech, Confirmed: []int32{0}, Versions: []analyze.Count{{Name: bad, Count: 1}}}},
			Ports: []analyze.PortUse{{Port: bad, Scheme: bad, Assets: []int32{0}}}},
	}
	out, d := htmlReport(t, r, Options{ToolVersion: bad})
	if n := strings.Count(out, "<script"); n != 2 {
		t.Errorf("%d script elements, want 2", n)
	}
	for _, s := range []string{"<img", "<script>alert"} {
		if strings.Contains(out, s) {
			t.Errorf("the page holds %q", s)
		}
	}
	if len(d.Assets) != 1 || !strings.HasPrefix(d.Assets[0].Title, "</script>") {
		t.Errorf("the title changed: %+v", d.Assets)
	}
}

// The page must not load anything, and its policy must allow its own script.
func TestHTMLIsSelfContained(t *testing.T) {
	out, _ := htmlReport(t, result(), Options{})
	if m := regexp.MustCompile(`(?i)<(link|img|iframe|object|embed|base|form)\b|\b(src|srcset|action)=|@import|url\((https?:|//|data:)|href="[^#]|\b(fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon|innerHTML)\b`).FindString(out); m != "" {
		t.Errorf("the page holds %q", m)
	}
	at := strings.LastIndex(out, "<script>")
	code, _, _ := strings.Cut(out[at+len("<script>"):], "</script>")
	sum := sha256.Sum256([]byte(code))
	want := "script-src &#39;sha256-" + strings.ReplaceAll(base64.StdEncoding.EncodeToString(sum[:]), "+", "&#43;") + "&#39;"
	if !strings.Contains(out, "default-src &#39;none&#39;") || !strings.Contains(out, want) {
		t.Errorf("the policy does not match the script, want %s", want)
	}
}

func TestHTMLLimitsKeepTotals(t *testing.T) {
	defer func(a, b int) { htmlMaxAssets, htmlMaxTargets = a, b }(htmlMaxAssets, htmlMaxTargets)
	htmlMaxAssets, htmlMaxTargets = 2, 1
	rule := &model.RuleMeta{ID: "r", Name: "R", Category: "c", Severity: model.Low}
	crit := &model.RuleMeta{ID: "x", Name: "X", Category: "c", Severity: model.Critical}
	r := &analyze.Result{Targets: []analyze.Target{{Domain: "big.example", Assets: 9, Hosts: 9}, {Domain: "small.example", Assets: 1, Hosts: 1}}}
	for i := range 5 {
		a := &model.Asset{URL: fmt.Sprintf("https://h%d.big.example/", i), Root: "big.example", Score: 50 - i, Findings: []model.Finding{{Rule: rule}}}
		r.Assets = append(r.Assets, a)
		r.Groups = append(r.Groups, analyze.Group{Rule: rule, Domain: a.Root, Hits: []analyze.Hit{{Asset: a, Finding: &a.Findings[0]}}})
	}
	last := &model.Asset{URL: "https://small.example/", Root: "small.example", Score: 1, Findings: []model.Finding{{Rule: crit}}}
	r.Assets = append(r.Assets, last)
	r.Groups = append(r.Groups, analyze.Group{Rule: crit, Domain: last.Root, Hits: []analyze.Hit{{Asset: last, Finding: &last.Findings[0]}}})
	r.Summary = analyze.Summary{Assets: 10, Findings: 6, FlaggedAssets: 6}
	out, d := htmlReport(t, r, Options{})
	if len(d.Assets) != 2 || len(d.Targets) != 1 || d.Targets[0].Domain != "small.example" {
		t.Errorf("limits: %d assets, targets %+v", len(d.Assets), d.Targets)
	}
	if d.Rules[0].Assets != 5 || d.Targets[0].Sev != [5]int{1} || d.Targets[0].Flagged != 1 {
		t.Errorf("totals: %+v %+v", d.Rules, d.Targets)
	}
	for _, s := range []string{"the 2 highest-scoring assets, of 6", "the 1 domains with the most serious findings, of 2"} {
		if !strings.Contains(out, s) {
			t.Errorf("no note %q", s)
		}
	}
}

func TestHTMLEmpty(t *testing.T) {
	if out, _ := htmlReport(t, &analyze.Result{}, Options{}); !strings.Contains(out, "nothing to report") || !strings.HasSuffix(out, "</html>\n") {
		t.Error("empty result")
	}
}
