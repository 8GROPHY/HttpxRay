package report

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/8GROPHY/httpxray/fingerprints"
	"github.com/8GROPHY/httpxray/internal/analyze"
	"github.com/8GROPHY/httpxray/internal/fingerprint"
	"github.com/8GROPHY/httpxray/internal/model"
	"github.com/8GROPHY/httpxray/internal/signature"
	"github.com/8GROPHY/httpxray/signatures"
)

// unpackHTML returns the JSON of each piece of data in a page.
func unpackHTML(t *testing.T, page string) (out [][]byte) {
	t.Helper()
	for _, m := range regexp.MustCompile(`<script type="text/plain" class="data">([A-Za-z0-9+/=]+)</script>`).FindAllStringSubmatch(page, -1) {
		raw, err := base64.StdEncoding.DecodeString(m[1])
		if err != nil {
			t.Fatal(err)
		}
		z, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(z)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, b)
	}
	return out
}

// htmlColumnsOf joins the pieces as the script does.
type htmlColumnsOf struct {
	htmlReportData
	nums  map[string][]int
	texts map[string][]string
	sets  [][]int
}

func (c *htmlColumnsOf) text(column string, row int) string {
	return c.texts[strings.ToUpper(column)][c.nums[column][row]]
}

func (c *htmlColumnsOf) url(row int) string {
	scheme := c.nums["scheme"][row]
	u := []string{"", "http://", "https://", ""}[scheme]
	if scheme > 0 {
		u += c.text("host", row)
	}
	return u + c.text("rest", row)
}

func htmlReport(t *testing.T, r *analyze.Result, opt Options) (string, *htmlColumnsOf) {
	t.Helper()
	var b bytes.Buffer
	if err := Write(&b, "html", r, opt); err != nil {
		t.Fatal(err)
	}
	c := &htmlColumnsOf{nums: map[string][]int{}, texts: map[string][]string{}}
	pieces := unpackHTML(t, b.String())
	if err := json.Unmarshal(pieces[0], &c.htmlReportData); err != nil {
		t.Fatal(err)
	}
	for _, p := range pieces[1:] {
		var lists map[string]json.RawMessage
		if err := json.Unmarshal(p, &lists); err != nil {
			t.Fatal(err)
		}
		for k, raw := range lists {
			var err error
			switch {
			case k == "sets":
				var l [][]int
				err = json.Unmarshal(raw, &l)
				c.sets = append(c.sets, l...)
			case k == strings.ToUpper(k):
				var l []string
				err = json.Unmarshal(raw, &l)
				c.texts[k] = append(c.texts[k], l...)
			default:
				var l []int
				err = json.Unmarshal(raw, &l)
				c.nums[k] = append(c.nums[k], l...)
			}
			if err != nil {
				t.Fatalf("%s: %v", k, err)
			}
		}
	}
	return b.String(), c
}

// sampleResult analyses the synthetic sample as -oT does.
func sampleResult(t *testing.T, catalogue bool) *analyze.Result {
	t.Helper()
	var s signature.Set
	err := s.LoadFS(signatures.FS)
	if err != nil {
		t.Fatal(err)
	}
	o := analyze.Options{Targets: true, Everything: true}
	if o.Engine, err = signature.Compile(&s, signature.Overrides{}); err != nil {
		t.Fatal(err)
	}
	if catalogue {
		if o.Catalogue, err = fingerprint.Load(fingerprints.FS, nil, &s); err != nil {
			t.Fatal(err)
		}
	}
	r, err := analyze.Run(context.Background(), o, []analyze.Source{{Name: filepath.Join("..", "..", "testdata", "sample.jsonl")}})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The page must hold every URL, and every number must lead to what it counts.
func TestHTMLHoldsEverything(t *testing.T) {
	defer func(n int) { htmlPiece = n }(htmlPiece)
	htmlPiece = 7 // small enough to cut every list
	for _, catalogue := range []bool{true, false} {
		r := sampleResult(t, catalogue)
		_, d := htmlReport(t, r, Options{})
		want, got := map[string]bool{}, map[string]bool{}
		for _, a := range r.All.Assets {
			want[a.URL] = true
		}
		for _, c := range htmlColumns {
			if len(d.nums[c]) != d.Rows {
				t.Errorf("column %s has %d entries for %d URLs", c, len(d.nums[c]), d.Rows)
			}
		}
		findings, tech, class, product := 0, map[string]int{}, map[string]int{}, map[string]int{}
		for i := range d.Rows {
			got[d.url(i)] = true
			class[d.text("class", i)]++
			if i < len(r.Assets) && d.url(i) != r.Assets[i].URL {
				t.Errorf("row %d is %s, want %s", i, d.url(i), r.Assets[i].URL)
			}
			for range d.nums["count"][i] {
				x := d.Rules[d.nums["rule"][findings]>>1]
				if i >= len(r.Assets) || !slices.ContainsFunc(r.Assets[i].Findings, func(f model.Finding) bool { return f.Rule.ID == x.ID }) {
					t.Errorf("%s does not have %s", d.url(i), x.ID)
				}
				findings++
			}
			for _, x := range d.sets[d.nums["tech"][i]] {
				if d.nums["dmaybe"][x] == 0 {
					tech[d.Techs[d.nums["dtech"][x]].Name]++
				}
			}
			product[d.Products[d.nums["product"][d.nums["server"][i]]]]++
		}
		if len(want) != r.Summary.Assets || !reflect.DeepEqual(got, want) {
			t.Errorf("the page holds %d URLs, the scan %d", len(got), r.Summary.Assets)
		}
		if findings != r.Summary.Findings || findings != len(d.nums["rule"]) || !reflect.DeepEqual(class, r.Summary.ByClass) {
			t.Errorf("%d findings, want %d; classes %v, want %v", findings, r.Summary.Findings, class, r.Summary.ByClass)
		}
		if tech["Jenkins"] == 0 || product["nginx"] == 0 {
			t.Errorf("technologies %v, servers %v", tech, product)
		}
		p, err := newHTMLPage(r, Options{})
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range p.TopTech {
			if tech[b.Label] != b.Value {
				t.Errorf("the chart counts %d %s, the data %d", b.Value, b.Label, tech[b.Label])
			}
		}
		for _, b := range p.Servers {
			if product[b.Label] != b.Value {
				t.Errorf("the chart counts %d %s, the data %d", b.Value, b.Label, product[b.Label])
			}
		}
		if catalogue {
			for _, u := range r.Inventory.Techs {
				if n := len(u.Confirmed); n != tech[u.Tech.Name] {
					t.Errorf("%s on %d URLs, the inventory says %d", u.Tech.Name, tech[u.Tech.Name], n)
				}
			}
		}
	}
}

func TestSplitURL(t *testing.T) {
	for _, c := range []struct {
		url, host, rest string
		scheme          int32
	}{
		{"https://a.example.com:8443/x", "a.example.com", ":8443/x", 2},
		{"http://a.example.com", "a.example.com", "", 1},
		{"a.example.com", "a.example.com", "", 3},
		{"https://user@a.example.com/", "a.example.com", "https://user@a.example.com/", 0},
		{"/x", "", "/x", 0},
	} {
		if s, rest := splitURL(c.url, c.host); s != c.scheme || rest != c.rest {
			t.Errorf("%s: %d %q", c.url, s, rest)
		}
	}
	for in, want := range map[string]string{"nginx/1.18.0": "nginx", "Apache/2.4 (Unix)": "Apache", "Jetty(10.0.18)": "Jetty", "(x)": "(x)", "GitHub.com": "GitHub.com"} {
		if got := product(in); got != want {
			t.Errorf("product(%q) = %q", in, got)
		}
	}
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
		All: &analyze.Inventory{Catalogue: &fingerprint.Catalogue{}, Assets: []analyze.InventoryAsset{{Asset: a, Scheme: bad, Port: bad,
			Tech: []fingerprint.Detection{{Tech: tech, Version: bad, Confidence: model.Firm}}}},
			Ports: []analyze.PortUse{{Port: bad, Scheme: bad, Assets: []int32{0}}}},
	}
	r.Inventory = r.All
	out, d := htmlReport(t, r, Options{ToolVersion: bad})
	if data, all := strings.Count(out, `<script type="text/plain"`), strings.Count(out, "<script"); all != data+1 {
		t.Errorf("%d script elements besides the data, want 1", all-data)
	}
	for _, s := range []string{"<img", "<script>alert"} {
		if strings.Contains(out, s) {
			t.Errorf("the page holds %q", s)
		}
	}
	if d.Rows != 1 || !strings.HasPrefix(d.text("title", 0), "</script>") || d.Techs[0].Name != clip(bad, 100) {
		t.Errorf("the text changed: %q %+v", d.texts["TITLE"], d.Techs)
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

func TestHTMLEmpty(t *testing.T) {
	if out, _ := htmlReport(t, &analyze.Result{}, Options{}); !strings.Contains(out, "nothing to report") || !strings.HasSuffix(out, "</html>\n") {
		t.Error("empty result")
	}
}

// The overview must not repeat one widespread issue.
func TestHTMLStartWith(t *testing.T) {
	common, rare := &model.RuleMeta{ID: "common"}, &model.RuleMeta{ID: "rare"}
	var in []*model.Asset
	for i := range 20 {
		in = append(in, &model.Asset{Root: "a", Score: 90 - i, Findings: []model.Finding{{Rule: common}}})
	}
	in = append(in, &model.Asset{Root: "a", Score: 5, Findings: []model.Finding{{Rule: rare}, {Rule: common}}})
	if got := startWith(in, 8); len(got) != 2 || got[0].Score != 90 || got[1].Score != 5 {
		t.Errorf("%d assets: %+v", len(got), got)
	}
}

// Every menu entry and filter link must lead to a view that exists.
func TestHTMLLinks(t *testing.T) {
	r := sampleResult(t, true)
	r.Summary.Changes = &analyze.Changes{}
	out, _ := htmlReport(t, r, Options{})
	links := regexp.MustCompile(`href="#([a-z]+)`).FindAllStringSubmatch(out, -1)
	if len(links) < 12 {
		t.Errorf("only %d links", len(links))
	}
	for _, m := range links {
		if !strings.Contains(out, `<section id="`+m[1]+`"`) {
			t.Errorf("no view #%s", m[1])
		}
	}
	if strings.Count(out, "<h1 ") != strings.Count(out, "<section ") {
		t.Error("a view has no heading")
	}
}
