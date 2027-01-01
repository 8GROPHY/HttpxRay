package report

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"html/template"
	"io"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/8GROPHY/httpxray/internal/analyze"
	"github.com/8GROPHY/httpxray/internal/model"
	"github.com/8GROPHY/httpxray/internal/textutil"
)

//go:embed html
var htmlFiles embed.FS

func htmlFile(name string) string {
	b, err := htmlFiles.ReadFile("html/" + name)
	if err != nil {
		panic(err)
	}
	return string(b)
}

var (
	htmlScript   = htmlFile("report.js")
	htmlStyle    = htmlFile("report.css")
	htmlTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
		"n": Number, "pct": percent, "label": label, "count": countOf, "inc": func(i int) int { return i + 1 },
	}).Parse(htmlFile("report.tmpl")))
)

// bar is one row of a bar chart. Widths are percentages of the longest bar.
type bar struct {
	Label, Note string
	Value       int
	Width       float64
	Class       string // colour of a plain bar
	Parts       []part // or the parts of a stacked one
	Tip         string
	Link        template.URL // the view and filter it opens: urls?class=live
}

type part struct {
	Name, Key, Class string
	Value            int
	Share            float64 // percent of the whole
	URLs             int     // for a severity: distinct URLs
	Link             template.URL
}

type firstRow struct {
	Row, Score              int
	Severity                string
	URL, Title, Why, Status string
	Change                  string
}

type coverage struct {
	Name  string
	Value int
	Width float64
}

type htmlPage struct {
	CSP     string
	Style   template.CSS
	Script  template.JS
	Data    []template.HTML // see htmldata.go
	Version string
	Date    string
	Files   []htmlInput
	S       *analyze.Summary

	Hosts, IPs, Live      int
	Urgent, UrgentAssets  int // critical and high
	Points                []string
	Severity              []part
	TopCategories, Scores []bar
	First                 []firstRow
	Status                []part
	Codes, Classes        []bar
	Coverage              []coverage
	Clusters              []analyze.Cluster
	TargetsRisk, TopTech  []bar
	Servers, TopPorts     []bar
	Shield                []part
	HasInventory          bool

	// Entries of each view.
	Rules, Subdomains, Techs, ServerKinds, Services, PortKinds, ChangesTotal int
}

type htmlInput struct {
	Name, Format, Size string
}

var statusNames = [6]string{"No response", "1xx", "2xx success", "3xx redirect", "4xx client error", "5xx server error"}

var statusKeys = [6]string{"none", "1xx", "2xx", "3xx", "4xx", "5xx"}

var codeNames = map[string]string{"none": "no response recorded", "200": "OK", "201": "Created", "202": "Accepted", "204": "No Content", "206": "Partial Content",
	"301": "Moved Permanently", "302": "Found", "303": "See Other", "304": "Not Modified", "307": "Temporary Redirect", "308": "Permanent Redirect",
	"400": "Bad Request", "401": "Unauthorized", "402": "Payment Required", "403": "Forbidden", "404": "Not Found", "405": "Method Not Allowed",
	"406": "Not Acceptable", "408": "Request Timeout", "409": "Conflict", "410": "Gone", "415": "Unsupported Media Type", "418": "I'm a teapot",
	"421": "Misdirected Request", "422": "Unprocessable Content", "426": "Upgrade Required", "429": "Too Many Requests", "451": "Unavailable For Legal Reasons",
	"500": "Internal Server Error", "501": "Not Implemented", "502": "Bad Gateway", "503": "Service Unavailable", "504": "Gateway Timeout",
	"520": "Cloudflare: unknown error", "521": "Cloudflare: server is down", "522": "Cloudflare: timed out", "523": "Cloudflare: unreachable",
	"525": "Cloudflare: TLS handshake failed", "526": "Cloudflare: invalid certificate", "530": "Cloudflare: error 1xxx"}

// labelNames holds names that label cannot derive from the identifier.
var labelNames = map[string]string{"api": "API", "cdn": "CDN", "cname": "CNAME", "cpe": "CPE", "ip": "IP address", "tls": "TLS",
	"tech": "Technologies", "webserver": "Web server", "header": "Headers", "wordpress": "WordPress", "auth": "Login required",
	"waf-challenge": "WAF challenge", "cdn-waf": "CDN and WAF", "cms": "CMS", "cms-extensions": "CMS extensions",
	"saas-services": "SaaS services", "devops-monitoring": "DevOps and monitoring", "javascript-frameworks": "JavaScript frameworks",
	"javascript-libraries": "JavaScript libraries", "databases-data": "Databases and data", "protocols-security": "Protocols and security",
	"ui-frameworks": "UI frameworks", "analytics-marketing": "Analytics and marketing", "ecommerce-payments": "E-commerce and payments",
	"wordpress-plugins": "WordPress plugins", "wordpress-themes": "WordPress themes"}

// label turns an identifier such as "exposed-panel" into "Exposed panel".
func label(s string) string {
	if v, ok := labelNames[s]; ok || s == "" {
		return v
	}
	return strings.ToUpper(s[:1]) + strings.NewReplacer("-", " ", "_", " ").Replace(s[1:])
}

func clip(s string, n int) string { return textutil.Truncate(textutil.Clean(s), n) }

func share(n, of int) float64 {
	if of == 0 {
		return 0
	}
	return 100 * float64(n) / float64(of)
}

// scale sets the widths of bars relative to the longest one.
func scale(list []bar) []bar {
	most := 0
	for _, b := range list {
		most = max(most, b.Value)
	}
	for i := range list {
		list[i].Width = share(list[i].Value, most)
	}
	return list
}

func severityParts(n [5]int) (parts []part, tip string) {
	total := 0
	for _, v := range n {
		total += v
	}
	var words []string
	for i, sv := range model.Severities {
		if n[i] > 0 {
			parts = append(parts, part{Name: label(sv.String()), Key: sv.String(), Class: "sev-" + sv.String(), Value: n[i], Share: share(n[i], total)})
			words = append(words, Number(n[i])+" "+sv.String())
		}
	}
	return parts, strings.Join(words, ", ")
}

func sevIndex(s model.Severity) int { return int(model.Critical) - int(s) }

func countBars(m map[string]int, limit int, row func(name string) bar) []bar {
	var out []bar
	for k, v := range m {
		b := row(k)
		b.Value = v
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Value != out[j].Value {
			return out[i].Value > out[j].Value
		}
		return out[i].Label < out[j].Label
	})
	return scale(out[:min(len(out), limit)])
}

func statusClass(code int) string {
	if d := code / 100; d >= 1 && d <= 5 {
		return "st-" + strconv.Itoa(d)
	}
	return "none"
}

func size(n int64) string {
	switch {
	case n <= 0:
		return ""
	case n < 1<<10:
		return strconv.FormatInt(n, 10) + " bytes"
	case n < 1<<20:
		return strconv.FormatFloat(float64(n)/(1<<10), 'f', 1, 64) + " KB"
	}
	return strconv.FormatFloat(float64(n)/(1<<20), 'f', 1, 64) + " MB"
}

// writeHTML writes one self-contained page. It loads nothing: styles, script
// and data are inside, and a content security policy blocks everything else.
// Text from scanned sites only ever reaches the page through html/template or,
// in the script, as text nodes.
func writeHTML(w io.Writer, r *analyze.Result, opt Options) error {
	p, err := newHTMLPage(r, opt)
	if err != nil {
		return err
	}
	return htmlTemplate.Execute(w, p)
}

func newHTMLPage(r *analyze.Result, opt Options) (*htmlPage, error) {
	s := &r.Summary
	sum := sha256.Sum256([]byte(htmlScript))
	p := &htmlPage{
		CSP: "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; script-src 'sha256-" +
			base64.StdEncoding.EncodeToString(sum[:]) + "'",
		Style: template.CSS(htmlStyle), Script: template.JS(htmlScript), // #nosec G203: both are embedded files
		Version: opt.ToolVersion, Date: opt.Generated.Format("2 January 2006, 15:04"), S: s, Live: s.ByClass[model.ClassLive],
		HasInventory: r.Inventory != nil, ChangesTotal: len(r.Changes),
	}
	for _, f := range r.Files {
		p.Files = append(p.Files, htmlInput{clip(filepath.Base(f.File), 120), string(f.Format), size(f.Bytes)})
	}
	d := newHTMLData(r, opt)
	p.findings(r, opt)
	p.responses(r, opt)
	p.technology(r, d)
	p.keyPoints(r)
	var err error
	p.Data, err = d.encode()
	return p, err
}

// findings fills the finding statistics.
func (p *htmlPage) findings(r *analyze.Result, opt Options) {
	targets := make([]targetRow, len(r.Targets))
	byDomain := make(map[string]*targetRow, len(targets))
	for i, t := range r.Targets {
		targets[i] = targetRow{Domain: clip(t.Domain, 253), Assets: t.Assets}
		byDomain[t.Domain] = &targets[i]
		p.Hosts += t.Hosts
	}
	rules := map[*model.RuleMeta]bool{}
	perSev := [5]int{}
	perCat := map[string]*[5]int{}
	for i := range r.Groups {
		g := &r.Groups[i]
		m, n, sv := g.Rule, len(g.Hits), sevIndex(g.Rule.Severity)
		rules[m] = true
		perSev[sv] += n
		if perCat[m.Category] == nil {
			perCat[m.Category] = new([5]int)
		}
		perCat[m.Category][sv] += n
		if t := byDomain[g.Domain]; t != nil {
			t.Sev[sv] += n
		}
	}
	p.Rules = len(rules)
	p.Urgent = perSev[0] + perSev[1]
	for c, n := range perCat {
		b := bar{Label: label(c), Link: link("urls", "cat", c)}
		b.Parts, b.Tip = severityParts(*n)
		for _, v := range n {
			b.Value += v
		}
		p.TopCategories = append(p.TopCategories, b)
	}
	sort.Slice(p.TopCategories, func(i, j int) bool {
		x, y := &p.TopCategories[i], &p.TopCategories[j]
		if x.Value != y.Value {
			return x.Value > y.Value
		}
		return x.Label < y.Label
	})
	p.TopCategories = scale(p.TopCategories[:min(len(p.TopCategories), 8)])

	var scores [10]int
	var urls [5]int
	at := make(map[*model.Asset]int, 8)
	for i, a := range r.Assets {
		scores[min(max(a.Score, 0)/10, 9)]++
		var has [5]bool
		for j := range a.Findings {
			has[sevIndex(a.Findings[j].Rule.Severity)] = true
		}
		for j, ok := range has {
			if ok {
				urls[j]++
			}
		}
		if has[0] || has[1] {
			p.UrgentAssets++
		}
		at[a] = i
	}
	p.Severity, _ = severityParts(perSev)
	for i := range p.Severity {
		v, _ := model.ParseSeverity(p.Severity[i].Key)
		p.Severity[i].URLs = urls[sevIndex(v)]
	}
	for i, n := range scores {
		to := i*10 + 9
		if i == 9 {
			to = 100
		}
		name := strconv.Itoa(i*10) + "-" + strconv.Itoa(to)
		b := bar{Label: name, Value: n, Tip: "Score " + name + ": " + countOf(n, "URL")}
		if n > 0 {
			b.Link = link("urls", "score", name, "show", "found")
		}
		p.Scores = append(p.Scores, b)
	}
	scale(p.Scores)

	for _, a := range startWith(r.Assets, 8) {
		worst := model.Info
		for i := range a.Findings {
			worst = max(worst, a.Findings[i].Rule.Severity)
		}
		f := firstRow{Row: at[a], Score: a.Score, Severity: worst.String(), URL: clip(maskedLink(a.URL, a, opt), 1000), Title: clip(maskText(a.Title, a, opt), 100),
			Why: strings.Trim(reasons(a), "()"), Change: changeNames[a.Change]}
		if a.StatusCode > 0 {
			f.Status = strconv.Itoa(a.StatusCode)
		}
		p.First = append(p.First, f)
	}
	p.targets(targets)
}

// link names a view and its filters, as the script reads them.
func link(view string, filters ...string) template.URL {
	q := url.Values{}
	for i := 0; i < len(filters); i += 2 {
		q.Set(filters[i], filters[i+1])
	}
	return template.URL(view + "?" + q.Encode()) // #nosec G203: the values are encoded
}

// startWith picks the best assets with a different main finding each, so that
// one widespread issue does not fill the list. Assets must be sorted by score.
func startWith(assets []*model.Asset, n int) []*model.Asset {
	var out []*model.Asset
	rules, roots := map[*model.RuleMeta]bool{}, map[string]int{}
	for _, a := range assets {
		if len(out) == n {
			break
		}
		if len(a.Findings) == 0 || rules[a.Findings[0].Rule] || roots[a.Root] >= 3 {
			continue
		}
		rules[a.Findings[0].Rule] = true
		roots[a.Root]++
		out = append(out, a)
	}
	return out
}

// targetRow is a domain with its findings, critical ones first.
type targetRow struct {
	Domain string
	Assets int
	Sev    [5]int
}

// riskier orders domains by their worst findings.
func riskier(x, y *targetRow) bool {
	for i := range x.Sev {
		if x.Sev[i] != y.Sev[i] {
			return x.Sev[i] > y.Sev[i]
		}
	}
	return x.Assets > y.Assets
}

func (p *htmlPage) targets(rows []targetRow) {
	sort.SliceStable(rows, func(i, j int) bool { return riskier(&rows[i], &rows[j]) })
	for i := range rows[:min(len(rows), 8)] {
		t := &rows[i]
		b := bar{Label: t.Domain, Link: link("urls", "domain", t.Domain, "show", "found")}
		b.Parts, b.Tip = severityParts(t.Sev)
		for _, n := range t.Sev {
			b.Value += n
		}
		if b.Value > 0 {
			p.TargetsRisk = append(p.TargetsRisk, b)
		}
	}
	scale(p.TargetsRisk)
}

func (p *htmlPage) responses(r *analyze.Result, opt Options) {
	s := p.S
	var digits [6]int
	for code, n := range s.ByStatus {
		c, _ := strconv.Atoi(code)
		if d := c / 100; d >= 1 && d <= 5 {
			digits[d] += n
		} else {
			digits[0] += n
		}
	}
	for _, d := range []int{2, 3, 4, 5, 1, 0} {
		if digits[d] > 0 {
			p.Status = append(p.Status, part{Name: statusNames[d], Class: statusClass(d * 100), Value: digits[d], Share: share(digits[d], s.Assets), Link: link("urls", "status", statusKeys[d])})
		}
	}
	p.Codes = countBars(s.ByStatus, 1000, func(code string) bar {
		c, _ := strconv.Atoi(code)
		b := bar{Label: code, Note: codeNames[code], Class: statusClass(c), Link: link("urls", "status", code)}
		if code == "none" {
			b.Label = "None"
		}
		return b
	})
	p.Classes = countBars(s.ByClass, 1000, func(c string) bar { return bar{Label: label(c), Link: link("urls", "class", c)} })
	for name, n := range s.FieldCoverage {
		p.Coverage = append(p.Coverage, coverage{label(name), n, share(n, s.Assets)})
	}
	sort.Slice(p.Coverage, func(i, j int) bool {
		if p.Coverage[i].Value != p.Coverage[j].Value {
			return p.Coverage[i].Value > p.Coverage[j].Value
		}
		return p.Coverage[i].Name < p.Coverage[j].Name
	})
	for _, c := range r.Clusters[:min(len(r.Clusters), htmlClusters)] {
		c = maskCluster(c, opt)
		c.Example, c.Title, c.Domain = clip(c.Example, 200), clip(c.Title, 100), clip(c.Domain, 253)
		p.Clusters = append(p.Clusters, c)
	}
}

// technology fills the charts on what the URLs run. They link to the same URLs
// that they count.
func (p *htmlPage) technology(r *analyze.Result, d *htmlReportData) {
	p.Subdomains, p.ServerKinds, p.PortKinds = d.hosts.len(), len(d.Products)-1, len(d.Ports)-1
	uses := map[string]int{}
	for i, t := range d.Techs {
		if t.urls == 0 {
			continue
		}
		p.Techs++
		if t.Service {
			p.Services++
		}
		uses[strconv.Itoa(i)] = t.urls
	}
	p.TopTech = countBars(uses, 8, func(k string) bar {
		i, _ := strconv.Atoi(k)
		t := &d.Techs[i]
		return bar{Label: t.Name, Note: label(t.Category), Link: link("urls", "tech", t.Key)}
	})
	servers := map[string]int{}
	for i, name := range d.Products[1:] {
		servers[name] = d.productURLs[i+1]
	}
	p.Servers = countBars(servers, 8, func(name string) bar { return bar{Label: name, Link: link("urls", "server", name)} })
	ports := map[string]int{}
	for i := range d.Ports[1:] {
		ports[strconv.Itoa(i+1)] = d.Ports[i+1].urls
	}
	p.TopPorts = countBars(ports, 8, func(k string) bar {
		i, _ := strconv.Atoi(k)
		o := &d.Ports[i]
		return bar{Label: o.Port, Note: strings.TrimSpace(o.Scheme + " " + o.Service), Link: link("urls", "port", o.key())}
	})
	if r.All == nil {
		return
	}
	p.IPs = r.All.IPs
	var n [3]int
	for i := range r.All.Assets {
		n[front(r.All.Assets[i].Asset)]++
	}
	for i, x := range []part{{Name: "Nothing recorded", Class: "none", Link: link("urls", "front", "none")},
		{Name: "Behind a CDN or WAF", Class: "st-2", Link: link("urls", "front", "shield")},
		{Name: "On a known cloud", Class: "st-3", Link: link("urls", "front", "cloud")}} {
		if x.Value = n[i]; x.Value > 0 {
			x.Share = share(x.Value, len(r.All.Assets))
			p.Shield = append(p.Shield, x)
		}
	}
}

// keyPoints says what the figures on the overview do not show.
func (p *htmlPage) keyPoints(r *analyze.Result) {
	s := p.S
	add := func(l ...string) { p.Points = append(p.Points, strings.Join(l, "")) }
	if s.Assets == 0 {
		add("No URL was in scope, so there is nothing to report.")
		return
	}
	if s.Findings == 0 {
		add("No finding passed the filters on ", countOf(s.Assets, "URL"), ".")
	}
	if s.Changes != nil {
		add("Since the baseline: ", changeWords(s.Changes), ".")
	}
	if len(r.Clusters) > 0 && r.Clusters[0].Count >= 10 {
		c := r.Clusters[0]
		add("The most repeated answer came from ", countOf(c.Count, "URL"), " on ", clip(c.Domain, 253), ", which points to one shared platform. Check one of them and skip the rest.")
	}
}
