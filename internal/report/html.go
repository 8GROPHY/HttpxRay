package report

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"html/template"
	"io"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/8GROPHY/httpxray/internal/analyze"
	"github.com/8GROPHY/httpxray/internal/model"
	"github.com/8GROPHY/httpxray/internal/textutil"
)

// Every number and chart in the HTML report covers the whole scan. Only the
// tables that a browser has to search and sort are limited, so that the page
// stays quick on scans of several hundred thousand records.
var (
	htmlMaxAssets  = 10000
	htmlMaxTargets = 20000
	htmlMaxTechs   = 5000
	htmlMaxChanges = 5000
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
		"n": Number, "pct": percent, "label": label, "count": countOf,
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
}

type part struct {
	Name, Class string
	Value       int
	Share       float64 // percent of the whole
}

type htmlData struct {
	Labels  map[string]string `json:"labels"` // names of categories and response classes
	Rules   []ruleRow         `json:"rules"`
	Assets  []assetRow        `json:"assets"`
	Targets []targetRow       `json:"targets"`
	Techs   []techRow         `json:"techs"`
	Changes []changeRow       `json:"changes,omitempty"`
}

// The rows use short keys because there can be thousands of them.
type ruleRow struct {
	Name     string   `json:"n"`
	ID       string   `json:"i"`
	Category string   `json:"k"`
	Severity int      `json:"s"`
	Conf     string   `json:"c"`
	Desc     string   `json:"d,omitempty"`
	Next     string   `json:"x,omitempty"`
	Refs     []string `json:"r,omitempty"`
	Assets   int      `json:"a"`
	Domains  int      `json:"o"`
}

type assetRow struct {
	URL      string    `json:"u"`
	Domain   string    `json:"d"`
	Score    int       `json:"p"`
	Status   int       `json:"s"`
	Class    string    `json:"k"`
	Title    string    `json:"t,omitempty"`
	Server   string    `json:"w,omitempty"`
	IP       string    `json:"i,omitempty"`
	CDN      string    `json:"c,omitempty"`
	Location string    `json:"l,omitempty"`
	Tech     []string  `json:"g,omitempty"`
	Findings []findRow `json:"f"`
	Change   string    `json:"b,omitempty"` // difference from the baseline, in words
}

type findRow struct {
	Rule     int    `json:"r"` // index in the list of rules
	Field    string `json:"f,omitempty"`
	Evidence string `json:"e,omitempty"`
	New      bool   `json:"n,omitempty"`
}

type changeRow struct {
	URL    string `json:"u"`
	Kind   string `json:"k"`
	Was    string `json:"w,omitempty"`
	Status int    `json:"s"`
	Title  string `json:"t,omitempty"`
	Score  int    `json:"p"`
}

type targetRow struct {
	Domain  string `json:"d"`
	Hosts   int    `json:"h"`
	Assets  int    `json:"a"`
	Live    int    `json:"l"`
	Status  [6]int `json:"s"`
	Flagged int    `json:"f"`
	Sev     [5]int `json:"v"` // critical first
	Score   int    `json:"p"`
}

type techRow struct {
	Name     string `json:"n"`
	Category string `json:"k"`
	Assets   int    `json:"a"`
	Hosts    int    `json:"h"`
	Domains  int    `json:"o"`
	Versions string `json:"v,omitempty"`
}

type portRow struct {
	Port, Scheme, Service string
	Important             bool
	Assets, Hosts         int
}

type firstRow struct {
	Score                   int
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
	Data    htmlData
	Version string
	Date    string
	Files   []htmlInput
	S       *analyze.Summary

	Hosts, IPs, Live           int
	Urgent, UrgentAssets       int // critical and high
	Points                     []string
	Severity                   []part
	Categories, Scores         []bar
	First                      []firstRow
	Status                     []part
	Codes, Classes             []bar
	Coverage                   []coverage
	Clusters                   []analyze.Cluster
	TargetsBySize, TargetsRisk []bar
	TopTech, TechCategories    []bar
	Servers                    []bar
	Shield                     []part
	Ports                      []portRow
	MorePorts                  int
	HasInventory               bool
	Inventoried                int

	FlaggedTotal, TargetsTotal, TechsTotal int
	ChangesTotal                           int
	SeverityNames, CategoryNames           []string
}

type htmlInput struct {
	Name, Format, Size string
}

var statusNames = [6]string{"No response", "1xx", "2xx success", "3xx redirect", "4xx client error", "5xx server error"}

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
			parts = append(parts, part{label(sv.String()), "sev-" + sv.String(), n[i], share(n[i], total)})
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
	if len(out) > limit {
		rest := bar{Label: "Other", Note: strconv.Itoa(len(out)-limit+1) + " more", Class: "none"}
		for _, b := range out[limit-1:] {
			rest.Value += b.Value
		}
		out = append(out[:limit-1], rest)
	}
	return scale(out)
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
	return htmlTemplate.Execute(w, newHTMLPage(r, opt))
}

func newHTMLPage(r *analyze.Result, opt Options) *htmlPage {
	s := &r.Summary
	sum := sha256.Sum256([]byte(htmlScript))
	p := &htmlPage{
		CSP: "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; script-src 'sha256-" +
			base64.StdEncoding.EncodeToString(sum[:]) + "'",
		Style: template.CSS(htmlStyle), Script: template.JS(htmlScript), // #nosec G203: both are embedded files
		Version: opt.ToolVersion, Date: opt.Generated.Format("2 January 2006, 15:04"), S: s, Live: s.ByClass[model.ClassLive],
		FlaggedTotal: len(r.Assets), TargetsTotal: len(r.Targets),
		Data: htmlData{Labels: map[string]string{}, Rules: []ruleRow{}, Assets: []assetRow{}, Targets: []targetRow{}, Techs: []techRow{}},
	}
	for _, f := range r.Files {
		p.Files = append(p.Files, htmlInput{clip(filepath.Base(f.File), 120), string(f.Format), size(f.Bytes)})
	}
	targets := p.findings(r, opt)
	p.targets(targets)
	p.changes(r, opt)
	p.responses(r, opt)
	p.technology(r)
	p.keyPoints(r, targets)
	return p
}

// findings fills the finding statistics and returns the rows per domain, in
// the order of r.Targets.
func (p *htmlPage) findings(r *analyze.Result, opt Options) []targetRow {
	targets := make([]targetRow, len(r.Targets))
	byDomain := make(map[string]*targetRow, len(targets))
	for i, t := range r.Targets {
		targets[i] = targetRow{Domain: clip(t.Domain, 253), Hosts: t.Hosts, Assets: t.Assets, Live: t.Live, Status: t.Status}
		byDomain[t.Domain] = &targets[i]
		p.Hosts += t.Hosts
	}
	rules := map[*model.RuleMeta]int{}
	perSev := [5]int{}
	perCat := map[string]*[5]int{}
	for i := range r.Groups {
		g := &r.Groups[i]
		m, n, sv := g.Rule, len(g.Hits), sevIndex(g.Rule.Severity)
		at, ok := rules[m]
		if !ok {
			at = len(p.Data.Rules)
			rules[m] = at
			p.Data.Rules = append(p.Data.Rules, ruleRow{Name: clip(m.Name, 200), ID: m.ID, Category: m.Category, Severity: sv,
				Conf: m.Confidence.String(), Desc: m.Description, Next: m.NextSteps, Refs: m.References})
		}
		p.Data.Rules[at].Assets += n
		p.Data.Rules[at].Domains++
		perSev[sv] += n
		if perCat[m.Category] == nil {
			perCat[m.Category] = new([5]int)
		}
		perCat[m.Category][sv] += n
		if t := byDomain[g.Domain]; t != nil {
			t.Sev[sv] += n
		}
	}
	p.Severity, _ = severityParts(perSev)
	p.Urgent = perSev[0] + perSev[1]
	for i, sv := range model.Severities {
		if perSev[i] > 0 {
			p.SeverityNames = append(p.SeverityNames, sv.String())
		}
	}
	for c, n := range perCat {
		b := bar{Label: label(c)}
		b.Parts, b.Tip = severityParts(*n)
		for _, v := range n {
			b.Value += v
		}
		p.Categories = append(p.Categories, b)
		p.CategoryNames = append(p.CategoryNames, c)
		p.Data.Labels[c] = b.Label
	}
	sort.Strings(p.CategoryNames)
	sort.Slice(p.Categories, func(i, j int) bool {
		x, y := &p.Categories[i], &p.Categories[j]
		if x.Value != y.Value {
			return x.Value > y.Value
		}
		return x.Label < y.Label
	})
	scale(p.Categories)

	var scores [10]int
	for i, a := range r.Assets {
		scores[min(max(a.Score, 0)/10, 9)]++
		if t := byDomain[a.Root]; t != nil {
			t.Flagged++
			t.Score = max(t.Score, a.Score)
		}
		for j := range a.Findings {
			if a.Findings[j].Rule.Severity >= model.High {
				p.UrgentAssets++
				break
			}
		}
		if i < htmlMaxAssets {
			p.Data.Labels[a.Class] = label(a.Class)
			p.Data.Assets = append(p.Data.Assets, toRow(a, rules, opt))
		}
	}
	for i, n := range scores {
		to := i*10 + 9
		if i == 9 {
			to = 100
		}
		name := strconv.Itoa(i*10) + "-" + strconv.Itoa(to)
		p.Scores = append(p.Scores, bar{Label: name, Value: n, Tip: "Score " + name + ": " + countOf(n, "asset")})
	}
	scale(p.Scores)

	for _, a := range firstLook(r.Assets, 12, 3) {
		worst := model.Info
		for i := range a.Findings {
			worst = max(worst, a.Findings[i].Rule.Severity)
		}
		f := firstRow{Score: a.Score, Severity: worst.String(), URL: clip(maskedLink(a.URL, a, opt), 300), Title: clip(maskText(a.Title, a, opt), 100),
			Why: strings.Trim(reasons(a), "()"), Change: changeNames[a.Change]}
		if a.StatusCode > 0 {
			f.Status = strconv.Itoa(a.StatusCode)
		}
		p.First = append(p.First, f)
	}
	return targets
}

func toRow(a *model.Asset, rules map[*model.RuleMeta]int, opt Options) assetRow {
	row := assetRow{URL: clip(maskedLink(a.URL, a, opt), 1000), Domain: clip(a.Root, 253), Score: a.Score, Status: a.StatusCode, Class: a.Class,
		Title: clip(maskText(a.Title, a, opt), 200), Server: clip(maskText(a.WebServer, a, opt), 120), IP: clip(a.IP, 64), CDN: clip(a.CDNName, 60),
		Location: clip(maskedLink(a.Location, a, opt), 500), Findings: make([]findRow, 0, len(a.Findings)), Change: changeNames[a.Change]}
	for _, t := range a.Tech[:min(len(a.Tech), 40)] {
		row.Tech = append(row.Tech, clip(t, 80))
	}
	for i := range a.Findings {
		f := &a.Findings[i]
		row.Findings = append(row.Findings, findRow{rules[f.Rule], f.Field, clip(evidence(a, f, opt), 300), f.New})
	}
	return row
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
	for i := range rows[:min(len(rows), 10)] {
		t := &rows[i]
		p.TargetsBySize = append(p.TargetsBySize, bar{Label: t.Domain, Value: t.Assets,
			Tip: countOf(t.Assets, "asset") + " on " + countOf(t.Hosts, "host") + ", " + Number(t.Live) + " live"})
	}
	scale(p.TargetsBySize)
	risk := append([]targetRow{}, rows...)
	sort.SliceStable(risk, func(i, j int) bool { return riskier(&risk[i], &risk[j]) })
	p.Data.Targets = append(p.Data.Targets, risk[:min(len(risk), htmlMaxTargets)]...)
	for i := range risk {
		t := &risk[i]
		if len(p.TargetsRisk) == 10 || t.Flagged == 0 {
			break
		}
		b := bar{Label: t.Domain}
		b.Parts, b.Tip = severityParts(t.Sev)
		for _, n := range t.Sev {
			b.Value += n
		}
		p.TargetsRisk = append(p.TargetsRisk, b)
	}
	scale(p.TargetsRisk)
}

// changes lists the differences from the baseline, if there is one.
func (p *htmlPage) changes(r *analyze.Result, opt Options) {
	p.ChangesTotal = len(r.Changes)
	for _, a := range r.Changes[:min(len(r.Changes), htmlMaxChanges)] {
		p.Data.Changes = append(p.Data.Changes, changeRow{URL: clip(maskedLink(a.URL, a, opt), 1000), Kind: changeNames[a.Change],
			Was: clip(a.Was, 200), Status: a.StatusCode, Title: clip(maskText(a.Title, a, opt), 200), Score: a.Score})
	}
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
			p.Status = append(p.Status, part{statusNames[d], statusClass(d * 100), digits[d], share(digits[d], s.Assets)})
		}
	}
	p.Codes = countBars(s.ByStatus, 12, func(code string) bar {
		c, _ := strconv.Atoi(code)
		if code == "none" {
			code = "None"
		}
		return bar{Label: code, Note: codeNames[strings.ToLower(code)], Class: statusClass(c)}
	})
	p.Classes = countBars(s.ByClass, 20, func(c string) bar { return bar{Label: label(c)} })
	for name, n := range s.FieldCoverage {
		p.Coverage = append(p.Coverage, coverage{label(name), n, share(n, s.Assets)})
	}
	sort.Slice(p.Coverage, func(i, j int) bool {
		if p.Coverage[i].Value != p.Coverage[j].Value {
			return p.Coverage[i].Value > p.Coverage[j].Value
		}
		return p.Coverage[i].Name < p.Coverage[j].Name
	})
	for _, c := range r.Clusters[:min(len(r.Clusters), 15)] {
		c = maskCluster(c, opt)
		c.Example, c.Title, c.Domain = clip(c.Example, 200), clip(c.Title, 100), clip(c.Domain, 253)
		p.Clusters = append(p.Clusters, c)
	}
}

func (p *htmlPage) technology(r *analyze.Result) {
	v := r.Inventory
	if v == nil {
		for _, c := range p.S.TopTech {
			p.TopTech = append(p.TopTech, bar{Label: clip(c.Name, 60), Value: c.Count})
		}
		p.TopTech = scale(p.TopTech[:min(len(p.TopTech), 15)])
		return
	}
	p.HasInventory, p.IPs, p.Inventoried = true, v.IPs, len(v.Assets)
	perCat := map[string]int{}
	for i := range v.Techs {
		t := &v.Techs[i]
		if len(t.Confirmed) == 0 {
			continue
		}
		perCat[t.Tech.Category]++
		p.Data.Labels[t.Tech.Category] = label(t.Tech.Category)
		row := techRow{Name: clip(t.Tech.Name, 100), Category: t.Tech.Category, Assets: len(t.Confirmed), Hosts: t.Hosts, Domains: t.Domains}
		var versions []string
		for j, c := range t.Versions {
			if j == 8 {
				versions = append(versions, strconv.Itoa(len(t.Versions)-j)+" more")
				break
			}
			versions = append(versions, clip(c.Name, 40)+" ("+Number(c.Count)+")")
		}
		row.Versions = strings.Join(versions, ", ")
		p.Data.Techs = append(p.Data.Techs, row)
	}
	p.TechsTotal = len(p.Data.Techs)
	sort.SliceStable(p.Data.Techs, func(i, j int) bool { return p.Data.Techs[i].Assets > p.Data.Techs[j].Assets })
	p.Data.Techs = p.Data.Techs[:min(len(p.Data.Techs), htmlMaxTechs)]
	for i := range p.Data.Techs {
		t := &p.Data.Techs[i]
		b := bar{Label: t.Name, Value: t.Assets, Tip: countOf(t.Assets, "asset") + " on " + countOf(t.Hosts, "host") + ", " + countOf(t.Domains, "domain")}
		if t.Versions != "" {
			b.Tip += ". Versions: " + t.Versions
		}
		if len(p.TopTech) < 12 {
			p.TopTech = append(p.TopTech, b)
		}
		if t.Category == "web-servers" && len(p.Servers) < 8 {
			p.Servers = append(p.Servers, b)
		}
	}
	scale(p.TopTech)
	scale(p.Servers)
	p.TechCategories = countBars(perCat, 30, func(c string) bar { return bar{Label: label(c)} })

	shielded, cloud := 0, 0
	for i := range v.Assets {
		switch a := &v.Assets[i]; {
		case a.CDNType == "waf" || a.CDNType == "cdn":
			shielded++
		case a.CDNName != "":
			cloud++
		}
	}
	for _, x := range []part{{"Behind a CDN or WAF", "st-2", shielded, 0}, {"On a known cloud", "st-3", cloud, 0},
		{"Neither recorded", "none", len(v.Assets) - shielded - cloud, 0}} {
		if x.Value > 0 {
			x.Share = share(x.Value, len(v.Assets))
			p.Shield = append(p.Shield, x)
		}
	}
	for i := range v.Ports {
		u := &v.Ports[i]
		known, _ := v.Catalogue.Port(u.Port)
		// Unusual ports matter most, so an important one is never cut off.
		if i >= 12 && !(known.Important && len(p.Ports) < 30) {
			p.MorePorts++
			continue
		}
		p.Ports = append(p.Ports, portRow{clip(u.Port, 8), clip(u.Scheme, 8), known.Service, known.Important, len(u.Assets), u.Hosts})
	}
}

// keyPoints puts the main results into sentences.
func (p *htmlPage) keyPoints(r *analyze.Result, targets []targetRow) {
	s := p.S
	add := func(l ...string) { p.Points = append(p.Points, strings.Join(l, "")) }
	if s.Assets == 0 {
		add("No asset was in scope, so there is nothing to report.")
		return
	}
	if s.Findings == 0 {
		add("No finding passed the filters on ", countOf(s.Assets, "asset"), ".")
	} else {
		add(Number(s.FlaggedAssets), " of ", countOf(s.Assets, "asset"), " (", percent(s.FlaggedAssets, s.Assets), ") have at least one finding.")
		if p.Urgent > 0 {
			n := 0
			for i := range targets {
				if targets[i].Sev[0]+targets[i].Sev[1] > 0 {
					n++
				}
			}
			line := Number(p.Urgent) + " critical or high findings sit on " + countOf(p.UrgentAssets, "asset")
			if p.Urgent == 1 {
				line = "1 critical or high finding sits on 1 asset"
			}
			if n > 0 {
				line += " across " + countOf(n, "domain")
			}
			add(line, ". Start there.")
		} else {
			add("Nothing was rated critical or high.")
		}
	}
	if s.Changes != nil {
		add("Since the baseline: ", changeWords(s.Changes), ".")
	}
	if len(p.Data.Targets) > 1 && p.Data.Targets[0].Flagged > 0 {
		t := &p.Data.Targets[0]
		_, words := severityParts(t.Sev)
		add(t.Domain, " needs the most attention: ", words, ".")
	}
	if p.Live > 0 {
		add(countOf(p.Live, "asset"), " (", percent(p.Live, s.Assets), ") served a real page. The rest redirected, refused, failed or gave a standard answer.")
	}
	if len(r.Clusters) > 0 && r.Clusters[0].Count >= 10 {
		c := r.Clusters[0]
		add("The most repeated answer came from ", countOf(c.Count, "asset"), " on ", clip(c.Domain, 253), ", which points to one shared platform.")
	}
}
