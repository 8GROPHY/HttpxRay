// Package report writes analysis results as JSON, JSONL, CSV, text, Markdown and HTML.
package report

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/8GROPHY/httpxray/internal/analyze"
	"github.com/8GROPHY/httpxray/internal/input"
	"github.com/8GROPHY/httpxray/internal/model"
	"github.com/8GROPHY/httpxray/internal/signature"
	"github.com/8GROPHY/httpxray/internal/textutil"
)

// SchemaVersion identifies the layout of the JSON reports.
const SchemaVersion = 1

// Formats lists the report formats of -format. -stdout also knows "urls".
var Formats = []string{"json", "jsonl", "csv", "txt", "md", "html"}

// URLs is the format with one address per line, for other tools.
const URLs = "urls"

// Options controls report contents.
type Options struct {
	ToolVersion string
	Generated   time.Time
	MaxPerGroup int // assets listed per group in text; 0 lists all
	MaxGroups   int // groups listed in text; 0 lists all
	ShowSecrets bool
	Color       bool
	Brief       bool // technology report: only statistics, ports and web servers
}

// Write writes one report.
func Write(w io.Writer, format string, r *analyze.Result, opt Options) error {
	bw := bufio.NewWriterSize(w, 256<<10)
	var err error
	switch format {
	case "json":
		err = writeJSON(bw, r, opt)
	case "jsonl":
		err = writeJSONL(bw, r, opt)
	case "csv":
		err = writeCSV(bw, r, opt)
	case "txt":
		err = writeText(bw, r, opt)
	case "md":
		err = writeMarkdown(bw, r, opt)
	case URLs:
		err = writeURLs(bw, r, opt)
	case "html":
		err = writeHTML(bw, r, opt)
	default:
		err = fmt.Errorf("unknown report format %q (want %s)", format, strings.Join(Formats, ", "))
	}
	if err != nil {
		return err
	}
	return bw.Flush()
}

// WriteFile writes a report next to its final name and renames it into place,
// so an interrupted run never leaves half a report behind.
func WriteFile(path, format string, r *analyze.Result, opt Options) (err error) {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(f.Name())
		}
	}()
	if err = Write(f, format, r, opt); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// evidence returns what a finding matched, safe to print. Another rule may
// quote the text that holds an asset's secret, so masking goes by asset and not
// only by finding.
func evidence(a *model.Asset, f *model.Finding, opt Options) string {
	e, secret := signature.SplitEvidence(f.Evidence)
	switch {
	case opt.ShowSecrets:
		return e
	case secret:
		return textutil.Redact(e)
	case !hasSecret(a):
		return e
	}
	e = maskText(e, a, opt)
	switch f.Field {
	case "url", "path", "location", "location_path":
		// The match may start or end inside the secret's parameter.
		if i := strings.IndexAny(e, "?#&="); i >= 0 {
			e = e[:i] + "?[masked]"
		}
	}
	return e
}

// maskText masks the asset's own secrets wherever they occur in s.
func maskText(s string, a *model.Asset, opt Options) string {
	if opt.ShowSecrets {
		return s
	}
	return textutil.Mask(s, a.Secrets)
}

// hasSecret reports whether anything on the asset is sensitive, in which
// case the query strings of its URLs are masked as well.
func hasSecret(a *model.Asset) bool {
	return len(a.Secrets) > 0
}

func maskedLink(link string, a *model.Asset, opt Options) string {
	if opt.ShowSecrets || !hasSecret(a) {
		return link
	}
	if i := strings.IndexAny(link, "?#"); i >= 0 {
		return maskText(link[:i], a, opt) + "?[masked]"
	}
	return maskText(link, a, opt)
}

// plainLink is maskedLink for lists that other tools read: instead of a mark
// it leaves the query out, so that the line is still a valid URL.
func plainLink(a *model.Asset, opt Options) string {
	link := a.URL
	if !opt.ShowSecrets && hasSecret(a) {
		if i := strings.IndexAny(link, "?#"); i >= 0 {
			link = link[:i]
		}
	}
	return textutil.Clean(maskText(link, a, opt))
}

// maskCluster hides the secrets of a cluster's example.
func maskCluster(c analyze.Cluster, opt Options) analyze.Cluster {
	a := &model.Asset{Secrets: c.Secrets}
	c.Example, c.Title, c.Server = maskedLink(c.Example, a, opt), maskText(c.Title, a, opt), maskText(c.Server, a, opt)
	return c
}

type findingJSON struct {
	Rule       string           `json:"rule"`
	Name       string           `json:"name"`
	Category   string           `json:"category"`
	Severity   model.Severity   `json:"severity"`
	Confidence model.Confidence `json:"confidence"`
	Field      string           `json:"field,omitempty"`
	Evidence   string           `json:"evidence,omitempty"`
	New        bool             `json:"new,omitempty"`
}

type assetJSON struct {
	URL           string        `json:"url"`
	Host          string        `json:"host"`
	Domain        string        `json:"domain"`
	Score         int           `json:"score"`
	Class         string        `json:"class"`
	StatusCode    int           `json:"status_code"`
	Title         string        `json:"title,omitempty"`
	WebServer     string        `json:"webserver,omitempty"`
	ContentType   string        `json:"content_type,omitempty"`
	ContentLength int           `json:"content_length"`
	Location      string        `json:"location,omitempty"`
	IP            string        `json:"ip,omitempty"`
	CNAME         []string      `json:"cname,omitempty"`
	CDN           string        `json:"cdn,omitempty"`
	Tech          []string      `json:"tech,omitempty"`
	Change        string        `json:"change,omitempty"`
	Was           string        `json:"was,omitempty"`
	Findings      []findingJSON `json:"findings"`
}

func toFinding(a *model.Asset, f *model.Finding, opt Options) findingJSON {
	return findingJSON{f.Rule.ID, f.Rule.Name, f.Rule.Category, f.Rule.Severity, f.Rule.Confidence, f.Field, evidence(a, f, opt), f.New}
}

func toAsset(a *model.Asset, opt Options) assetJSON {
	out := assetJSON{URL: maskedLink(a.URL, a, opt), Host: a.Host, Domain: a.Root, Score: a.Score, Class: a.Class, StatusCode: a.StatusCode,
		Title: maskText(a.Title, a, opt), WebServer: a.WebServer, ContentType: a.ContentType, ContentLength: a.ContentLength,
		Location: maskedLink(a.Location, a, opt), IP: a.IP, CNAME: a.CNAME, CDN: a.CDNName, Tech: a.Tech,
		Change: a.Change, Was: a.Was, Findings: make([]findingJSON, 0, len(a.Findings))}
	for i := range a.Findings {
		out.Findings = append(out.Findings, toFinding(a, &a.Findings[i], opt))
	}
	return out
}

func encode(v any) ([]byte, error) {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return nil, err
	}
	return []byte(strings.TrimSuffix(b.String(), "\n")), nil
}

type groupJSON struct {
	Rule   string   `json:"rule"`
	Domain string   `json:"domain"`
	Score  int      `json:"score"`
	Count  int      `json:"count"`
	URLs   []string `json:"urls"`
}

// changeJSON is an asset that differs from the baseline, with or without
// findings.
type changeJSON struct {
	URL        string `json:"url"`
	Host       string `json:"host"`
	Change     string `json:"change"`
	Was        string `json:"was,omitempty"`
	StatusCode int    `json:"status_code"`
	Title      string `json:"title,omitempty"`
	Class      string `json:"class"`
	Score      int    `json:"score"`
}

// writeJSON streams one document: a header, the rules that matched, findings
// grouped by rule and domain, and every asset in full.
func writeJSON(w *bufio.Writer, r *analyze.Result, opt Options) error {
	head := struct {
		Tool      string            `json:"tool"`
		Version   string            `json:"version"`
		Schema    int               `json:"schema_version"`
		Generated string            `json:"generated_at"`
		Inputs    []input.Stats     `json:"inputs"`
		Summary   analyze.Summary   `json:"summary"`
		Rules     []*model.RuleMeta `json:"rules"`
		Clusters  []analyze.Cluster `json:"response_clusters"`
	}{Tool: "httpxray", Version: opt.ToolVersion, Schema: SchemaVersion, Generated: opt.Generated.UTC().Format(time.RFC3339),
		Inputs: r.Files, Summary: r.Summary, Clusters: make([]analyze.Cluster, len(r.Clusters)), Rules: []*model.RuleMeta{}}
	for i, c := range r.Clusters {
		head.Clusters[i] = maskCluster(c, opt)
	}
	seen := map[*model.RuleMeta]bool{}
	for i := range r.Groups {
		if m := r.Groups[i].Rule; !seen[m] {
			seen[m] = true
			head.Rules = append(head.Rules, m)
		}
	}
	b, err := encode(head)
	if err != nil {
		return err
	}
	_, _ = w.Write(b[:len(b)-1])
	list := func(name string, n int, item func(i int) any) error {
		fmt.Fprintf(w, ",\n%q:[", name)
		for i := 0; i < n; i++ {
			b, err := encode(item(i))
			if err != nil {
				return err
			}
			if i > 0 {
				w.WriteByte(',')
			}
			w.WriteByte('\n')
			if _, err := w.Write(b); err != nil {
				return err
			}
		}
		_, err := w.WriteString("\n]")
		return err
	}
	if err := list("groups", len(r.Groups), func(i int) any {
		g := &r.Groups[i]
		out := groupJSON{g.Rule.ID, g.Domain, g.Score, len(g.Hits), make([]string, len(g.Hits))}
		for j, h := range g.Hits {
			out.URLs[j] = maskedLink(h.Asset.URL, h.Asset, opt)
		}
		return out
	}); err != nil {
		return err
	}
	if err := list("assets", len(r.Assets), func(i int) any { return toAsset(r.Assets[i], opt) }); err != nil {
		return err
	}
	if r.Changes != nil {
		if err := list("changes", len(r.Changes), func(i int) any {
			a := r.Changes[i]
			return changeJSON{maskedLink(a.URL, a, opt), a.Host, a.Change, a.Was, a.StatusCode, maskText(a.Title, a, opt), a.Class, a.Score}
		}); err != nil {
			return err
		}
	}
	_, err = w.WriteString("}\n")
	return err
}

// writeURLs writes the address of every asset with findings, best score first.
func writeURLs(w *bufio.Writer, r *analyze.Result, opt Options) error {
	seen := map[string]bool{} // only shortened addresses can repeat
	for _, a := range r.Assets {
		u := plainLink(a, opt)
		if hasSecret(a) {
			if seen[u] {
				continue
			}
			seen[u] = true
		}
		if _, err := w.WriteString(u + "\n"); err != nil {
			return err
		}
	}
	return nil
}

// writeJSONL writes one asset per line, best score first.
func writeJSONL(w *bufio.Writer, r *analyze.Result, opt Options) error {
	for _, a := range r.Assets {
		b, err := encode(toAsset(a, opt))
		if err != nil {
			return err
		}
		if _, err := w.Write(append(b, '\n')); err != nil {
			return err
		}
	}
	return nil
}

var csvHeader = []string{"severity", "confidence", "score", "category", "rule", "name", "url", "domain", "status_code",
	"class", "title", "webserver", "ip", "cdn", "tech", "field", "evidence", "next_steps", "change", "new"}

// csvCell stops spreadsheets from running remote-controlled text as a formula.
func csvCell(s string) string {
	s = textutil.Clean(s)
	if s != "" && strings.IndexByte("=+-@|%", s[0]) >= 0 {
		return "'" + s
	}
	return s
}

// writeCSV writes one finding per row, grouped like the other reports.
func writeCSV(w *bufio.Writer, r *analyze.Result, opt Options) error {
	cw := csv.NewWriter(w)
	if err := cw.Write(csvHeader); err != nil {
		return err
	}
	for i := range r.Groups {
		g := &r.Groups[i]
		for _, h := range g.Hits {
			a, m := h.Asset, g.Rule
			if err := cw.Write([]string{m.Severity.String(), m.Confidence.String(), strconv.Itoa(a.Score), m.Category, m.ID,
				csvCell(m.Name), csvCell(maskedLink(a.URL, a, opt)), csvCell(a.Root), strconv.Itoa(a.StatusCode), a.Class, csvCell(maskText(a.Title, a, opt)),
				csvCell(a.WebServer), csvCell(a.IP), csvCell(a.CDNName), csvCell(strings.Join(a.Tech, "; ")), h.Finding.Field,
				csvCell(evidence(h.Asset, h.Finding, opt)), csvCell(m.NextSteps), a.Change, map[bool]string{true: "yes"}[h.Finding.New]}); err != nil {
				return err
			}
		}
	}
	cw.Flush()
	return cw.Error()
}
