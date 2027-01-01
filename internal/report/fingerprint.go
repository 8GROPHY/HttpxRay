package report

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/8GROPHY/httpxray/internal/analyze"
	"github.com/8GROPHY/httpxray/internal/fingerprint"
	"github.com/8GROPHY/httpxray/internal/model"
	"github.com/8GROPHY/httpxray/internal/textutil"
)

// manifestName is the JSON report, which also records the files of a run so
// that the next one can replace them.
const manifestName = "fingerprints.json"

// maxCustomFiles limits files for names made up by scanned sites. Rarer ones
// share one file.
var maxCustomFiles = 1000

const (
	kindVulnerability = "vulnerability"
	kindExposure      = "data-exposure"
)

// indicatorKind sorts a rule into one of the two indicator lists, or neither.
// A rule's tag wins over its category.
func indicatorKind(m *model.RuleMeta) string {
	switch {
	case m.HasTag(kindVulnerability):
		return kindVulnerability
	case m.HasTag(kindExposure):
		return kindExposure
	}
	switch m.Category {
	case "vulnerable-software", "outdated-software", "takeover", "origin":
		return kindVulnerability
	case "default-page":
		if m.Severity >= model.High { // an open installer, not a welcome page
			return kindVulnerability
		}
	case "secrets", "exposure", "information-disclosure", "cloud-storage", "internal-naming":
		return kindExposure
	}
	return ""
}

// indicator is a rule with all its hits across domains.
type indicator struct {
	rule    *model.RuleMeta
	hits    []analyze.Hit
	domains int
}

func indicators(r *analyze.Result, kind string) []indicator {
	index := map[*model.RuleMeta]int{}
	var out []indicator
	for i := range r.Groups {
		g := &r.Groups[i]
		if indicatorKind(g.Rule) != kind {
			continue
		}
		j, ok := index[g.Rule]
		if !ok {
			j = len(out)
			index[g.Rule] = j
			out = append(out, indicator{rule: g.Rule})
		}
		out[j].hits = append(out[j].hits, g.Hits...)
		out[j].domains++
	}
	for i := range out {
		h := out[i].hits
		sort.SliceStable(h, func(x, y int) bool { return h[x].Asset.Score > h[y].Asset.Score })
	}
	sort.SliceStable(out, func(i, j int) bool {
		x, y := out[i], out[j]
		if x.rule.Severity != y.rule.Severity {
			return x.rule.Severity > y.rule.Severity
		}
		return x.rule.Confidence > y.rule.Confidence
	})
	return out
}

// unnamed is the slug of a name without Latin letters or digits.
const unnamed = "unnamed"

// slug makes a file name that is safe on every system.
func slug(s string) string {
	var b strings.Builder
	dash := false
	for _, c := range strings.ToLower(s) {
		switch {
		case c >= 'a' && c <= 'z' || c >= '0' && c <= '9':
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteRune(c)
		case c == '+':
			b.WriteString("plus")
		case c == '#':
			b.WriteString("sharp")
		default:
			dash = true
		}
		if b.Len() >= 60 {
			break
		}
	}
	out := b.String()
	switch {
	case out == "":
		return unnamed
	case out == "con", out == "prn", out == "aux", out == "nul",
		len(out) == 4 && (out[:3] == "com" || out[:3] == "lpt") && out[3] >= '0' && out[3] <= '9':
		return out + "-tech" // names Windows reserves
	}
	return out
}

// techFile is one technology list on disk.
type techFile struct {
	path    string // with forward slashes, relative to the directory
	assets  []int32
	version func(a *analyze.InventoryAsset) string
}

type versionJSON struct {
	Version string `json:"version"`
	Count   int    `json:"count"`
}

type techJSON struct {
	Name        string        `json:"name"`
	Category    string        `json:"category"`
	Assets      int           `json:"assets"`
	Hosts       int           `json:"hosts"`
	Domains     int           `json:"domains"`
	Unconfirmed int           `json:"unconfirmed_assets,omitempty"`
	Versions    []versionJSON `json:"versions,omitempty"`
	File        string        `json:"file,omitempty"`
	WeakFile    string        `json:"unconfirmed_file,omitempty"`
}

type portJSON struct {
	Port      string `json:"port"`
	Scheme    string `json:"scheme"`
	Service   string `json:"usual_service,omitempty"`
	Note      string `json:"note,omitempty"`
	Important bool   `json:"important"`
	Assets    int    `json:"assets"`
	Hosts     int    `json:"hosts"`
	File      string `json:"file,omitempty"`
}

type indicatorJSON struct {
	Rule        string           `json:"rule"`
	Name        string           `json:"name"`
	Category    string           `json:"category"`
	Severity    model.Severity   `json:"severity"`
	Confidence  model.Confidence `json:"confidence"`
	Assets      int              `json:"assets"`
	Domains     int              `json:"domains"`
	Examples    []string         `json:"examples"`
	Description string           `json:"description,omitempty"`
	NextSteps   string           `json:"next_steps,omitempty"`
	References  []string         `json:"references,omitempty"`
}

type categoryJSON struct {
	Name         string `json:"name"`
	Description  string `json:"description,omitempty"`
	Technologies int    `json:"technologies"`
}

type manifest struct {
	Tool       string          `json:"tool"`
	Version    string          `json:"version"`
	Schema     int             `json:"schema_version"`
	Generated  string          `json:"generated_at"`
	Assets     int             `json:"assets"`
	Hosts      int             `json:"hosts"`
	IPs        int             `json:"ips"`
	Versioned  int             `json:"assets_with_versions"`
	Ports      []portJSON      `json:"ports"`
	Categories []categoryJSON  `json:"categories"`
	Techs      []techJSON      `json:"technologies"`
	Vulns      []indicatorJSON `json:"vulnerability_indicators"`
	Exposures  []indicatorJSON `json:"data_exposure_indicators"`
	Files      []string        `json:"files,omitempty"`
}

// WriteFingerprints writes the technology inventory to dir and returns how
// many files it holds. Files of an earlier run are replaced; anything else in
// the directory is left alone.
func WriteFingerprints(dir string, r *analyze.Result, opt Options) (int, error) {
	v := r.Inventory
	if v == nil {
		return 0, errors.New("the result has no technology inventory")
	}
	if err := clearOldRun(dir, manifestName); err != nil {
		return 0, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return 0, err
	}

	m, lists := plan(v, opt)
	vulns, exposures := indicators(r, kindVulnerability), indicators(r, kindExposure)
	m.Vulns, m.Exposures = indicatorsJSON(vulns, opt), indicatorsJSON(exposures, opt)

	jobs := []job{
		{"report.txt", func(w *bufio.Writer) error { return writeFingerprintText(w, r, &m, vulns, exposures, opt) }},
		{"assets.csv", func(w *bufio.Writer) error { return writeInventoryCSV(w, v, opt) }},
		{"indicators/vulnerabilities.csv", func(w *bufio.Writer) error { return writeIndicatorCSV(w, vulns, opt) }},
		{"indicators/data-exposure.csv", func(w *bufio.Writer) error { return writeIndicatorCSV(w, exposures, opt) }},
	}
	for _, l := range lists {
		jobs = append(jobs, job{l.path, func(w *bufio.Writer) error { return writeAssetList(w, v, l, opt) }})
	}
	for _, j := range jobs {
		m.Files = append(m.Files, j.path)
	}
	m.Files = append(m.Files, manifestName)
	// The manifest goes first: if the run is interrupted, the next one still
	// knows what to clean up.
	err := createFile(filepath.Join(dir, manifestName), func(w *bufio.Writer) error {
		return encodeManifest(w, &m)
	})
	if err != nil {
		return 0, err
	}

	return len(m.Files), writeJobs(dir, jobs)
}

// job is a file to write.
type job struct {
	path  string // with forward slashes, relative to the directory
	write func(w *bufio.Writer) error
}

// writeJobs writes files in parallel and returns the first error.
func writeJobs(dir string, jobs []job) (err error) {
	queue := make(chan job)
	errs := make(chan error)
	const writers = 4
	for i := 0; i < writers; i++ {
		go func() {
			var first error
			for j := range queue {
				if first == nil {
					first = createFile(filepath.Join(dir, filepath.FromSlash(j.path)), j.write)
				}
			}
			errs <- first
		}()
	}
	for _, j := range jobs {
		queue <- j
	}
	close(queue)
	for i := 0; i < writers; i++ {
		if e := <-errs; err == nil {
			err = e
		}
	}
	return err
}

// FingerprintFormats lists the formats WriteFingerprint supports.
var FingerprintFormats = []string{"txt", "json", "csv"}

// WriteFingerprint writes one technology report to w, without the files that
// WriteFingerprints adds: the text report, the counts as JSON, or the assets as
// CSV.
func WriteFingerprint(w io.Writer, format string, r *analyze.Result, opt Options) error {
	v := r.Inventory
	if v == nil {
		return errors.New("the result has no technology inventory")
	}
	bw := bufio.NewWriterSize(w, 64<<10)
	m, _ := plan(v, opt)
	vulns, exposures := indicators(r, kindVulnerability), indicators(r, kindExposure)
	var err error
	switch format {
	case "txt":
		err = writeFingerprintText(bw, r, &m, vulns, exposures, opt)
	case "csv":
		err = writeInventoryCSV(bw, v, opt)
	case "json":
		m.Vulns, m.Exposures = indicatorsJSON(vulns, opt), indicatorsJSON(exposures, opt)
		for i := range m.Ports {
			m.Ports[i].File = ""
		}
		for i := range m.Techs {
			m.Techs[i].File, m.Techs[i].WeakFile = "", ""
		}
		err = encodeManifest(bw, &m)
	default:
		err = fmt.Errorf("unknown technology report format %q (want %s)", format, strings.Join(FingerprintFormats, ", "))
	}
	if err != nil {
		return err
	}
	return bw.Flush()
}

func encodeManifest(w io.Writer, m *manifest) error {
	e := json.NewEncoder(w)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	return e.Encode(m)
}

// plan counts everything and decides which file each list goes to.
func plan(v *analyze.Inventory, opt Options) (manifest, []techFile) {
	m := manifest{Tool: "httpxray", Version: opt.ToolVersion, Schema: SchemaVersion, Generated: opt.Generated.UTC().Format(time.RFC3339),
		Assets: len(v.Assets), Hosts: v.Hosts, IPs: v.IPs, Versioned: v.Versioned,
		Ports: []portJSON{}, Categories: []categoryJSON{}, Techs: []techJSON{}}
	lists := planTechs(v, &m)
	for _, p := range v.Ports {
		info, _ := v.Catalogue.Port(p.Port)
		name := "ports/" + slug(p.Port) + "-" + slug(p.Scheme) + ".txt"
		m.Ports = append(m.Ports, portJSON{p.Port, p.Scheme, info.Service, info.Note, info.Important, len(p.Assets), p.Hosts, name})
		lists = append(lists, techFile{path: name, assets: p.Assets})
	}
	return m, lists
}

func createFile(path string, write func(w *bufio.Writer) error) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	w := bufio.NewWriterSize(f, 64<<10)
	if err = write(w); err == nil {
		err = w.Flush()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	return err
}

// oldRun returns the files an earlier run listed in its manifest.
func oldRun(dir, manifest string) ([]string, error) {
	name := filepath.Join(dir, manifest)
	data, err := os.ReadFile(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var old struct {
		Tool  string   `json:"tool"`
		Files []string `json:"files"`
	}
	if err := json.Unmarshal(data, &old); err != nil || old.Tool != "httpxray" {
		return nil, fmt.Errorf("%s was not written by httpxray; choose another directory", name)
	}
	for _, f := range old.Files {
		if !filepath.IsLocal(filepath.FromSlash(f)) {
			return nil, fmt.Errorf("%s lists %q, which is outside its directory", name, f)
		}
	}
	return old.Files, nil
}

// clearOldRun deletes the files of an earlier run and the directories that
// leaves empty.
func clearOldRun(dir, manifest string) error {
	files, err := oldRun(dir, manifest)
	if err != nil {
		return err
	}
	parents := map[string]bool{}
	for _, f := range files {
		p := filepath.FromSlash(f)
		if err := os.Remove(filepath.Join(dir, p)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		for d := filepath.Dir(p); d != "."; d = filepath.Dir(d) {
			parents[d] = true
		}
	}
	var dirs []string
	for d := range parents {
		dirs = append(dirs, d)
	}
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, d := range dirs {
		_ = os.Remove(filepath.Join(dir, d)) // fails, as it should, when not empty
	}
	return nil
}

// planTechs gives every technology its file and fills in the manifest.
func planTechs(v *analyze.Inventory, m *manifest) []techFile {
	var files []techFile
	used := map[string]bool{}
	pick := func(category, name string) string {
		base := "technologies/" + category + "/" + slug(name)
		p := base + ".txt"
		for i := 2; used[p]; i++ {
			p = base + "-" + strconv.Itoa(i) + ".txt"
		}
		used[p] = true
		return p
	}
	custom := 0
	pooled := map[string]*techFile{}
	// Shared files are named first, so that no technology takes the name.
	shared := func(category string) string {
		p := "technologies/" + category + "/_other.txt"
		if pooled[p] == nil {
			pooled[p] = &techFile{path: p, version: func(*analyze.InventoryAsset) string { return "" }}
		}
		return p
	}
	for i := range v.Techs {
		u := &v.Techs[i]
		t := techJSON{Name: u.Tech.Name, Category: u.Tech.Category, Assets: len(u.Confirmed), Hosts: u.Hosts, Domains: u.Domains, Unconfirmed: len(u.Unconfirmed)}
		for _, c := range u.Versions {
			t.Versions = append(t.Versions, versionJSON{c.Name, c.Count})
		}
		version := func(a *analyze.InventoryAsset) string {
			for _, d := range a.Tech {
				if d.Tech == u.Tech {
					return d.Version
				}
			}
			return ""
		}
		put := func(category string, list []int32) string {
			if len(list) == 0 {
				return ""
			}
			if !u.Tech.Known {
				if custom++; custom > maxCustomFiles {
					p := shared(category)
					pooled[p].assets = append(pooled[p].assets, list...)
					return p
				}
			}
			p := pick(category, u.Tech.Name)
			files = append(files, techFile{p, list, version})
			return p
		}
		t.File = put(u.Tech.Category, u.Confirmed)
		t.WeakFile = put("unconfirmed", u.Unconfirmed)
		m.Techs = append(m.Techs, t)
		if len(u.Confirmed) > 0 {
			if n := len(m.Categories); n == 0 || m.Categories[n-1].Name != u.Tech.Category {
				m.Categories = append(m.Categories, categoryJSON{Name: u.Tech.Category, Description: strings.TrimSpace(v.Catalogue.Descriptions[u.Tech.Category])})
			}
			m.Categories[len(m.Categories)-1].Technologies++
		}
	}
	names := make([]string, 0, len(pooled))
	for p := range pooled {
		names = append(names, p)
	}
	sort.Strings(names)
	for _, p := range names {
		f := pooled[p]
		sort.Slice(f.assets, func(i, j int) bool { return f.assets[i] < f.assets[j] })
		files = append(files, *f)
	}
	return files
}

// writeAssetList writes one asset per line in the style of httpx's own text
// output: URL [status] [version] [title].
func writeAssetList(w *bufio.Writer, v *analyze.Inventory, l techFile, opt Options) error {
	for _, i := range l.assets {
		a := &v.Assets[i]
		w.WriteString(textutil.Clean(maskedLink(a.URL, a.Asset, opt)))
		if a.StatusCode > 0 {
			fmt.Fprintf(w, " [%d]", a.StatusCode)
		}
		if l.version != nil {
			if s := l.version(a); s != "" {
				fmt.Fprintf(w, " [%s]", s)
			}
		}
		if a.Title != "" {
			fmt.Fprintf(w, " [%s]", textutil.Truncate(maskText(a.Title, a.Asset, opt), 100))
		}
		if err := w.WriteByte('\n'); err != nil {
			return err
		}
	}
	return nil
}

func techLabel(d fingerprint.Detection) string {
	s := d.Tech.Name
	if d.Version != "" {
		s += ":" + d.Version
	}
	if d.Confidence == model.Tentative {
		s += "?"
	}
	return s
}

func writeInventoryCSV(w io.Writer, v *analyze.Inventory, opt Options) error {
	c := csv.NewWriter(w)
	_ = c.Write([]string{"url", "host", "domain", "ip", "scheme", "port", "usual_service", "status_code", "class", "title", "server_header", "web_server", "cdn", "technologies"})
	for i := range v.Assets {
		a := &v.Assets[i]
		var all, servers []string
		for _, d := range a.Tech {
			all = append(all, techLabel(d))
			if d.Confidence > model.Tentative {
				switch d.Tech.Category {
				case "web-servers", "application-servers", fingerprint.CustomServers:
					servers = append(servers, techLabel(d))
				}
			}
		}
		p, _ := v.Catalogue.Port(a.Port)
		if err := c.Write([]string{csvCell(maskedLink(a.URL, a.Asset, opt)), csvCell(a.Host), csvCell(a.Root), a.IP, a.Scheme, a.Port, p.Service, strconv.Itoa(a.StatusCode), a.Class,
			csvCell(maskText(a.Title, a.Asset, opt)), csvCell(a.WebServer), csvCell(strings.Join(servers, "; ")), csvCell(a.CDNName), csvCell(strings.Join(all, "; "))}); err != nil {
			return err
		}
	}
	c.Flush()
	return c.Error()
}

func writeIndicatorCSV(w io.Writer, list []indicator, opt Options) error {
	c := csv.NewWriter(w)
	_ = c.Write([]string{"severity", "confidence", "score", "indicator", "category", "rule", "url", "domain", "status_code", "title", "field", "evidence", "next_steps", "references"})
	for _, in := range list {
		m := in.rule
		for _, h := range in.hits {
			a := h.Asset
			if err := c.Write([]string{m.Severity.String(), m.Confidence.String(), strconv.Itoa(a.Score), csvCell(m.Name), m.Category, m.ID, csvCell(maskedLink(a.URL, a, opt)), csvCell(a.Root),
				strconv.Itoa(a.StatusCode), csvCell(maskText(a.Title, a, opt)), h.Finding.Field, csvCell(evidence(a, h.Finding, opt)), csvCell(m.NextSteps), csvCell(strings.Join(m.References, " "))}); err != nil {
				return err
			}
		}
	}
	c.Flush()
	return c.Error()
}

func indicatorsJSON(list []indicator, opt Options) []indicatorJSON {
	out := []indicatorJSON{}
	for _, in := range list {
		m := in.rule
		j := indicatorJSON{Rule: m.ID, Name: m.Name, Category: m.Category, Severity: m.Severity, Confidence: m.Confidence, Assets: len(in.hits), Domains: in.domains,
			Description: m.Description, NextSteps: m.NextSteps, References: m.References}
		for i := 0; i < len(in.hits) && i < 5; i++ {
			j.Examples = append(j.Examples, maskedLink(in.hits[i].Asset.URL, in.hits[i].Asset, opt))
		}
		out = append(out, j)
	}
	return out
}

func percent(n, of int) string {
	if of == 0 {
		return "0%"
	}
	p := 100 * float64(n) / float64(of)
	if n > 0 && p < 0.1 {
		return "<0.1%"
	}
	return strconv.FormatFloat(p, 'f', 1, 64) + "%"
}

// commonCategories are too widespread for a rare entry to be interesting.
var commonCategories = map[string]bool{"javascript-libraries": true, "ui-frameworks": true, "analytics-marketing": true, "cms-extensions": true,
	"asset-delivery": true, "protocols-security": true, "saas-services": true, "ecommerce-payments": true,
	fingerprint.Unclassified: true, fingerprint.WPPlugins: true, fingerprint.WPThemes: true}

func writeFingerprintText(w *bufio.Writer, r *analyze.Result, m *manifest, vulns, exposures []indicator, opt Options) error {
	p := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	title := func(t string) { p("\n%s\n%s", paint(opt.Color, "bold", t), strings.Repeat("-", len(t))) }
	onDisk := len(m.Files) > 0
	s := &r.Summary

	p("HTTPXRay fingerprint report %s", opt.Generated.Format("2006-01-02 15:04"))
	p("Everything here was read from httpx output. Nothing was checked against a live target.")

	title("Statistics")
	p("Assets                   %12s", Number(m.Assets))
	p("Hosts                    %12s", Number(m.Hosts))
	p("IP addresses             %12s", Number(m.IPs))
	p("Registrable domains      %12s", Number(s.Domains))
	known, weak := 0, 0
	for _, t := range m.Techs {
		if t.Assets > 0 {
			known++
		} else {
			weak++
		}
	}
	p("Technologies             %12s  in %d categories", Number(known), len(m.Categories))
	if weak > 0 {
		p("Unconfirmed technologies %12s  listed apart, see below", Number(weak))
	}
	p("Assets showing a version %12s  (%s)", Number(m.Versioned), percent(m.Versioned, m.Assets))
	statuses := map[string]int{}
	for k, n := range s.ByStatus {
		if len(k) == 3 {
			k = k[:1] + "xx"
		}
		statuses[k] += n
	}
	var parts []string
	for _, k := range []string{"2xx", "3xx", "4xx", "5xx", "none"} {
		if statuses[k] > 0 {
			parts = append(parts, k+" "+Number(statuses[k]))
		}
	}
	p("Status codes             %s", strings.Join(parts, ", "))
	parts = nil
	for _, sv := range model.Severities {
		parts = append(parts, sv.String()+" "+Number(s.BySeverity[sv.String()]))
	}
	p("Findings                 %s", strings.Join(parts, ", "))

	if len(m.Ports) > 0 {
		title("Ports")
		important := 0
		for i, q := range m.Ports {
			mark := " "
			if q.Important {
				mark = "!"
				important++
			}
			if i >= 40 && !q.Important {
				continue
			}
			service := q.Service
			if service == "" {
				service = "not in the catalogue"
			}
			if q.Note != "" {
				service += ". " + q.Note
			}
			p("%s %6s %-6s %9s assets %9s hosts  %s", mark, q.Port, q.Scheme, Number(q.Assets), Number(q.Hosts), service)
		}
		p("")
		if important > 0 {
			p("\"!\" marks ports that often carry admin consoles, databases or development servers.")
			p("The service is what the port is usually used for, not an identification.")
		} else {
			p("No unusual ports: the scan covers only the ones above. To find more, scan with")
			p("httpx's -ports option or feed it the output of a port scanner.")
		}
	}

	byCategory := map[string][]techJSON{}
	for _, t := range m.Techs {
		if t.Assets > 0 {
			byCategory[t.Category] = append(byCategory[t.Category], t)
		}
	}
	detail := func(name string, limit int, categories ...string) {
		var list []techJSON
		for _, c := range categories {
			list = append(list, byCategory[c]...)
		}
		if len(list) == 0 {
			return
		}
		sort.SliceStable(list, func(i, j int) bool { return list[i].Assets > list[j].Assets })
		title(name)
		for i, t := range list {
			if i >= limit {
				p("  ... and %s more", Number(len(list)-i))
				break
			}
			line := fmt.Sprintf("%9s  %6s  %s", Number(t.Assets), percent(t.Assets, m.Assets), textutil.Clean(t.Name))
			if len(t.Versions) > 0 {
				var vs []string
				for j, v := range t.Versions {
					if j == 5 {
						vs = append(vs, fmt.Sprintf("%d more", len(t.Versions)-j))
						break
					}
					vs = append(vs, fmt.Sprintf("%s (%s)", textutil.Clean(v.Version), Number(v.Count)))
				}
				line += "  versions: " + strings.Join(vs, ", ")
			}
			p("%s", line)
		}
	}
	detail("Web servers", 20, "web-servers")
	if opt.Brief {
		return nil
	}
	detail("Application servers", 20, "application-servers")
	detail("Custom or unknown server software", 20, fingerprint.CustomServers)
	detail("Operating systems", 15, "operating-systems")
	detail("CDN, WAF, load balancers and gateways", 20, "cdn-waf", "load-balancers")
	detail("Cloud and hosted services", 20, "cloud-hosting", "saas-services")
	detail("Applications and admin software", 40, "cms", "devops-monitoring", "infrastructure", "databases-data", "remote-access", "authentication", "business-applications")
	detail("Languages and frameworks", 25, "languages", "web-frameworks", "javascript-frameworks")

	title("Technologies by category")
	for _, c := range m.Categories {
		p("%-24s %5s  %s", c.Name, Number(c.Technologies), c.Description)
	}

	var rare []techJSON
	for _, t := range m.Techs {
		if t.Assets > 0 && t.Hosts <= 2 && !commonCategories[t.Category] {
			rare = append(rare, t)
		}
	}
	if len(rare) > 0 {
		title("Rare technologies")
		p("Seen on one or two hosts. One-off systems are often less maintained than the rest.")
		paths := map[string]*analyze.TechUse{}
		for i := range r.Inventory.Techs {
			u := &r.Inventory.Techs[i]
			paths[u.Tech.Category+"\x00"+u.Tech.Name] = u
		}
		for i, t := range rare {
			if i >= 60 {
				p("  ... and %s more", Number(len(rare)-i))
				break
			}
			a := r.Inventory.Assets[paths[t.Category+"\x00"+t.Name].Confirmed[0]].Asset
			p("  %-32s %-22s %s", textutil.Truncate(textutil.Clean(t.Name), 32), t.Category, textutil.Clean(maskedLink(a.URL, a, opt)))
		}
	}

	section := func(name, intro, file string, list []indicator) {
		title(name)
		if len(list) == 0 {
			p("None found, or hidden by the filters.")
			return
		}
		p("%s", intro)
		for _, in := range list {
			sv := in.rule.Severity.String()
			p("\n%s %s", paint(opt.Color, sv, "["+strings.ToUpper(sv)+"]"), in.rule.Name)
			p("    %s on %s, confidence %s", countOf(len(in.hits), "asset"), countOf(in.domains, "domain"), in.rule.Confidence)
			if in.rule.Description != "" {
				p("    %s", in.rule.Description)
			}
			if in.rule.NextSteps != "" {
				p("    Next: %s", in.rule.NextSteps)
			}
			for i, a := range exampleAssets(in.hits, 3) {
				lead := "    e.g. "
				if i > 0 {
					lead = "         "
				}
				p("%s%s", lead, describeAsset(a, opt))
			}
		}
		if onDisk {
			p("\nFull list: %s", file)
		}
	}
	section("Potential vulnerability indicators",
		"Signs that a known weakness may apply, such as an old version or a dangling name.\nA version string is not proof: vendors backport fixes.",
		"indicators/vulnerabilities.csv", vulns)
	section("Sensitive data exposure indicators",
		"Signs that a page, header or URL gives away more than it should. Secrets are masked\nunless -show-secrets is given.",
		"indicators/data-exposure.csv", exposures)

	if weak > 0 {
		title("Unconfirmed technologies")
		p("httpx guesses these from loose title and icon searches, and many guesses are wrong.")
		p("They are left out of the numbers above. With -o they are listed in technologies/unconfirmed.")
	}
	if !onDisk {
		p("\nAdd -o DIR to write one file per technology, port and kind of indicator.")
		return nil
	}
	title("Files")
	p("technologies/<category>/<name>.txt  one list of assets per technology")
	p("ports/<port>-<scheme>.txt           assets per port")
	p("indicators/*.csv                    every indicator with evidence")
	p("assets.csv                          every asset with its servers and technologies")
	p("%-35s all counts, for other programs", manifestName)
	return nil
}

// exampleAssets picks the best assets, from different domains if possible.
func exampleAssets(hits []analyze.Hit, n int) []*model.Asset {
	list := make([]*model.Asset, len(hits))
	for i, h := range hits {
		list[i] = h.Asset
	}
	return firstLook(list, n, 1)
}
