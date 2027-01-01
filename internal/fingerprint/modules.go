package fingerprint

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/8GROPHY/httpxray/internal/model"
	"github.com/8GROPHY/httpxray/internal/signature"
	"github.com/8GROPHY/httpxray/internal/textutil"
)

// Module is one independent way to recognise technologies.
type Module struct {
	Name        string
	Description string
	run         func(d *Detector, r *model.Record, findings []model.Finding)
}

// modules lists every module in the order they run. When two find the same
// technology, the one with a version or the higher confidence is kept.
var modules = []Module{
	{"tech", "Technologies httpx itself detected", (*Detector).techList},
	{"server", "Products, versions and operating systems in the Server header", (*Detector).serverHeader},
	{"rules", "Catalogue matchers on headers, cookies, titles, CNAMEs and redirects, plus product signatures", (*Detector).rules},
	{"network", "CDN, WAF and cloud provider of the address", (*Detector).network},
	{"wordpress", "WordPress plugins and themes", (*Detector).wordpress},
	{"cpe", "Products httpx guessed as CPEs; kept apart as unconfirmed", (*Detector).cpe},
}

// Modules lists the modules.
func Modules() []Module { return modules }

// Detector runs modules. Each goroutine needs its own.
type Detector struct {
	c       *Catalogue
	modules []uint8 // indexes in Modules
	module  uint8
	scratch *signature.Scratch
	found   []model.Finding
	out     []Detection
	cache   map[string]*Tech
	servers map[string][]product
}

// NewDetector returns a detector for the named modules, or for all of them.
func (c *Catalogue) NewDetector(names []string) (*Detector, error) {
	d := &Detector{c: c, scratch: c.engine.NewScratch(), cache: map[string]*Tech{}, servers: map[string][]product{}}
	if len(names) == 0 {
		for i := range modules {
			d.modules = append(d.modules, uint8(i))
		}
	}
	for _, n := range names {
		ok := false
		for i, m := range modules {
			if strings.EqualFold(m.Name, strings.TrimSpace(n)) {
				d.modules, ok = append(d.modules, uint8(i)), true
			}
		}
		if !ok {
			var all []string
			for _, m := range modules {
				all = append(all, m.Name)
			}
			return nil, fmt.Errorf("unknown fingerprint module %q (have %s)", n, strings.Join(all, ", "))
		}
	}
	return d, nil
}

// Detect returns the technologies of one record. findings are those of the
// signature engine. The result is only valid until the next call.
func (d *Detector) Detect(r *model.Record, findings []model.Finding) []Detection {
	d.out = d.out[:0]
	for _, m := range d.modules {
		d.module = m
		modules[m].run(d, r, findings)
	}
	return d.out
}

const cacheLimit = 1 << 15 // names come from scanned sites, so bound what we keep

func (d *Detector) lookup(name, fallback string) *Tech {
	key := strings.ToLower(name)
	if t := d.c.techs[key]; t != nil {
		return t
	}
	key = fallback + "\x00" + key
	if t := d.cache[key]; t != nil {
		return t
	}
	t := &Tech{Name: textutil.Truncate(textutil.Clean(name), 60), Category: fallback}
	if fallback == Unclassified || fallback == CustomServers {
		for _, p := range d.c.patterns {
			if p.re.MatchString(name) {
				t.Category = p.category
				break
			}
		}
	}
	if len(d.cache) >= cacheLimit {
		clear(d.cache)
	}
	d.cache[key] = t
	return t
}

func (d *Detector) add(t *Tech, version string, c model.Confidence) {
	if t == nil || t.Name == "" {
		return
	}
	for i := range d.out {
		o := &d.out[i]
		if o.Tech == t || (o.Tech.Name == t.Name && o.Tech.Category == t.Category) {
			if c > o.Confidence || c == o.Confidence && len(version) > len(o.Version) {
				if version == "" {
					version = o.Version
				}
				o.Version, o.Confidence, o.module = version, c, d.module
			} else if o.Version == "" && version != "" {
				o.Version = version
			}
			return
		}
	}
	d.out = append(d.out, Detection{Tech: t, Version: version, module: d.module, Confidence: c})
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

var dotted = regexp.MustCompile(`^[vV]?\d+(\.\d+)+`)

// splitVersion cuts "Nginx:1.18.0" into its parts.
func splitVersion(s string) (name, version string) {
	if i := strings.LastIndexByte(s, ':'); i > 0 {
		v := strings.TrimSpace(s[i+1:])
		if v != "" && (isDigit(v[0]) || len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && isDigit(v[1])) {
			return strings.TrimSpace(s[:i]), textutil.Truncate(textutil.Clean(v), 40)
		}
	}
	return strings.TrimSpace(s), ""
}

func (d *Detector) techList(r *model.Record, _ []model.Finding) {
	for _, t := range r.Tech {
		name, version := splitVersion(t)
		// Labels such as "All in One SEO:pro 4.6.3" or a hash after the colon.
		if i := strings.LastIndexByte(name, ':'); i > 0 && version == "" && d.c.techs[strings.ToLower(name[:i])] != nil {
			for _, f := range strings.Fields(name[i+1:]) {
				if dotted.MatchString(f) {
					version = textutil.Truncate(f, 40)
				}
			}
			name = name[:i]
		}
		if name != "" {
			d.add(d.lookup(name, Unclassified), version, model.Firm)
		}
	}
}

func (d *Detector) network(r *model.Record, _ []model.Finding) {
	if r.CDNName != "" {
		d.add(d.lookup(r.CDNName, "cdn-waf"), "", model.Firm)
	}
}

func (d *Detector) wordpress(r *model.Record, _ []model.Finding) {
	for _, p := range r.WPPlugins {
		d.add(d.lookup(p, WPPlugins), "", model.Firm)
	}
	for _, p := range r.WPThemes {
		d.add(d.lookup(p, WPThemes), "", model.Firm)
	}
}

// cpe reads names such as "cpe:2.3:a:apache:tomcat:*". httpx derives them from
// loose title and favicon searches, so on their own they prove little.
func (d *Detector) cpe(r *model.Record, _ []model.Finding) {
	for _, c := range r.CPE {
		p := strings.Split(c, ":")
		if len(p) < 5 || p[1] != "2.3" || p[4] == "" || p[4] == "*" {
			continue
		}
		t := d.c.techs[p[4]]
		if t == nil {
			t = d.lookup(strings.NewReplacer("_", " ", "-", " ", `\`, "").Replace(p[4]), Unclassified)
		}
		d.add(t, "", model.Tentative)
	}
}

func (d *Detector) rules(r *model.Record, findings []model.Finding) {
	for i := range findings {
		for _, id := range d.c.byRule[findings[i].Rule.ID] {
			d.add(id.tech, findVersion(id.version, r), findings[i].Rule.Confidence)
		}
	}
	class := r.Class // the signature engine has set it already
	d.found = d.c.engine.Analyze(r, d.scratch, d.found[:0])
	r.Class = class
	for i := range d.found {
		id := d.c.byID[d.found[i].Rule.ID]
		d.add(id.tech, findVersion(id.version, r), d.found[i].Rule.Confidence)
	}
}

func findVersion(re *regexp.Regexp, r *model.Record) string {
	if re == nil {
		return ""
	}
	for _, s := range append([]string{r.WebServer, r.Generator, r.Title}, r.Headers...) {
		if m := re.FindStringSubmatch(s); m != nil && m[1] != "" {
			return m[1]
		}
	}
	return ""
}

func (d *Detector) serverHeader(r *model.Record, _ []model.Finding) {
	if r.WebServer == "" {
		return
	}
	list, ok := d.servers[r.WebServer]
	if !ok {
		list = d.parseServer(textutil.Clean(r.WebServer))
		if len(d.servers) >= cacheLimit {
			clear(d.servers)
		}
		d.servers[r.WebServer] = list
	}
	for _, p := range list {
		d.add(p.tech, p.version, model.Firm)
	}
}

type product struct {
	tech    *Tech
	version string
}

// serverNoise holds header values that name no product.
var serverNoise = map[string]bool{"none": true, "server": true, "web server": true, "webserver": true, "http server": true, "unknown": true,
	"web": true, "http": true, "https": true, "external": true, "internal": true, "web cache": true, "hidden": true, "secret": true, "null": true,
	"redacted>": true, "xxx": true, "xxxx": true, "custom": true, "undisclosed": true, "confidential": true, "hide": true, "gateway": true,
	"myserver": true, "myweb": true, "otherwebserver": true, "web-server": true, "application-server": true, "secureserver": true, "undefined": true, "private": true, "default": true, "localhost": true, "n/a": true, "not available": true, "redacted": true, "www": true}

// parseServer reads a Server header such as
// "Apache/2.4.37 (Red Hat Enterprise Linux) OpenSSL/1.1.1k mod_wsgi/4.6".
func (d *Detector) parseServer(s string) []product {
	if t := d.c.techs[strings.ToLower(s)]; t != nil {
		return []product{{t, ""}}
	}
	var out []product
	var plain strings.Builder
	for s != "" {
		open := strings.IndexByte(s, '(')
		if open < 0 {
			plain.WriteString(s)
			break
		}
		end := strings.IndexByte(s[open:], ')')
		if end < 0 {
			plain.WriteString(s[:open])
			break
		}
		plain.WriteString(s[:open])
		comment := strings.TrimSpace(s[open+1 : open+end])
		if comment != "" && isDigit(comment[0]) && open > 0 && s[open-1] != ' ' {
			plain.WriteString("/" + comment) // "Jetty(10.0.18)"
		} else {
			for _, c := range strings.FieldsFunc(comment, func(r rune) bool { return r == ';' || r == ',' }) {
				if t := d.c.techs[strings.ToLower(strings.TrimSpace(c))]; t != nil {
					out = append(out, product{t, ""})
				}
			}
		}
		plain.WriteByte(' ')
		s = s[open+end+1:]
	}
	var words []string
	first, loose := true, false
	emit := func(name, version string) {
		name = strings.Trim(name, " -_,;:*/<>+")
		if strings.EqualFold(name, "apache-coyote") {
			version = "" // the connector's number, not Tomcat's
		}
		t := d.c.techs[strings.ToLower(name)]
		if t == nil && version != "" {
			t = d.c.techs[strings.ToLower(name+"/"+version)]
		}
		if t == nil {
			letters := 0
			for _, c := range name {
				if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c > 0x7f {
					letters++
				}
			}
			if letters < 3 || serverNoise[strings.ToLower(name)] {
				return
			}
			// "Caddy istio-envoy" and "nginx + Phusion Passenger" name known
			// products side by side, "BunnyCDN-XX1-100" a known one's node.
			some := false
			for _, part := range strings.FieldsFunc(name, func(r rune) bool { return r == ' ' || r == ',' || r == '+' }) {
				if t := d.c.techs[strings.ToLower(part)]; t != nil && t.Category != "cloud-hosting" {
					out, some = append(out, product{t, ""}), true
				}
			}
			if head, _, ok := strings.Cut(name, "-"); ok && !some {
				if t := d.c.techs[strings.ToLower(head)]; t != nil && (t.Category == "cdn-waf" || t.Category == "web-servers") {
					out, some = append(out, product{t, ""}), true
				}
			}
			if some {
				first = false
				return
			}
			kind := CustomServers
			if !first {
				kind = Unclassified
			}
			t = d.lookup(name, kind)
		}
		first = false
		out = append(out, product{t, version})
	}
	for _, f := range strings.Fields(plain.String()) {
		name, version, ok := strings.Cut(f, "/")
		v := strings.TrimLeft(version, "vV")
		if !ok && len(words) > 0 && dotted.MatchString(f) { // "Posit Connect v2025.01.0"
			emit(strings.Join(words, " "), textutil.Truncate(strings.TrimLeft(f, "vV"), 40))
			words, loose = words[:0], true
			continue
		}
		if !ok || name == "" || v == "" || !isDigit(v[0]) {
			words = append(words, f)
			continue
		}
		// "HTTP Server/2.1" names one product; "Foo nginx/1.2" names two.
		if d.c.techs[strings.ToLower(name)] == nil && len(words) > 0 {
			name = strings.Join(words, " ") + " " + name
		} else if len(words) > 0 {
			emit(strings.Join(words, " "), "")
		}
		words = words[:0]
		emit(name, textutil.Truncate(strings.TrimRight(v, ",;"), 40))
	}
	// What follows a loose version is a note such as "- Linux" or "patch 2".
	if name := strings.Trim(strings.Join(words, " "), " -"); name != "" && (!loose || d.c.techs[strings.ToLower(name)] != nil) {
		emit(name, "")
	}
	return out
}
