package report

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"html/template"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/8GROPHY/httpxray/internal/analyze"
	"github.com/8GROPHY/httpxray/internal/model"
)

// The HTML report holds every URL of the scan. To keep several hundred thousand
// of them in one file that opens quickly, the data is stored by column, with
// repeated text only once, in pieces of gzipped JSON. The script puts the
// pieces together: it joins the lists that have the same name.

// htmlPiece is how many entries of a list go into one piece.
var htmlPiece = 50000

const htmlClusters = 15

// dict numbers strings. Number 0 is the empty string.
type dict struct {
	ids  map[string]int32
	list []string
}

func newDict() *dict { return &dict{ids: map[string]int32{"": 0}, list: []string{""}} }

func (d *dict) id(s string) int32 {
	id, ok := d.ids[s]
	if !ok {
		id = int32(len(d.list))
		d.ids[s] = id
		d.list = append(d.list, s)
	}
	return id
}

func (d *dict) len() int { return len(d.list) - 1 }

type ruleRow struct {
	Name     string   `json:"n"`
	ID       string   `json:"i"`
	Category string   `json:"k"`
	Severity int      `json:"s"` // 0 is critical
	Conf     string   `json:"c"`
	Tags     []string `json:"t,omitempty"`
	Desc     string   `json:"d,omitempty"`
	Next     string   `json:"x,omitempty"`
	Refs     []string `json:"r,omitempty"`
}

type techRow struct {
	Name     string `json:"n"`
	Category string `json:"k"`
	Key      string `json:"i"` // identifies it in links
	Service  bool   `json:"s,omitempty"`

	urls int
}

type portRow struct {
	Port      string `json:"n"`
	Scheme    string `json:"s,omitempty"`
	Service   string `json:"v,omitempty"`
	Note      string `json:"d,omitempty"`
	Important bool   `json:"i,omitempty"`

	urls int
}

func (p *portRow) key() string { return p.Port + "/" + p.Scheme }

// htmlReportData is the data of the page. The JSON of this struct is the first
// piece, and the columns follow.
type htmlReportData struct {
	Rows     int               `json:"rows"`
	Labels   map[string]string `json:"labels"` // names of categories and response classes
	Rules    []ruleRow         `json:"rules"`
	Techs    []techRow         `json:"techs"`
	Ports    []portRow         `json:"ports"`    // the first stands for an unknown port
	Products []string          `json:"products"` // of Server headers; the first stands for none

	columns     map[string][]int32
	texts       map[string]*dict
	hosts       *dict
	sets        [][]int32 // detections that occur together
	productURLs []int
}

// Columns with one entry per URL: the address in three parts (scheme, host,
// rest), then what the scan says about it. Text is a number in the dictionary
// of the same name in upper case.
var htmlColumns = []string{"scheme", "host", "rest", "root", "score", "status", "class", "title", "server", "ip", "cdn", "front",
	"location", "ctype", "length", "cname", "port", "tech", "change", "was", "same", "count"}

// services are the categories of products that run or are bought as a service,
// rather than parts that a site is built from.
var services = map[string]bool{"application-servers": true, "cdn-waf": true, "load-balancers": true, "cloud-hosting": true,
	"ecommerce-payments": true, "analytics-marketing": true, "saas-services": true, "authentication": true, "remote-access": true,
	"devops-monitoring": true, "infrastructure": true, "databases-data": true, "business-applications": true}

// front says what stands before an asset: 1 for a CDN or WAF, 2 for a cloud,
// 0 if the scan recorded neither.
func front(a *model.Asset) int32 {
	switch {
	case a.CDNType == "waf" || a.CDNType == "cdn":
		return 1
	case a.CDNName != "":
		return 2
	}
	return 0
}

// product is the name in a Server header, without version and remarks.
func product(server string) string {
	name, _, _ := strings.Cut(server, "/")
	name, _, _ = strings.Cut(name, "(")
	if name = strings.TrimSpace(name); name == "" {
		return server
	}
	return name
}

// splitURL takes an address apart so that hosts are stored once.
func splitURL(u, host string) (scheme int32, rest string) {
	if host != "" {
		for i, s := range [...]string{"http://", "https://", ""} {
			if strings.HasPrefix(u, s+host) {
				return int32(i + 1), u[len(s)+len(host):]
			}
		}
	}
	return 0, u
}

func newHTMLData(r *analyze.Result, opt Options) *htmlReportData {
	d := &htmlReportData{Labels: map[string]string{}, Rules: []ruleRow{}, Techs: []techRow{}, Ports: make([]portRow, 1), Products: make([]string, 1),
		columns: map[string][]int32{}, texts: map[string]*dict{}, hosts: newDict(), sets: [][]int32{nil}, productURLs: make([]int, 1)}
	if r.All == nil {
		return d
	}
	all := r.All
	d.Rows = len(all.Assets)

	// Assets with findings first, best score first, then the others by address.
	order := make([]*analyze.InventoryAsset, 0, d.Rows)
	where := make(map[*model.Asset]int32, d.Rows)
	for i := range all.Assets {
		where[all.Assets[i].Asset] = int32(i)
	}
	first := make([]bool, d.Rows)
	for _, a := range r.Assets {
		if i, ok := where[a]; ok {
			order, first[i] = append(order, &all.Assets[i]), true
		}
	}
	for i := range all.Assets {
		if !first[i] {
			order = append(order, &all.Assets[i])
		}
	}

	rules := map[*model.RuleMeta]int32{}
	for i := range r.Groups {
		m := r.Groups[i].Rule
		if _, ok := rules[m]; !ok {
			rules[m] = int32(len(d.Rules))
			d.Labels[m.Category] = label(m.Category)
			d.Rules = append(d.Rules, ruleRow{Name: clip(m.Name, 200), ID: m.ID, Category: m.Category, Severity: sevIndex(m.Severity),
				Conf: m.Confidence.String(), Tags: m.Tags, Desc: m.Description, Next: m.NextSteps, Refs: m.References})
		}
	}
	ports := make([]int32, d.Rows) // by index in all.Assets
	for i := range all.Ports {
		u := &all.Ports[i]
		row := portRow{Port: clip(u.Port, 8), Scheme: clip(u.Scheme, 8), urls: len(u.Assets)}
		if all.Catalogue != nil {
			known, _ := all.Catalogue.Port(u.Port)
			row.Service, row.Note, row.Important = known.Service, known.Note, known.Important
		}
		for _, a := range u.Assets {
			ports[a] = int32(len(d.Ports))
		}
		d.Ports = append(d.Ports, row)
	}
	same := map[uint64]int32{}
	for i, c := range r.Clusters[:min(len(r.Clusters), htmlClusters)] {
		if c.Status > 0 {
			same[c.Fingerprint] = int32(i + 1)
		}
	}

	for _, c := range htmlColumns {
		d.columns[c] = make([]int32, 0, d.Rows)
	}
	d.texts["HOST"] = d.hosts
	text := func(column, s string) int32 {
		k := strings.ToUpper(column)
		t := d.texts[k]
		if t == nil {
			t = newDict()
			d.texts[k] = t
		}
		return t.id(s)
	}
	detect := newDetections(d, r.Inventory != nil)
	for _, it := range order {
		a := it.Asset
		host := clip(a.Host, 253)
		scheme, rest := splitURL(clip(maskedLink(a.URL, a, opt), 1000), host)
		put := func(column string, v int32) { d.columns[column] = append(d.columns[column], v) }
		put("scheme", scheme)
		put("host", d.hosts.id(host))
		put("rest", text("rest", rest))
		put("root", text("root", clip(a.Root, 253)))
		put("score", int32(a.Score))
		put("status", int32(a.StatusCode))
		if a.Class != "" {
			d.Labels[a.Class] = label(a.Class)
		}
		put("class", text("class", a.Class))
		put("title", text("title", clip(maskText(a.Title, a, opt), 200)))
		put("server", text("server", clip(maskText(a.WebServer, a, opt), 120)))
		put("ip", text("ip", clip(a.IP, 64)))
		put("cdn", text("cdn", clip(a.CDNName, 60)))
		put("front", front(a))
		put("location", text("location", clip(maskedLink(a.Location, a, opt), 500)))
		put("ctype", text("ctype", clip(a.ContentType, 80)))
		put("length", int32(min(max(a.ContentLength, 0), 1<<30)))
		put("cname", text("cname", clip(strings.Join(a.CNAME, ", "), 300)))
		put("port", ports[where[a]])
		put("tech", detect.set(it))
		put("change", text("change", changeNames[a.Change]))
		put("was", text("was", clip(a.Was, 200)))
		if a.StatusCode > 0 {
			put("same", same[a.Fingerprint])
		} else {
			put("same", 0)
		}
		put("count", int32(len(a.Findings)))
		for i := range a.Findings {
			f := &a.Findings[i]
			rule := rules[f.Rule] * 2
			if f.New {
				rule++
			}
			put("rule", rule)
			put("field", text("field", f.Field))
			put("evidence", text("evidence", clip(evidence(a, f, opt), 300)))
		}
	}

	// The product of each Server header, spelled as it occurs most.
	names := map[string]int32{}
	if t := d.texts["SERVER"]; t != nil {
		uses := make([]int, len(t.list))
		for _, s := range d.columns["server"] {
			uses[s]++
		}
		byUse := make([]int, 0, len(t.list))
		for i := 1; i < len(t.list); i++ {
			byUse = append(byUse, i)
		}
		sort.SliceStable(byUse, func(i, j int) bool { return uses[byUse[i]] > uses[byUse[j]] })
		of := make([]int32, len(t.list))
		for _, i := range byUse {
			name := product(t.list[i])
			id, ok := names[strings.ToLower(name)]
			if !ok {
				id = int32(len(d.Products))
				names[strings.ToLower(name)] = id
				d.Products = append(d.Products, name)
				d.productURLs = append(d.productURLs, 0)
			}
			of[i] = id
			d.productURLs[id] += uses[i]
		}
		d.columns["product"] = of
	}
	return d
}

// detections turns the technologies of an asset into the number of a set.
// Sets repeat a lot, so the page filters sets instead of assets.
type detections struct {
	d     *htmlReportData
	techs map[string]int32
	dets  map[detection]int32
	sets  map[string]int32
	found bool // by fingerprinting, rather than only named by httpx
}

type detection struct {
	tech, version int32
	maybe         int32 // 1 if only weak evidence names it
}

func newDetections(d *htmlReportData, found bool) *detections {
	return &detections{d, map[string]int32{}, map[detection]int32{}, map[string]int32{}, found}
}

func (x *detections) set(it *analyze.InventoryAsset) int32 {
	d := x.d
	var ids []int32
	add := func(name, category, version string, maybe int32) {
		if name = clip(name, 100); name == "" {
			return
		}
		key := category + "/" + strings.ToLower(name)
		t, ok := x.techs[key]
		if !ok {
			t = int32(len(d.Techs))
			x.techs[key] = t
			d.Labels[category] = label(category)
			d.Techs = append(d.Techs, techRow{Name: name, Category: category, Key: key, Service: services[category]})
		}
		v := d.texts["VERSION"]
		if v == nil {
			v = newDict()
			d.texts["VERSION"] = v
		}
		k := detection{t, v.id(clip(version, 40)), maybe}
		id, ok := x.dets[k]
		if !ok {
			id = int32(len(x.dets))
			x.dets[k] = id
			for _, c := range []struct {
				name  string
				value int32
			}{{"dtech", k.tech}, {"dversion", k.version}, {"dmaybe", k.maybe}} {
				d.columns[c.name] = append(d.columns[c.name], c.value)
			}
		}
		for _, old := range ids {
			if d.columns["dtech"][old] == t && d.columns["dmaybe"][old] == maybe {
				return // counted once per asset
			}
		}
		ids = append(ids, id)
		if maybe == 0 {
			d.Techs[t].urls++
		}
	}
	if x.found {
		for _, t := range it.Tech {
			maybe := int32(0)
			if t.Confidence == model.Tentative {
				maybe = 1
			}
			add(t.Tech.Name, t.Tech.Category, t.Version, maybe)
		}
	} else {
		for _, t := range it.Asset.Tech { // as httpx names them
			name, version, _ := strings.Cut(t, ":")
			add(name, "unclassified", version, 0)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	b, _ := json.Marshal(ids)
	if len(ids) == 0 {
		return 0
	}
	n, ok := x.sets[string(b)]
	if !ok {
		n = int32(len(d.sets))
		x.sets[string(b)] = n
		d.sets = append(d.sets, ids)
	}
	return n
}

// encode returns the pieces as base64, in the order the script reads them.
func (d *htmlReportData) encode() ([]template.HTML, error) {
	pieces := []any{d}
	cut := func(n int, part func(from, to int) map[string]any) {
		for i := 0; i < n; i += htmlPiece {
			pieces = append(pieces, part(i, min(i+htmlPiece, n)))
		}
	}
	rest := map[string]bool{}
	for c := range d.columns {
		rest[c] = true
	}
	cut(d.Rows, func(from, to int) map[string]any {
		m := map[string]any{}
		for _, c := range htmlColumns {
			m[c] = d.columns[c][from:to]
			delete(rest, c)
		}
		return m
	})
	names := make([]string, 0, len(rest)+len(d.texts))
	for c := range rest {
		names = append(names, c)
	}
	for c := range d.texts {
		names = append(names, c)
	}
	sort.Strings(names)
	for _, c := range names {
		if t := d.texts[c]; t != nil {
			cut(len(t.list), func(from, to int) map[string]any { return map[string]any{c: t.list[from:to]} })
		} else {
			cut(len(d.columns[c]), func(from, to int) map[string]any { return map[string]any{c: d.columns[c][from:to]} })
		}
	}
	d.sets[0] = []int32{}
	cut(len(d.sets), func(from, to int) map[string]any { return map[string]any{"sets": d.sets[from:to]} })

	out, errs := make([]template.HTML, len(pieces)), make([]error, len(pieces))
	var wg sync.WaitGroup
	slots := make(chan struct{}, runtime.GOMAXPROCS(0))
	for i := range pieces {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			out[i], errs[i] = pack(pieces[i])
			<-slots
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// pack compresses a value. Base64 cannot end the element that holds it.
func pack(v any) (template.HTML, error) {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	if err := json.NewEncoder(z).Encode(v); err != nil {
		return "", err
	}
	if err := z.Close(); err != nil {
		return "", err
	}
	return template.HTML(base64.StdEncoding.EncodeToString(b.Bytes())), nil // #nosec G203: only letters, digits, + / =
}
