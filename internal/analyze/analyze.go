package analyze

import (
	"context"
	"fmt"
	"hash/fnv"
	"hash/maphash"
	"io"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/8GROPHY/httpxray/internal/fingerprint"
	"github.com/8GROPHY/httpxray/internal/input"
	"github.com/8GROPHY/httpxray/internal/model"
	"github.com/8GROPHY/httpxray/internal/signature"
	"github.com/8GROPHY/httpxray/internal/textutil"
)

// Source is a named input. Open is nil for a path on disk or "-".
type Source struct {
	Name string
	Open io.Reader
}

// coverage fields, in the order of item.coverage bits.
var coverageFields = []string{"title", "tech", "webserver", "content_type", "location", "cname",
	"ip", "cdn", "header", "body", "favicon", "tls", "wordpress", "cpe"}

// item is a record reduced to what the aggregator needs.
type item struct {
	asset    *model.Asset
	inv      *invItem
	urlHash  uint64
	hostHash uint64
	coverage uint16
	quality  uint8
}

type processed struct {
	seq       int
	items     []item
	records   int
	malformed int
	outScope  int
	outside   []uint64 // hashes of URLs that only the scope for answers left out
	badLines  []string
}

// entry remembers every unique URL in a few bytes, so that the summary is
// exact without keeping uninteresting assets.
type entry struct {
	fp     uint64
	host   uint64
	asset  int32 // index in assets, or -1
	inv    int32 // index in the inventory
	root   int32
	tech   int32
	title  int32 // only kept for a baseline
	status int16
	class  uint8
	cover  uint16
	qual   uint8
}

// Run analyses the sources.
func Run(ctx context.Context, opt Options, sources []Source) (*Result, error) {
	if opt.Workers <= 0 {
		opt.Workers = runtime.GOMAXPROCS(0)
	}
	if opt.OutlierMinAssets <= 0 {
		opt.OutlierMinAssets = 20
	}
	if opt.MassClusterAssets <= 0 {
		opt.MassClusterAssets = 50
	}
	detectors := make([]*fingerprint.Detector, opt.Workers)
	if opt.Catalogue != nil {
		for i := range detectors {
			var err error
			if detectors[i], err = opt.Catalogue.NewDetector(opt.Modules); err != nil {
				return nil, err
			}
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	seed := maphash.MakeSeed()
	if opt.Baseline != nil {
		seed = opt.Baseline.seed
	}
	batches := make(chan *input.Batch)
	done := make(chan processed, opt.Workers)
	// A token is held from reading a batch until it is merged, which bounds
	// memory even when one batch is slow.
	tokens := make(chan struct{}, opt.Workers*4)

	agg := newAggregator(&opt)
	agg.seed = seed
	var files []input.Stats
	var readErr error
	go func() {
		defer close(batches)
		rd := &input.Reader{Format: opt.Format, Layout: opt.Layout}
		emit := func(b *input.Batch) bool {
			select {
			case tokens <- struct{}{}:
			case <-ctx.Done():
				return false
			}
			select {
			case batches <- b:
				return true
			case <-ctx.Done():
				return false
			}
		}
		for _, s := range sources {
			var st input.Stats
			var err error
			if s.Open != nil {
				st, err = rd.Read(s.Name, s.Open, emit)
			} else {
				st, err = rd.ReadFile(s.Name, emit)
			}
			files = append(files, st)
			if err != nil {
				readErr = err
				return
			}
			if ctx.Err() != nil {
				return
			}
		}
	}()

	var wg sync.WaitGroup
	for i := range detectors {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w := worker{opt: &opt, seed: seed, scratch: opt.Engine.NewScratch(), detector: detectors[i]}
			for b := range batches {
				done <- w.process(b)
			}
		}()
	}
	go func() {
		wg.Wait()
		close(done)
	}()

	pending := map[int]processed{}
	next := 0
	for p := range done {
		pending[p.seq] = p
		for {
			q, ok := pending[next]
			if !ok {
				break
			}
			delete(pending, next)
			next++
			agg.add(q)
			<-tokens
			if opt.Progress != nil {
				opt.Progress(agg.sum.Records)
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if readErr != nil {
		return nil, readErr
	}
	res := agg.finish()
	res.Files = files
	for _, f := range files {
		res.Summary.Malformed += f.Skipped
	}
	return res, nil
}

type worker struct {
	opt      *Options
	seed     maphash.Seed
	scratch  *signature.Scratch
	findings []model.Finding
	detector *fingerprint.Detector
}

func (w *worker) process(b *input.Batch) processed {
	p := processed{seq: b.Seq, items: make([]item, 0, b.Len())}
	n := 0
	b.Decode(func(r *model.Record, err error) {
		n++
		p.records++
		if err != nil {
			p.malformed++
			if len(p.badLines) < 3 {
				p.badLines = append(p.badLines, fmt.Sprintf("%s: %v", b.Source, err))
			}
			return
		}
		if !w.opt.Scope.host(r.Host) {
			p.outScope++
			return
		}
		w.findings = w.opt.Engine.Analyze(r, w.scratch, w.findings[:0])
		if !w.opt.Scope.response(r) {
			p.outScope++
			if w.opt.Baseline != nil {
				p.outside = append(p.outside, maphash.String(w.seed, r.URL))
			}
			return
		}
		p.items = append(p.items, w.reduce(r))
	})
	return p
}

func (w *worker) reduce(r *model.Record) item {
	a := &model.Asset{
		URL: r.URL, Host: r.Host, Root: r.Root, IP: r.HostIP, Title: textutil.Clean(r.Title),
		WebServer: textutil.Clean(r.WebServer), Tech: r.Tech, CNAME: r.CNAME, Location: r.Location,
		CDNName: r.CDNName, CDNType: r.CDNType, ContentType: r.ContentType, Class: r.Class,
		StatusCode: r.StatusCode, ContentLength: r.ContentLength, Words: r.Words,
		Fingerprint: answerHash(r),
	}
	if a.IP == "" && len(r.A) > 0 {
		a.IP = r.A[0]
	}
	for i := range w.findings {
		// Kept apart from the findings, so that a filter that hides the finding
		// does not reveal the secret elsewhere.
		if v, secret := signature.SplitEvidence(w.findings[i].Evidence); secret {
			a.Secrets = append(a.Secrets, v)
		}
	}
	var inv *invItem
	if w.detector != nil || w.opt.Everything {
		inv = w.inventory(r, a)
	}
	kept := 0
	for i := range w.findings {
		if !suppressed(w.opt.Suppress, w.findings[i].Rule.ID, r.Host) {
			w.findings[kept] = w.findings[i]
			kept++
		}
	}
	if kept > 0 {
		a.Findings = append(make([]model.Finding, 0, kept), w.findings[:kept]...)
	}
	it := item{asset: a, inv: inv, urlHash: maphash.String(w.seed, r.URL), hostHash: maphash.String(w.seed, r.Host), quality: r.Quality}
	if r.Failed && r.StatusCode == 0 {
		it.quality = 1
	}
	for i, has := range [...]bool{r.Title != "", len(r.Tech) > 0, r.WebServer != "", r.ContentType != "",
		r.Location != "", len(r.CNAME) > 0, a.IP != "", r.CDNName != "", len(r.Headers) > 0, r.Body != "",
		r.Favicon != "", len(r.TLSNames)+len(r.TLSFlags) > 0, len(r.WPPlugins)+len(r.WPThemes) > 0, len(r.CPE) > 0} {
		if has {
			it.coverage |= 1 << i
		}
	}
	return it
}

// normTitle removes the parts of a title that vary between identical pages.
func normTitle(title, host string) string {
	t := strings.ToLower(textutil.Clean(title))
	if host != "" {
		t = strings.ReplaceAll(t, host, "{host}")
	}
	t = strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return '#'
		}
		return r
	}, t)
	return textutil.Truncate(t, 120)
}

// answerHash identifies "the same answer on the same domain". Body length is
// left out because many error pages echo the hostname; the word count is not
// affected by that.
func answerHash(r *model.Record) uint64 {
	h := fnv.New64a()
	server, _, _ := strings.Cut(strings.ToLower(r.WebServer), "/")
	for _, s := range []string{r.Root, strconv.Itoa(r.StatusCode), normTitle(r.Title, r.Host), server, strconv.Itoa(r.Words)} {
		_, _ = h.Write([]byte(s))
		_, _ = h.Write([]byte{0})
	}
	return h.Sum64()
}

type clusterInfo struct {
	count  int32
	stale  bool // the example's URL has moved to another cluster
	sample Cluster
}

type aggregator struct {
	opt      *Options
	seed     maphash.Seed
	sum      Summary
	seen     map[uint64]entry
	better   map[uint64]struct{} // hosts known from a real response
	assets   []*model.Asset
	clusters map[uint64]*clusterInfo
	roots    *table
	classes  *table
	techSets *table
	titles   *table
	changed  map[uint64]*model.Asset // by URL, compared with the baseline
	outside  map[uint64]struct{}
	strs     map[string]string
	inv      []*invItem
	techs    map[techKey]*fingerprint.Tech
}

// table numbers strings.
type table struct {
	ids   map[string]int32
	names []string
}

func newTable() *table { return &table{ids: map[string]int32{}} }

func (t *table) id(s string) int32 {
	if id, ok := t.ids[s]; ok {
		return id
	}
	s = strings.Clone(s)
	id := int32(len(t.names))
	t.ids[s] = id
	t.names = append(t.names, s)
	return id
}

func newAggregator(opt *Options) *aggregator {
	return &aggregator{opt: opt, seen: map[uint64]entry{}, better: map[uint64]struct{}{},
		clusters: map[uint64]*clusterInfo{}, roots: newTable(), classes: newTable(), techSets: newTable(),
		titles: newTable(), changed: map[uint64]*model.Asset{}, outside: map[uint64]struct{}{}, strs: map[string]string{}, techs: map[techKey]*fingerprint.Tech{}}
}

func (g *aggregator) intern(s string) string {
	if s == "" {
		return ""
	}
	if v, ok := g.strs[s]; ok {
		return v
	}
	g.strs[s] = s
	return s
}

func (g *aggregator) add(p processed) {
	g.sum.Records += p.records
	g.sum.Malformed += p.malformed
	g.sum.OutOfScope += p.outScope
	for _, l := range p.badLines {
		if len(g.sum.FirstMalformed) < 3 {
			g.sum.FirstMalformed = append(g.sum.FirstMalformed, l)
		}
	}
	for _, h := range p.outside {
		g.outside[h] = struct{}{}
	}
	var sb strings.Builder
	for i := range p.items {
		it := &p.items[i]
		a := it.asset
		old, dup := g.seen[it.urlHash]
		if dup {
			g.sum.Duplicates++
			if it.quality <= old.qual {
				continue
			}
			if c := g.clusters[old.fp]; c != nil && old.qual > 1 {
				if c.count--; c.count == 0 {
					delete(g.clusters, old.fp)
				}
				c.stale = c.stale || c.sample.Example == a.URL
			}
		}
		if it.quality > 1 {
			g.better[it.hostHash] = struct{}{}
		}
		sb.Reset()
		for _, t := range a.Tech {
			name, _, _ := strings.Cut(t, ":")
			sb.WriteString(name)
			sb.WriteByte('\n')
		}
		e := entry{fp: a.Fingerprint, host: it.hostHash, asset: -1, root: g.roots.id(a.Root), tech: g.techSets.id(sb.String()),
			status: int16(a.StatusCode), class: uint8(min(g.classes.id(a.Class), 255)), cover: it.coverage, qual: it.quality}
		e.inv = -1
		if g.opt.record != nil {
			e.title = g.titles.id(storedTitle(a))
		}
		if g.opt.Baseline != nil {
			if a.Change, a.Was = g.opt.Baseline.compare(it); a.Change != "" {
				g.changed[it.urlHash] = a
			} else {
				delete(g.changed, it.urlHash)
			}
		}
		if dup {
			e.asset, e.inv = old.asset, old.inv
		}
		// Live pages are kept even without findings: the outlier and origin
		// analyses need them.
		keep := len(a.Findings) > 0 || (a.Class == model.ClassLive && a.Title != "")
		if keep {
			a.Root = g.roots.names[e.root]
			a.Class = g.classes.names[e.class]
			a.Title, a.WebServer = g.intern(a.Title), g.intern(a.WebServer)
			a.CDNName, a.CDNType, a.ContentType = g.intern(a.CDNName), g.intern(a.CDNType), g.intern(a.ContentType)
			a.IP = g.intern(a.IP)
			for j := range a.Tech {
				a.Tech[j] = g.intern(a.Tech[j])
			}
			for j := range a.Findings {
				a.Findings[j].Evidence = g.intern(a.Findings[j].Evidence)
			}
		}
		if it.inv != nil {
			e.inv = g.keep(it.inv, e.inv)
		}
		if keep {
			if e.asset >= 0 {
				g.assets[e.asset] = a
			} else {
				e.asset = int32(len(g.assets))
				g.assets = append(g.assets, a)
			}
		} else if e.asset >= 0 {
			g.assets[e.asset] = nil
			e.asset = -1
		}
		if !keep { // only the inventory holds it, which has its own list
			if g.opt.Everything {
				for j := range a.Tech {
					a.Tech[j] = g.intern(a.Tech[j])
				}
			} else {
				a.Tech, a.CNAME, a.Location = nil, nil, ""
			}
			a.Root, a.Class = g.roots.names[e.root], g.classes.names[e.class]
			a.Title, a.WebServer, a.CDNName, a.CDNType = g.intern(a.Title), g.intern(a.WebServer), g.intern(a.CDNName), g.intern(a.CDNType)
			a.IP, a.ContentType = g.intern(a.IP), g.intern(a.ContentType)
		}
		g.seen[it.urlHash] = e
		if it.quality == 1 { // no response to compare
			continue
		}
		c := g.clusters[e.fp]
		if c == nil {
			c = &clusterInfo{sample: Cluster{Domain: g.roots.names[e.root], Status: a.StatusCode, Class: a.Class,
				Title: a.Title, Server: a.WebServer, Example: a.URL, Secrets: a.Secrets, Fingerprint: e.fp}}
			g.clusters[e.fp] = c
		} else if c.stale || a.URL < c.sample.Example { // independent of input order
			c.sample.Example, c.sample.Title, c.sample.Secrets, c.stale = a.URL, a.Title, a.Secrets, false
		}
		c.count++
	}
}

func (g *aggregator) finish() *Result {
	s := &g.sum
	s.BySeverity, s.ByCategory = map[string]int{}, map[string]int{}
	s.ByStatus, s.ByClass, s.FieldCoverage = map[string]int{}, map[string]int{}, map[string]int{}
	perRoot := make([]int, len(g.roots.names))
	perTech := make([]int, len(g.techSets.names))
	responses := 0
	var targets []Target
	var hosts map[uint64]struct{}
	if g.opt.Targets {
		targets, hosts = make([]Target, len(g.roots.names)), map[uint64]struct{}{}
	}
	for h, e := range g.seen {
		if e.qual == 1 {
			// A bare hostname adds nothing once a response for it is known.
			if _, ok := g.better[e.host]; ok {
				if e.asset >= 0 {
					g.assets[e.asset] = nil
				}
				s.Duplicates++
				delete(g.seen, h)
				delete(g.changed, h)
				continue
			}
		} else {
			responses++
		}
		s.Assets++
		perRoot[e.root]++
		perTech[e.tech]++
		if targets != nil {
			t := &targets[e.root]
			t.Assets++
			if _, ok := hosts[e.host]; !ok { // a host has only one registrable domain
				hosts[e.host] = struct{}{}
				t.Hosts++
			}
			if g.classes.names[e.class] == model.ClassLive {
				t.Live++
			}
			if d := e.status / 100; d >= 1 && d <= 5 {
				t.Status[d]++
			} else {
				t.Status[0]++
			}
		}
		st := "none"
		if e.status > 0 {
			st = strconv.Itoa(int(e.status))
		}
		s.ByStatus[st]++
		s.ByClass[g.classes.names[e.class]]++
		for i, f := range coverageFields {
			if e.cover&(1<<i) != 0 {
				s.FieldCoverage[f]++
			}
		}
	}
	rootCount := map[string]int{}
	for i, n := range perRoot {
		if n > 0 {
			rootCount[g.roots.names[i]] = n
		}
	}
	techCount := map[string]int{}
	for i, n := range perTech {
		for _, t := range strings.Split(g.techSets.names[i], "\n") {
			if t != "" {
				techCount[t] += n
			}
		}
	}
	s.Domains = len(rootCount)
	s.TopDomains, s.TopTech = top(rootCount, 25), top(techCount, 25)
	s.Hints = hints(s.FieldCoverage, responses, g.opt.Engine.Needs())

	var all, inventory *Inventory
	if g.opt.Catalogue != nil || g.opt.Everything {
		all = g.inventory()
	}
	if g.opt.Catalogue != nil {
		inventory = all
	}
	assets := g.assets[:0]
	for _, a := range g.assets {
		if a != nil {
			assets = append(assets, a)
		}
	}
	if g.opt.Outliers {
		findOutliers(assets, rootCount, g.clusters, g.opt)
	}
	if g.opt.Origins {
		findOrigins(assets, g.opt)
	}
	correlate(assets, g.opt)
	for _, a := range assets {
		mass := 0
		if c := g.clusters[a.Fingerprint]; c != nil {
			mass = int(c.count)
		}
		a.Score = score(a, mass >= g.opt.MassClusterAssets)
	}
	if g.opt.record != nil {
		g.opt.record.remember(g, assets)
	}
	r := &Result{Inventory: inventory, Targets: g.targets(targets)}
	if g.opt.Everything {
		r.All = all
	}
	if g.opt.Baseline != nil {
		g.opt.Baseline.mark(assets)
		r.Changes, s.Changes = g.listChanges()
	}
	r.Summary = *s
	return r.build(assets, g)
}

// targets names the domains, which were counted by number, and sorts them.
func (g *aggregator) targets(list []Target) []Target {
	out := list[:0]
	for i, t := range list {
		if t.Assets > 0 {
			t.Domain = g.roots.names[i]
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Assets != out[j].Assets {
			return out[i].Assets > out[j].Assets
		}
		return out[i].Domain < out[j].Domain
	})
	return out
}

func (r *Result) build(assets []*model.Asset, g *aggregator) *Result {
	type key struct{ rule, root string }
	groups := map[key]*Group{}
	s := &r.Summary
	for _, a := range assets {
		kept := a.Findings[:0]
		for _, f := range a.Findings {
			if a.Score >= g.opt.Filter.MinScore && g.opt.Filter.keep(f.Rule) && (f.New || !g.opt.OnlyNew) {
				kept = append(kept, f)
			}
		}
		a.Findings = kept
		if len(kept) == 0 {
			continue
		}
		r.Assets = append(r.Assets, a)
		for i := range kept {
			f := &kept[i]
			s.Findings++
			if f.New && s.Changes != nil {
				s.Changes.NewFindings++
			}
			s.BySeverity[f.Rule.Severity.String()]++
			s.ByCategory[f.Rule.Category]++
			k := key{f.Rule.ID, a.Root}
			gr := groups[k]
			if gr == nil {
				gr = &Group{Rule: f.Rule, Domain: a.Root}
				groups[k] = gr
			}
			gr.Hits = append(gr.Hits, Hit{a, f})
			gr.Score = max(gr.Score, a.Score)
		}
	}
	s.FlaggedAssets, s.Groups = len(r.Assets), len(groups)
	sort.Slice(r.Assets, func(i, j int) bool { return assetLess(r.Assets[i], r.Assets[j]) })
	r.Groups = make([]Group, 0, len(groups))
	for _, gr := range groups {
		sort.Slice(gr.Hits, func(i, j int) bool { return assetLess(gr.Hits[i].Asset, gr.Hits[j].Asset) })
		r.Groups = append(r.Groups, *gr)
	}
	sort.Slice(r.Groups, func(i, j int) bool {
		x, y := &r.Groups[i], &r.Groups[j]
		switch {
		case x.Rule.Severity != y.Rule.Severity:
			return x.Rule.Severity > y.Rule.Severity
		case x.Score != y.Score:
			return x.Score > y.Score
		case x.Rule.Confidence != y.Rule.Confidence:
			return x.Rule.Confidence > y.Rule.Confidence
		case len(x.Hits) != len(y.Hits):
			return len(x.Hits) < len(y.Hits) // rare things first
		case x.Rule.ID != y.Rule.ID:
			return x.Rule.ID < y.Rule.ID
		}
		return x.Domain < y.Domain
	})
	for _, c := range g.clusters {
		if c.count >= 2 {
			cl := c.sample
			cl.Count = int(c.count)
			r.Clusters = append(r.Clusters, cl)
		}
	}
	sort.Slice(r.Clusters, func(i, j int) bool {
		if r.Clusters[i].Count != r.Clusters[j].Count {
			return r.Clusters[i].Count > r.Clusters[j].Count
		}
		return r.Clusters[i].Example < r.Clusters[j].Example
	})
	if len(r.Clusters) > 100 {
		r.Clusters = r.Clusters[:100]
	}
	return r
}

func assetLess(a, b *model.Asset) bool {
	if a.Score != b.Score {
		return a.Score > b.Score
	}
	return a.URL < b.URL
}

func top(m map[string]int, n int) []Count {
	out := make([]Count, 0, len(m))
	for k, v := range m {
		out = append(out, Count{k, v})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// hints tells the user which httpx options would let more rules work.
func hints(cover map[string]int, responses int, needs map[string]int) []string {
	if responses == 0 {
		return []string{"The input holds only URLs, so just the hostname and path rules could run. Use httpx JSON output (-json) for full analysis."}
	}
	var out []string
	for _, h := range []struct{ field, flag, rules string }{
		{"header", "-irh", "header"}, {"body", "-irr", "body"}, {"favicon", "-favicon", "favicon"}, {"tls", "-tls-grab", "tls_flag"},
		{"tech", "-td", "tech"}, {"title", "-title", "title"}, {"cname", "-cname", "cname"},
	} {
		if cover[h.field] == 0 && needs[h.rules] > 0 {
			out = append(out, fmt.Sprintf("No record has %s data. httpx adds it with %s, and %s.", h.field, h.flag, ruleCount(needs[h.rules])))
		}
	}
	return out
}

func ruleCount(n int) string {
	if n == 1 {
		return "1 rule reads it"
	}
	return fmt.Sprintf("%d rules read it", n)
}
