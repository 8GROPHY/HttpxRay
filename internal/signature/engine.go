package signature

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"regexp/syntax"
	"sort"
	"strconv"
	"strings"

	"github.com/8GROPHY/httpxray/internal/model"
)

type field uint8

const (
	fURL field = iota
	fHost
	fSubdomain
	fRoot
	fScheme
	fPort
	fPath
	fTitle
	fServer
	fTech
	fType
	fLocation
	fLocPath
	fCNAME
	fIP
	fCDN
	fCDNType
	fGenerator
	fCPE
	fWPPlugin
	fWPTheme
	fHeader
	fBody
	fFavicon
	fJARM
	fASN
	fTLSName
	fTLSFlag
	fBodyDomain
	fExtract
	fError
	fMethod
	fInput
	numTextFields

	fLength
	fWords
	fLines
)

var fieldNames = map[string]field{
	"url": fURL, "host": fHost, "subdomain": fSubdomain, "root": fRoot, "scheme": fScheme,
	"port": fPort, "path": fPath, "title": fTitle, "webserver": fServer, "tech": fTech,
	"content_type": fType, "location": fLocation, "location_path": fLocPath, "cname": fCNAME, "ip": fIP, "cdn": fCDN,
	"cdn_type": fCDNType, "generator": fGenerator, "cpe": fCPE, "wp_plugin": fWPPlugin,
	"wp_theme": fWPTheme, "header": fHeader, "body": fBody, "favicon": fFavicon, "jarm": fJARM,
	"asn": fASN, "tls_name": fTLSName, "tls_flag": fTLSFlag, "body_domain": fBodyDomain,
	"extract": fExtract, "error": fError, "method": fMethod, "input": fInput,
	"content_length": fLength, "words": fWords, "lines": fLines,
}

var fieldLabels = func() map[field]string {
	m := map[field]string{}
	for n, f := range fieldNames {
		m[f] = n
	}
	return m
}()

// Fields lists the field names rules can use.
func Fields() []string {
	out := make([]string, 0, len(fieldNames))
	for n := range fieldNames {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

type anchor struct {
	field field
	lit   string
}

type matcher struct {
	fields   []field
	contains []string
	word     []string
	equals   []string
	prefix   []string
	suffix   []string
	regex    []*regexp.Regexp
	regexLit [][]string
	exists   *bool
	min, max *int
	status   [][2]int
	class    []string
	products []string
	versions versionRange
	tight    bool // report only the matching text, not its surroundings
}

type rule struct {
	meta   *model.RuleMeta
	class  string
	all    bool
	redact bool
	match  []matcher
	when   []matcher
	unless []matcher
}

// Engine matches compiled rules against records. It is safe for concurrent
// use as long as each goroutine has its own Scratch.
type Engine struct {
	rules        []rule // class rules first
	classRules   int
	always       []int32 // rules with no literal to filter on
	automata     [numTextFields]*automaton
	targets      [numTextFields][][]int32 // literal to rules
	Correlations []Correlation
	needs        map[string]int // rules per field
}

// Overrides adjusts rules without editing signature files.
type Overrides struct {
	Disable  []string          // ID globs
	Severity map[string]string // ID glob to severity
}

// Compile validates a set and builds an engine. Every problem is reported, not
// just the first.
func Compile(set *Set, ov Overrides) (*Engine, error) {
	e := &Engine{needs: map[string]int{}}
	var errs []error
	fail := func(file, id string, err error) {
		errs = append(errs, fmt.Errorf("%s: rule %q: %w", file, id, err))
	}
	for _, g := range ov.Disable {
		if _, err := path.Match(g, ""); err != nil {
			errs = append(errs, fmt.Errorf("bad rule pattern %q", g))
		}
	}
	severity := func(id, own string) string {
		// The longest matching pattern is the most specific one.
		best := ""
		for g, s := range ov.Severity {
			if ok, _ := path.Match(g, id); ok && (len(g) > len(best) || len(g) == len(best) && g < best) {
				best, own = g, s
			}
		}
		return own
	}
	var classify, detect []rule
	for i := range set.Rules {
		s := &set.Rules[i]
		if s.Disabled || MatchAny(ov.Disable, s.ID) {
			continue
		}
		r, err := compileRule(s, severity(s.ID, s.Severity))
		if err != nil {
			fail(s.file, s.ID, err)
			continue
		}
		if r.class != "" {
			classify = append(classify, r)
		} else {
			detect = append(detect, r)
		}
	}
	for i := range set.Correlations {
		s := &set.Correlations[i]
		if s.Disabled || MatchAny(ov.Disable, s.ID) {
			continue
		}
		c, err := compileCorrelation(s, severity(s.ID, s.Severity))
		if err != nil {
			fail(s.file, s.ID, err)
			continue
		}
		e.Correlations = append(e.Correlations, c)
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	e.rules = append(classify, detect...)
	e.classRules = len(classify)
	e.index()
	return e, nil
}

func compileRule(s *RuleSpec, severity string) (rule, error) {
	r := rule{class: s.Class, redact: s.Redact}
	if s.Class != "" {
		s.Category, severity = "classification", "info"
		if s.Name == "" {
			s.Name = s.Class
		}
	}
	var err error
	r.meta, err = metaOf(s.ID, s.Name, s.Category, severity, s.Confidence, s.Tags, s.References, s.Description, s.NextSteps)
	if err != nil {
		return r, err
	}
	switch s.Condition {
	case "", "any":
	case "all":
		r.all = true
	default:
		return r, fmt.Errorf("condition is %q, want any or all", s.Condition)
	}
	if len(s.Match) == 0 {
		return r, errors.New("match is empty")
	}
	for _, g := range []struct {
		name string
		in   []MatcherSpec
		out  *[]matcher
	}{{"match", s.Match, &r.match}, {"when", s.When, &r.when}, {"unless", s.Unless, &r.unless}} {
		for i := range g.in {
			m, err := compileMatcher(&g.in[i])
			if err != nil {
				return r, fmt.Errorf("%s[%d]: %w", g.name, i, err)
			}
			if s.Class != "" && len(m.class) > 0 {
				return r, fmt.Errorf("%s[%d]: a rule that sets the class cannot test it", g.name, i)
			}
			m.tight = s.Redact
			*g.out = append(*g.out, m)
		}
	}
	return r, nil
}

func lowerAll(in List) ([]string, error) {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			return nil, errors.New("empty match value")
		}
		out = append(out, strings.ToLower(s))
	}
	return out, nil
}

func compileMatcher(s *MatcherSpec) (matcher, error) {
	var m matcher
	var err error
	for _, n := range s.Field {
		f, ok := fieldNames[n]
		if !ok {
			return m, fmt.Errorf("unknown field %q (want one of %s)", n, strings.Join(Fields(), ", "))
		}
		m.fields = append(m.fields, f)
	}
	for _, p := range []struct {
		in  List
		out *[]string
	}{{s.Contains, &m.contains}, {s.Word, &m.word}, {s.Equals, &m.equals}, {s.Prefix, &m.prefix}, {s.Suffix, &m.suffix}, {s.Class, &m.class}} {
		if *p.out, err = lowerAll(p.in); err != nil {
			return m, err
		}
	}
	for _, x := range s.Regex {
		re, err := regexp.Compile("(?i)" + x)
		if err != nil {
			return m, err
		}
		if re.MatchString("") {
			return m, fmt.Errorf("regex %q matches empty text", x)
		}
		m.regex = append(m.regex, re)
		tree, err := syntax.Parse("(?i)"+x, syntax.Perl)
		if err != nil {
			return m, err
		}
		m.regexLit = append(m.regexLit, requiredLiterals(tree))
	}
	m.exists, m.min, m.max = s.Exists, s.Min, s.Max
	for _, v := range s.Status {
		rng, err := ParseStatus(v)
		if err != nil {
			return m, err
		}
		m.status = append(m.status, rng...)
	}
	if s.Version != nil {
		if len(s.Version.Product) == 0 {
			return m, errors.New("version needs a product")
		}
		if m.products, err = lowerAll(s.Version.Product); err != nil {
			return m, err
		}
		if m.versions, err = parseRange(s.Version.Range); err != nil {
			return m, err
		}
		if len(m.fields) == 0 {
			m.fields = []field{fTech, fServer}
		}
	}
	textOps := len(m.contains) + len(m.word) + len(m.equals) + len(m.prefix) + len(m.suffix) + len(m.regex)
	numeric := m.min != nil || m.max != nil
	needField := textOps > 0 || numeric || m.exists != nil
	switch {
	case needField && len(m.fields) == 0:
		return m, errors.New("field is missing")
	case !needField && m.versions == nil && len(m.status)+len(m.class) == 0:
		return m, errors.New("matcher tests nothing")
	}
	for _, f := range m.fields {
		if (f > numTextFields) != numeric {
			return m, fmt.Errorf("field %q works only with %s", fieldLabels[f],
				map[bool]string{true: "min and max", false: "text operators"}[f > numTextFields])
		}
	}
	return m, nil
}

// ParseStatus reads codes, ranges and classes such as "200,300-399,4xx".
func ParseStatus(s string) ([][2]int, error) {
	var out [][2]int
	for _, p := range strings.Split(s, ",") {
		p = strings.ToLower(strings.TrimSpace(p))
		if len(p) == 3 && strings.HasSuffix(p, "xx") && p[0] >= '1' && p[0] <= '9' {
			n := int(p[0]-'0') * 100
			out = append(out, [2]int{n, n + 99})
			continue
		}
		a, b, isRange := strings.Cut(p, "-")
		if !isRange {
			b = a
		}
		lo, err1 := strconv.Atoi(strings.TrimSpace(a))
		hi, err2 := strconv.Atoi(strings.TrimSpace(b))
		if err1 != nil || err2 != nil || lo > hi || lo < 0 || hi > 999 {
			return nil, fmt.Errorf("bad status %q (want forms like 200, 300-399 or 4xx)", p)
		}
		out = append(out, [2]int{lo, hi})
	}
	return out, nil
}

// StatusIn reports whether a code is in any of the ranges.
func StatusIn(ranges [][2]int, code int) bool {
	for _, r := range ranges {
		if code >= r[0] && code <= r[1] {
			return true
		}
	}
	return false
}

// anchors returns literals of which one must occur for the matcher to hold, or
// nil when there is no such guarantee.
func (m *matcher) anchors() []anchor {
	if m.exists != nil || m.min != nil || m.max != nil || len(m.status) > 0 || len(m.class) > 0 {
		return nil
	}
	var lits []string
	for _, l := range [][]string{m.contains, m.word, m.equals, m.prefix, m.suffix, m.products} {
		lits = append(lits, l...)
	}
	for _, l := range m.regexLit {
		if l == nil {
			return nil
		}
		lits = append(lits, l...)
	}
	var out []anchor
	for _, f := range m.fields {
		for _, l := range lits {
			out = append(out, anchor{f, l})
		}
	}
	return out
}

func (r *rule) anchors() []anchor {
	var best []anchor
	better := func(a []anchor) bool {
		if a == nil || best == nil {
			return a != nil
		}
		la, lb := 1<<30, 1<<30
		for _, x := range a {
			la = min(la, len(x.lit))
		}
		for _, x := range best {
			lb = min(lb, len(x.lit))
		}
		return la > lb
	}
	if r.all {
		for i := range r.match {
			if a := r.match[i].anchors(); better(a) {
				best = a
			}
		}
	} else {
		for i := range r.match {
			a := r.match[i].anchors()
			if a == nil {
				best = nil
				break
			}
			best = append(best, a...)
		}
	}
	if best != nil {
		return best
	}
	for i := range r.when {
		if a := r.when[i].anchors(); better(a) {
			best = a
		}
	}
	return best
}

func (e *Engine) index() {
	lits := [numTextFields][]string{}
	ids := [numTextFields]map[string]int{}
	for i := range e.rules {
		r := &e.rules[i]
		used := map[field]bool{}
		for _, g := range [][]matcher{r.match, r.when} {
			for j := range g {
				for _, f := range g[j].fields {
					used[f] = true
				}
			}
		}
		for f := range used {
			e.needs[fieldLabels[f]]++
		}
		as := r.anchors()
		if as == nil {
			e.always = append(e.always, int32(i))
			continue
		}
		for _, a := range as {
			if ids[a.field] == nil {
				ids[a.field] = map[string]int{}
			}
			id, ok := ids[a.field][a.lit]
			if !ok {
				id = len(lits[a.field])
				ids[a.field][a.lit] = id
				lits[a.field] = append(lits[a.field], a.lit)
				e.targets[a.field] = append(e.targets[a.field], nil)
			}
			t := e.targets[a.field]
			if n := len(t[id]); n == 0 || t[id][n-1] != int32(i) {
				t[id] = append(t[id], int32(i))
			}
		}
	}
	for f := range lits {
		if len(lits[f]) > 0 {
			e.automata[f] = newAutomaton(lits[f])
		}
	}
}

// Needs returns how many rules read each field.
func (e *Engine) Needs() map[string]int { return e.needs }

// Rules returns the metadata of every detection rule and correlation.
func (e *Engine) Rules() []*model.RuleMeta {
	var out []*model.RuleMeta
	for i := e.classRules; i < len(e.rules); i++ {
		out = append(out, e.rules[i].meta)
	}
	for i := range e.Correlations {
		out = append(out, e.Correlations[i].Meta)
	}
	return out
}

// Counts returns the number of detection, classification and correlation rules.
func (e *Engine) Counts() (detect, classify, correlate int) {
	return len(e.rules) - e.classRules, e.classRules, len(e.Correlations)
}

// Scratch holds per-goroutine working memory.
type Scratch struct {
	values [numTextFields][]string
	lower  [numTextFields][]string
	buf    [numTextFields][1]string
	nums   [3]int
	status int
	class  string
	mark   []uint32
	gen    uint32
	hits   []int32
}

// NewScratch returns working memory for the engine.
func (e *Engine) NewScratch() *Scratch { return &Scratch{mark: make([]uint32, len(e.rules))} }

func (s *Scratch) load(r *model.Record) {
	one := func(f field, v string) {
		if v == "" {
			s.values[f] = nil
			return
		}
		s.buf[f][0] = v
		s.values[f] = s.buf[f][:]
	}
	one(fURL, r.URL)
	one(fHost, r.Host)
	one(fSubdomain, r.Subdomain)
	one(fRoot, r.Root)
	one(fScheme, r.Scheme)
	one(fPort, r.Port)
	p := r.Path
	if r.Query != "" {
		p += "?" + r.Query
	}
	one(fPath, p)
	one(fTitle, r.Title)
	one(fServer, r.WebServer)
	one(fType, r.ContentType)
	one(fLocation, r.Location)
	one(fLocPath, urlPath(r.Location))
	one(fCDN, r.CDNName)
	one(fCDNType, r.CDNType)
	one(fGenerator, r.Generator)
	one(fBody, r.Body)
	one(fFavicon, r.Favicon)
	one(fJARM, r.JARM)
	one(fASN, r.ASN)
	one(fError, r.Error)
	one(fMethod, r.Method)
	one(fInput, r.Input)
	s.values[fTech] = r.Tech
	s.values[fCNAME] = r.CNAME
	s.values[fCPE] = r.CPE
	s.values[fWPPlugin] = r.WPPlugins
	s.values[fWPTheme] = r.WPThemes
	s.values[fHeader] = r.Headers
	s.values[fTLSName] = r.TLSNames
	s.values[fTLSFlag] = r.TLSFlags
	s.values[fBodyDomain] = r.BodyDomains
	s.values[fExtract] = r.Extracts
	s.values[fIP] = r.A
	if r.HostIP != "" && len(r.A) == 0 {
		one(fIP, r.HostIP)
	}
	for f := range s.values {
		s.lower[f] = s.lower[f][:0]
		for _, v := range s.values[f] {
			s.lower[f] = append(s.lower[f], strings.ToLower(v))
		}
	}
	s.nums = [3]int{r.ContentLength, r.Words, r.Lines}
	s.status = r.StatusCode
	s.class = model.ClassOfStatus(r.StatusCode, r.Failed)
}

// urlPath returns what follows the host in a URL, or a relative URL unchanged.
func urlPath(u string) string {
	rest := u
	if _, after, ok := strings.Cut(u, "://"); ok && !strings.ContainsAny(u[:len(u)-len(after)-3], "/?#") {
		rest = after
	} else if !strings.HasPrefix(u, "//") {
		return u
	} else {
		rest = u[2:]
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		return rest[i:]
	}
	return ""
}

// Analyze sets the record's response class and appends its findings to dst.
func (e *Engine) Analyze(r *model.Record, s *Scratch, dst []model.Finding) []model.Finding {
	s.load(r)
	s.gen++
	if s.gen == 0 {
		clear(s.mark)
		s.gen = 1
	}
	s.hits = append(s.hits[:0], e.always...)
	for f := range e.automata {
		a := e.automata[f]
		if a == nil {
			continue
		}
		targets := e.targets[f]
		for _, v := range s.lower[f] {
			a.scan(v, func(id int32) {
				for _, ri := range targets[id] {
					if s.mark[ri] != s.gen {
						s.mark[ri] = s.gen
						s.hits = append(s.hits, ri)
					}
				}
			})
		}
	}
	sortInt32(s.hits)
	classified := false
	for _, ri := range s.hits {
		rl := &e.rules[ri]
		if rl.class != "" {
			if !classified {
				if _, ok := rl.eval(s); ok {
					s.class, classified = rl.class, true
				}
			}
			continue
		}
		if f, ok := rl.eval(s); ok {
			f.Rule = rl.meta
			if rl.redact {
				f.Evidence = redactMark + f.Evidence
			}
			dst = append(dst, f)
		}
	}
	r.Class = s.class
	return dst
}

// redactMark flags evidence that reporters must mask unless told otherwise.
const redactMark = "\x00"

// SplitEvidence returns a finding's evidence and whether it is sensitive.
func SplitEvidence(s string) (string, bool) {
	t := strings.TrimPrefix(s, redactMark)
	return t, len(t) != len(s)
}

func sortInt32(v []int32) { // short and nearly sorted
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j] < v[j-1]; j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}

func (r *rule) eval(s *Scratch) (model.Finding, bool) {
	var ev model.Finding
	for i := range r.when {
		if _, ok := r.when[i].eval(s); !ok {
			return ev, false
		}
	}
	matched := false
	for i := range r.match {
		f, ok := r.match[i].eval(s)
		if ok && (!matched || ev.Field == "") {
			ev, matched = f, true
		}
		if ok && !r.all {
			break
		}
		if !ok && r.all {
			return ev, false
		}
	}
	if !matched {
		return ev, false
	}
	for i := range r.unless {
		if _, ok := r.unless[i].eval(s); ok {
			return ev, false
		}
	}
	return ev, true
}

func (m *matcher) eval(s *Scratch) (model.Finding, bool) {
	none := model.Finding{}
	if len(m.status) > 0 && StatusIn(m.status, s.status) {
		return model.Finding{Field: "status", Evidence: strconv.Itoa(s.status)}, true
	}
	for _, c := range m.class {
		if c == s.class {
			return none, true
		}
	}
	for _, f := range m.fields {
		if f > numTextFields {
			n := s.nums[f-fLength]
			if (m.min == nil || n >= *m.min) && (m.max == nil || n <= *m.max) {
				return model.Finding{Field: fieldLabels[f], Evidence: strconv.Itoa(n)}, true
			}
			continue
		}
		if m.exists != nil && (len(s.values[f]) > 0) == *m.exists {
			return none, true
		}
		for i, low := range s.lower[f] {
			if ev, ok := m.text(f, low, s.values[f][i]); ok {
				return model.Finding{Field: fieldLabels[f], Evidence: ev}, true
			}
		}
	}
	return none, false
}

const maxEvidence = 200

// excerpt returns the whole value when it is short, or the text around the
// match when it is long.
func excerpt(v string, at, n int) string {
	if len(v) <= maxEvidence {
		return v
	}
	if n > maxEvidence {
		n = maxEvidence
	}
	pad := (maxEvidence - n) / 2
	lo, hi := max(0, at-pad), min(len(v), at+n+pad)
	return strings.ToValidUTF8(v[lo:hi], "")
}

func (m *matcher) text(f field, low, orig string) (string, bool) {
	// Lower-casing can change the byte length of unusual text; positions are
	// then only good enough for the lower-cased copy.
	src := orig
	if len(low) != len(orig) {
		src = low
	}
	for _, w := range m.contains {
		if i := strings.Index(low, w); i >= 0 {
			return excerpt(src, i, len(w)), true
		}
	}
	for _, w := range m.word {
		if i := indexWord(low, w); i >= 0 {
			return excerpt(src, i, len(w)), true
		}
	}
	for _, w := range m.equals {
		if low == w {
			return excerpt(src, 0, len(w)), true
		}
	}
	for _, w := range m.prefix {
		if strings.HasPrefix(low, w) {
			return excerpt(src, 0, len(w)), true
		}
	}
	for _, w := range m.suffix {
		if strings.HasSuffix(low, w) {
			return excerpt(src, len(src)-len(w), len(w)), true
		}
	}
	for i, re := range m.regex {
		if m.regexLit[i] != nil && !containsAny(low, m.regexLit[i]) {
			continue
		}
		if loc := re.FindStringIndex(orig); loc != nil {
			if f == fBody || m.tight {
				return excerpt(orig[loc[0]:loc[1]], 0, loc[1]-loc[0]), true
			}
			return excerpt(orig, loc[0], loc[1]-loc[0]), true
		}
	}
	for _, p := range m.products {
		var text string
		if f == fTech {
			name, ver, _ := strings.Cut(low, ":")
			if name == p {
				text = ver
			}
		} else {
			text = versionAfter(low, p, '/')
		}
		if v, ok := parseVersion(text); ok && m.versions.contains(v) {
			return excerpt(orig, 0, 0), true
		}
	}
	return "", false
}

func containsAny(s string, lits []string) bool {
	for _, l := range lits {
		if strings.Contains(s, l) {
			return true
		}
	}
	return false
}

// indexWord finds w bounded by non-alphanumeric characters.
func indexWord(s, w string) int {
	for from := 0; ; {
		i := strings.Index(s[from:], w)
		if i < 0 {
			return -1
		}
		i += from
		end := i + len(w)
		if (i == 0 || !isWordByte(s[i-1])) && (end == len(s) || !isWordByte(s[end])) {
			return i
		}
		from = i + 1
	}
}

// MatchAny reports whether id matches any of the glob patterns.
func MatchAny(globs []string, id string) bool {
	for _, g := range globs {
		if ok, _ := path.Match(g, id); ok {
			return true
		}
	}
	return false
}
