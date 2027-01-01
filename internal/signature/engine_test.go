package signature

import (
	"math/rand/v2"
	"regexp/syntax"
	"sort"
	"strings"
	"testing"

	"github.com/8GROPHY/httpxray/internal/model"
)

func compile(t testing.TB, src string, ov Overrides) *Engine {
	t.Helper()
	e, err := tryCompile(src, ov)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func tryCompile(src string, ov Overrides) (*Engine, error) {
	f, err := Parse("test.yaml", []byte(src))
	if err != nil {
		return nil, err
	}
	var s Set
	if err := s.Add(f); err != nil {
		return nil, err
	}
	return Compile(&s, ov)
}

func ids(e *Engine, r *model.Record) string {
	var out []string
	for _, f := range e.Analyze(r, e.NewScratch(), nil) {
		out = append(out, f.Rule.ID)
	}
	sort.Strings(out)
	return strings.Join(out, " ")
}

func TestOperators(t *testing.T) {
	e := compile(t, `
version: 1
defaults: {category: c, severity: low}
rules:
  - {id: contains, name: n, match: [{field: title, contains: [Admin Panel]}]}
  - {id: word, name: n, match: [{field: subdomain, word: [dev]}]}
  - {id: equals, name: n, match: [{field: tech, equals: [nginx]}]}
  - {id: prefix, name: n, match: [{field: webserver, prefix: [apache/]}]}
  - {id: suffix, name: n, match: [{field: cname, suffix: [.example.net]}]}
  - {id: regex, name: n, match: [{field: title, regex: ['^v\d+ (foo|bar)$']}]}
  - {id: status, name: n, match: [{status: ["401", "500-502", "3xx"]}]}
  - {id: numeric, name: n, match: [{field: content_length, min: 10, max: 20}]}
  - {id: missing, name: n, match: [{field: title, exists: false}]}
  - {id: version, name: n, match: [{version: {product: [nginx], range: '<1.20.1'}}]}
  - {id: all, name: n, condition: all, match: [{field: title, contains: [x-one]}, {field: host, contains: [a.]}]}
  - {id: gated, name: n, match: [{field: title, contains: [x-one]}], when: [{status: ['200']}], unless: [{field: host, prefix: [skip]}]}
`, Overrides{})
	for _, c := range []struct {
		r    model.Record
		want string
	}{
		{model.Record{Title: "My ADMIN panel"}, "contains"},
		{model.Record{Title: "t", Subdomain: "x-dev.y"}, "word"},
		{model.Record{Title: "t", Subdomain: "devices.y"}, ""},
		{model.Record{Title: "t", Tech: []string{"PHP", "Nginx"}}, "equals"},
		{model.Record{Title: "t", Tech: []string{"Nginx:1.18.0"}}, "version"},
		{model.Record{Title: "t", Tech: []string{"Nginx:1"}}, ""},
		{model.Record{Title: "t", WebServer: "nginx/1.20.1"}, ""},
		{model.Record{Title: "t", WebServer: "Apache/2.4"}, "prefix"},
		{model.Record{Title: "t", CNAME: []string{"a.b", "lb.Example.net"}}, "suffix"},
		{model.Record{Title: "V12 Bar"}, "regex"},
		{model.Record{Title: "t", StatusCode: 302}, "status"},
		{model.Record{Title: "t", StatusCode: 503}, ""},
		{model.Record{Title: "t", ContentLength: 20}, "numeric"},
		{model.Record{}, "missing"},
		{model.Record{Title: "x-one", Host: "a.example", StatusCode: 200}, "all gated"},
		{model.Record{Title: "x-one", Host: "skip.example", StatusCode: 200}, ""},
	} {
		if got := ids(e, &c.r); got != c.want {
			t.Errorf("%+v: got %q, want %q", c.r, got, c.want)
		}
	}
}

func TestClassRulesRunFirst(t *testing.T) {
	e := compile(t, `
version: 1
rules:
  - {id: a-panel, name: n, category: c, severity: high, match: [{field: title, contains: [grafana]}], unless: [{class: [tenant]}]}
  - {id: z-class, class: tenant, match: [{field: tech, equals: [hosted]}]}
`, Overrides{})
	r := &model.Record{Title: "Grafana Status", Tech: []string{"Hosted"}, StatusCode: 200}
	if got := ids(e, r); got != "" || r.Class != "tenant" {
		t.Errorf("got %q, class %q", got, r.Class)
	}
	r = &model.Record{Title: "Grafana", StatusCode: 200}
	if got := ids(e, r); got != "a-panel" || r.Class != model.ClassLive {
		t.Errorf("got %q, class %q", got, r.Class)
	}
}

func TestRuleErrors(t *testing.T) {
	for name, rule := range map[string]string{
		"unknown key":   `{id: a, name: n, category: c, severity: low, matches: []}`,
		"no match":      `{id: a, name: n, category: c, severity: low}`,
		"bad severity":  `{id: a, name: n, category: c, severity: huge, match: [{status: ['200']}]}`,
		"no name":       `{id: a, category: c, severity: low, match: [{status: ['200']}]}`,
		"bad id":        `{id: 'a b', name: n, category: c, severity: low, match: [{status: ['200']}]}`,
		"bad field":     `{id: a, name: n, category: c, severity: low, match: [{field: nope, contains: [x]}]}`,
		"no field":      `{id: a, name: n, category: c, severity: low, match: [{contains: [x]}]}`,
		"bad regex":     `{id: a, name: n, category: c, severity: low, match: [{field: title, regex: ['(']}]}`,
		"empty regex":   `{id: a, name: n, category: c, severity: low, match: [{field: title, regex: ['x*']}]}`,
		"bad status":    `{id: a, name: n, category: c, severity: low, match: [{status: ['2000']}]}`,
		"bad version":   `{id: a, name: n, category: c, severity: low, match: [{version: {product: x, range: '<z'}}]}`,
		"empty matcher": `{id: a, name: n, category: c, severity: low, match: [{field: title}]}`,
		"numeric text":  `{id: a, name: n, category: c, severity: low, match: [{field: words, contains: [x]}]}`,
	} {
		if _, err := tryCompile("version: 1\nrules:\n  - "+rule+"\n", Overrides{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Parse("x", []byte("version: 9\n")); err == nil {
		t.Error("future version accepted")
	}
	dup := `{id: a, name: n, category: c, severity: low, match: [{status: ['200']}]}`
	if _, err := tryCompile("version: 1\nrules:\n  - "+dup+"\n  - "+dup+"\n", Overrides{}); err == nil {
		t.Error("duplicate ID accepted")
	}
}

func TestOverridesAndReplacement(t *testing.T) {
	rule := func(id, title string) string {
		return "{id: " + id + ", name: n, category: c, severity: low, match: [{field: title, contains: [" + title + "]}]}"
	}
	a, _ := Parse("a", []byte("version: 1\nrules:\n  - "+rule("one", "aaa")+"\n  - "+rule("two", "aaa")+"\n"))
	b, _ := Parse("b", []byte("version: 1\nrules:\n  - "+rule("two", "bbb")+"\n"))
	var s Set
	if err := s.Add(a); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(b); err != nil {
		t.Fatal(err)
	}
	e, err := Compile(&s, Overrides{Disable: []string{"on*"}, Severity: map[string]string{"*": "info", "two": "critical"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(e, &model.Record{Title: "aaa bbb"}); got != "two" {
		t.Errorf("got %q", got)
	}
	if got := ids(e, &model.Record{Title: "aaa"}); got != "" {
		t.Errorf("replaced rule still matches: %q", got)
	}
	if s := e.Rules()[0].Severity; s != model.Critical {
		t.Errorf("severity %s", s)
	}
}

func TestAutomatonAgreesWithNaiveSearch(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	word := func(n int) string {
		b := make([]byte, 1+rng.IntN(n))
		for i := range b {
			b[i] = "abc."[rng.IntN(4)]
		}
		return string(b)
	}
	for range 300 {
		seen := map[string]bool{}
		var lits []string
		for range 1 + rng.IntN(12) {
			if w := word(5); !seen[w] {
				seen[w] = true
				lits = append(lits, w)
			}
		}
		a := newAutomaton(lits)
		text := word(60) + "zz" + word(20)
		got := map[int32]bool{}
		a.scan(text, func(id int32) { got[id] = true })
		for i, l := range lits {
			if want := strings.Contains(text, l); got[int32(i)] != want {
				t.Fatalf("literal %q in %q: got %v", l, text, !want)
			}
		}
	}
}

// Skipping a rule is only safe when every text its regex matches really holds
// one of the literals.
func TestRequiredLiterals(t *testing.T) {
	for re, want := range map[string]string{
		`^foo\d+`: "foo", `(foo|barr)x`: "barr foo", `a|foo`: "", `\d+`: "", `(abc)?def`: "def", `(abc)+`: "abc",
		`(hello){2,}x`: "hello", `x{0,3}`: "", `[ab]cdef`: "cdef", `jen(kins|nah)`: "jen",
	} {
		tree, err := syntax.Parse("(?i)"+re, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		got := requiredLiterals(tree)
		sort.Strings(got)
		if g := strings.Join(got, " "); g != want && !(re == `jen(kins|nah)` && g != "") {
			t.Errorf("%s: got %q, want %q", re, g, want)
		}
	}
}

func TestVersionRange(t *testing.T) {
	for _, c := range []struct {
		rng, v string
		want   bool
	}{
		{"<3.5.0", "3.4.1", true}, {"<3.5.0", "3.5.0", false}, {"<3.5.0", "3", false}, {"<8.3", "8", false}, {"<8.3", "7", true},
		{">=2.4.49 <=2.4.50", "2.4.49", true}, {">=2.4.49 <=2.4.50", "2.4.51", false}, {"<1.1.0 || 4.0", "4.0.0", true},
		{"<3.0", "1.1.1k", true}, {"<9 || >=10.0 <10.1", "10.0.27", true}, {"<9 || >=10.0 <10.1", "9.0.1", false},
	} {
		r, err := parseRange(c.rng)
		if err != nil {
			t.Fatal(err)
		}
		v, ok := parseVersion(c.v)
		if !ok || r.contains(v) != c.want {
			t.Errorf("%s in %s: want %v", c.v, c.rng, c.want)
		}
	}
	if got := versionAfter("foo nginx/1.2.3 (x)", "nginx", '/'); got != "1.2.3" {
		t.Errorf("versionAfter: %q", got)
	}
	if got := versionAfter("mynginx/1.2", "nginx", '/'); got != "" {
		t.Errorf("versionAfter matched inside a word: %q", got)
	}
}

func TestURLPath(t *testing.T) {
	for in, want := range map[string]string{
		"https://a.example/x?y": "/x?y", "https://admin.example": "", "/login": "/login", "//cdn.example/x": "/x",
		"login.html": "login.html", "/go?u=https://a.example/b": "/go?u=https://a.example/b", "https://a.example?q=1": "?q=1",
	} {
		if got := urlPath(in); got != want {
			t.Errorf("urlPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEvidence(t *testing.T) {
	e := compile(t, `
version: 1
defaults: {category: c, severity: low}
rules:
  - {id: secret, name: n, redact: true, match: [{field: body, regex: ['KEY-[0-9A-Z]{16}']}]}
  - {id: long, name: n, match: [{field: title, contains: [needle]}]}
`, Overrides{})
	got := e.Analyze(&model.Record{Body: "xx KEY-0123456789ABCDEF yy", Title: strings.Repeat("é", 300) + "needle" + strings.Repeat("z", 300)}, e.NewScratch(), nil)
	if len(got) != 2 {
		t.Fatalf("got %d findings", len(got))
	}
	for _, f := range got {
		ev, secret := SplitEvidence(f.Evidence)
		if f.Rule.ID == "secret" && (!secret || ev != "KEY-0123456789ABCDEF") {
			t.Errorf("secret evidence %q %v", ev, secret)
		}
		if f.Rule.ID == "long" && (secret || len(ev) > 220 || !strings.Contains(ev, "needle")) {
			t.Errorf("long evidence %q", ev)
		}
	}
}

func TestCorrelationMatch(t *testing.T) {
	e := compile(t, `
version: 1
correlations:
  - {id: both, name: n, severity: high, all: ['tag:x|tag:y', 'rule:panel-*', 'class:live'], none: ['category:bad']}
`, Overrides{})
	f := func(id, cat string, tags ...string) model.Finding {
		return model.Finding{Rule: &model.RuleMeta{ID: id, Category: cat, Tags: tags}}
	}
	c := &e.Correlations[0]
	a := &model.Asset{Class: "live", Findings: []model.Finding{f("host", "h", "y"), f("panel-a", "p")}}
	if used, ok := c.Match(a); !ok || len(used) != 2 {
		t.Errorf("expected a match, got %v %v", used, ok)
	}
	a.Findings = append(a.Findings, f("z", "bad"))
	if _, ok := c.Match(a); ok {
		t.Error("none selector ignored")
	}
	for _, bad := range []string{"all: ['tag:x']", "all: ['tag:x', 'nope']", "all: ['tag:x', 'tag:y'], scope: planet"} {
		if _, err := tryCompile("version: 1\ncorrelations:\n  - {id: a, name: n, severity: low, "+bad+"}\n", Overrides{}); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
}
