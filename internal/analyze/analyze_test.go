package analyze

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/8GROPHY/httpxray/fingerprints"
	"github.com/8GROPHY/httpxray/internal/fingerprint"
	"github.com/8GROPHY/httpxray/internal/model"
	"github.com/8GROPHY/httpxray/internal/signature"
	"github.com/8GROPHY/httpxray/signatures"
)

func options(t testing.TB) Options {
	t.Helper()
	var s signature.Set
	if err := s.LoadFS(signatures.FS); err != nil {
		t.Fatal(err)
	}
	e, err := signature.Compile(&s, signature.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	return Options{Engine: e, Outliers: true, Origins: true}
}

func file(name string) Source { return Source{Name: filepath.Join("..", "..", "testdata", name)} }

func text(lines ...string) Source {
	return Source{Name: "mem", Open: strings.NewReader(strings.Join(lines, "\n"))}
}

func run(t testing.TB, o Options, src ...Source) *Result {
	t.Helper()
	r, err := Run(context.Background(), o, src)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func rulesOf(r *Result, host string) map[string]bool {
	m := map[string]bool{}
	for _, a := range r.Assets {
		if a.Host == host {
			for _, f := range a.Findings {
				m[f.Rule.ID] = true
			}
		}
	}
	return m
}

func TestSampleFindings(t *testing.T) {
	r := run(t, options(t), file("sample.jsonl"))
	if r.Summary.Records != 110 || r.Summary.Assets != 110 || r.Summary.Domains != 3 || r.Summary.Malformed != 0 {
		t.Fatalf("summary: %+v", r.Summary)
	}
	for host, want := range map[string]string{
		"jenkins.dev.example.com":         "panel-jenkins host-nonprod corr-nonprod-panel",
		"gitlab.example.com":              "panel-gitlab auth-login-page",
		"prometheus.internal.example.com": "panel-prometheus host-internal corr-monitoring-open",
		"vpn.example.com":                 "vpn-globalprotect",
		"mail.example.com":                "auth-exchange",
		"sso.example.com":                 "auth-oidc auth-oauth-implicit auth-idp-hosted",
		"api.example.com":                 "api-json-denied api-gateway",
		"api-staging.example.com":         "api-docs exp-spring-actuator corr-nonprod-api-docs corr-nonprod-exposure",
		"graphql.example.com":             "api-graphql",
		"files.example.com":               "exp-directory-listing vuln-apache-2449",
		"old.example.com":                 "eol-php eol-apache-22 vuln-jquery-xss corr-legacy-eol",
		"test.example.com":                "exp-phpinfo eol-php",
		"qa.example.com":                  "default-web-server corr-forgotten",
		"uat.example.com":                 "default-scaffold",
		"docs.example.com":                "takeover-github-pages",
		"promo.example.com":               "takeover-s3",
		"events.example.com":              "takeover-heroku",
		"assets.example.com":              "storage-bucket-listing",
		"partner.example.com":             "panel-generic-admin eol-angularjs",
		"signup.corp.example.com":         "auth-registration corr-open-registration-internal",
		"db.example.com":                  "panel-phpmyadmin corr-outdated-panel",
		"notebook.example.com":            "panel-jupyter",
		"metadata.example.com":            "exp-metadata-ip",
		"legacy-portal.example.com":       "exp-private-redirect",
		"app.example.com":                 "secret-google-api exp-cors-wildcard",
		"reset.example.com":               "exp-token-in-url",
		"expired.example.com":             "exp-tls-mismatch",
		"blog.example.com":                "tech-wordpress tech-wp-risky-plugin",
		"claimed.example.net":             "exp-takeover-marker",
		"setup.example.net":               "default-installer",
		"origin-www.example.com":          "analysis-origin-exposed host-origin vuln-nginx-resolver",
		"plc.example.net":                 "analysis-outlier panel-generic-admin",
	} {
		got := rulesOf(r, host)
		for _, id := range strings.Fields(want) {
			if !got[id] {
				t.Errorf("%s: missing %s, have %v", host, id, got)
			}
		}
	}
	for host, not := range map[string]string{
		"status.example.com":     "panel-grafana",
		"admin.example.com":      "panel-generic-admin",
		"sso.example.com":        "exp-token-in-url",
		"www.example.com":        "analysis-origin-exposed",
		"store-1.example.net":    "analysis-outlier",
		"promo.example.com":      "takeover-s3-candidate",
		"files.example.com":      "eol-apache-22",
		"blog.example.com":       "eol-wordpress",
		"gitlab.example.com":     "host-auth",
		"expired.example.com":    "vuln-jquery-xss",
		"origin-www.example.com": "analysis-outlier",
	} {
		if rulesOf(r, host)[not] {
			t.Errorf("%s: unexpected %s", host, not)
		}
	}
	if c := r.Clusters[0]; c.Count != 60 || c.Domain != "example.net" || c.Class != "placeholder" {
		t.Errorf("largest cluster: %+v", c)
	}
}

func snapshot(r *Result) string {
	var b bytes.Buffer
	fmt.Fprintf(&b, "%+v\n", r.Summary)
	for _, a := range r.Assets {
		fmt.Fprintf(&b, "%d %s %s", a.Score, a.URL, a.Class)
		for _, f := range a.Findings {
			fmt.Fprintf(&b, " %s=%q", f.Rule.ID, f.Evidence)
		}
		b.WriteByte('\n')
	}
	for _, g := range r.Groups {
		fmt.Fprintf(&b, "%s %s %d\n", g.Rule.ID, g.Domain, len(g.Hits))
	}
	fmt.Fprintf(&b, "%+v\n", r.Clusters)
	return b.String()
}

func TestDeterministic(t *testing.T) {
	o := options(t)
	o.Workers = 1
	want := snapshot(run(t, o, file("sample.jsonl"), file("sample.csv")))
	for _, w := range []int{2, 8} {
		o.Workers = w
		if got := snapshot(run(t, o, file("sample.jsonl"), file("sample.csv"))); got != want {
			t.Fatalf("results differ with %d workers", w)
		}
	}
}

func TestDuplicatesKeepTheRichestRecord(t *testing.T) {
	o := options(t)
	full := snapshot(run(t, o, file("sample.jsonl")))
	for name, order := range map[string][]string{
		"rich first": {"sample.jsonl", "sample.txt", "urls.txt"},
		"rich last":  {"urls.txt", "sample.txt", "sample.csv", "sample.jsonl"},
	} {
		var src []Source
		for _, n := range order {
			src = append(src, file(n))
		}
		r := run(t, o, src...)
		if r.Summary.Assets != 110 || r.Summary.Duplicates != r.Summary.Records-110 {
			t.Errorf("%s: %d assets, %d duplicates of %d records", name, r.Summary.Assets, r.Summary.Duplicates, r.Summary.Records)
		}
		r.Summary.Records, r.Summary.Duplicates = 110, 0
		if got := snapshot(r); got != full {
			t.Errorf("%s: merging poorer files changed the result", name)
		}
	}
}

func TestURLListOnly(t *testing.T) {
	r := run(t, options(t), text("dev.example.com", "https://dev.example.com", "admin.example.com"))
	if r.Summary.Assets != 2 || r.Summary.Duplicates != 1 || !rulesOf(r, "dev.example.com")["host-nonprod"] || len(r.Summary.Hints) != 1 {
		t.Errorf("%+v", r.Summary)
	}
}

func TestScope(t *testing.T) {
	o := options(t)
	o.Scope = Scope{Domains: []string{"example.com"}, ExcludeDomains: []string{"*.internal.example.com", "gitlab.example.com"},
		ExcludeStatus: [][2]int{{404, 404}}, ExcludeClasses: []string{"waf-challenge"}}
	r := run(t, o, file("sample.jsonl"))
	for _, a := range r.Assets {
		if a.Root != "example.com" || strings.Contains(a.Host, "internal") || a.Host == "gitlab.example.com" || a.StatusCode == 404 || a.Class == "waf-challenge" {
			t.Errorf("out of scope: %s %d %s", a.URL, a.StatusCode, a.Class)
		}
	}
	if r.Summary.OutOfScope+r.Summary.Assets != 110 || len(r.Assets) == 0 {
		t.Errorf("%+v", r.Summary)
	}
	if domainMatch([]string{"example.com"}, "notexample.com") {
		t.Error("suffix matched across a label")
	}
}

func TestFilterAndSuppress(t *testing.T) {
	o := options(t)
	o.Filter = Filter{MinSeverity: model.High, MinConfidence: model.Firm, ExcludeCategories: []string{"takeover"}, ExcludeTags: []string{"vpn"}, ExcludeRules: []string{"corr-*"}}
	o.Suppress = []Suppression{{Rule: "panel-*", Host: "dev.example.com"}}
	r := run(t, o, file("sample.jsonl"))
	if len(r.Groups) == 0 {
		t.Fatal("everything was filtered")
	}
	for _, g := range r.Groups {
		m := g.Rule
		if m.Severity < model.High || m.Confidence < model.Firm || m.Category == "takeover" || m.HasTag("vpn") || strings.HasPrefix(m.ID, "corr-") || m.ID == "panel-jenkins" {
			t.Errorf("kept %s", m.ID)
		}
	}
	o = options(t)
	o.Filter.MinScore = 60
	for _, a := range run(t, o, file("sample.jsonl")).Assets {
		if a.Score < 60 {
			t.Errorf("%s has score %d", a.URL, a.Score)
		}
	}
}

func TestScore(t *testing.T) {
	f := func(sev model.Severity, cat string) model.Finding {
		return model.Finding{Rule: &model.RuleMeta{Severity: sev, Confidence: model.Certain, Category: cat}}
	}
	mk := func(class string, fs ...model.Finding) *model.Asset { return &model.Asset{Class: class, Findings: fs} }
	high := score(mk("live", f(model.High, "a")), false)
	if s := score(mk("live", f(model.High, "a"), f(model.Low, "b")), false); s <= high {
		t.Error("another finding did not raise the score")
	}
	if s := score(mk("waf-challenge", f(model.High, "a")), false); s >= high {
		t.Error("a blocked page scores as high as a live one")
	}
	if s := score(mk("live", f(model.High, "a")), true); s >= high {
		t.Error("mass duplicates are not lowered")
	}
	var many []model.Finding
	for i := range 20 {
		many = append(many, f(model.Info, fmt.Sprint(i)))
	}
	if s := score(mk("live", many...), false); s >= high {
		t.Errorf("20 info findings score %d, one high %d", s, high)
	}
	if s := score(mk("live", f(model.Critical, "a"), f(model.Critical, "b"), f(model.Critical, "c")), false); s > 100 {
		t.Errorf("score %d", s)
	}
}

func TestErrorsAndCancel(t *testing.T) {
	o := options(t)
	if _, err := Run(context.Background(), o, []Source{{Name: "does-not-exist"}}); err == nil {
		t.Error("missing file accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(ctx, o, []Source{file("sample.jsonl")}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled run returned %v", err)
	}
	r := run(t, o, file("legacy.jsonl"))
	if r.Summary.Malformed != 3 || r.Summary.Assets != 2 || len(r.Summary.FirstMalformed) != 3 {
		t.Errorf("%+v", r.Summary)
	}
}

func TestSuppressionMatching(t *testing.T) {
	l := []Suppression{{Rule: "a-*", Host: "x.example"}, {Host: "y.example"}}
	got := []bool{suppressed(l, "a-1", "q.x.example"), suppressed(l, "b", "x.example"), suppressed(l, "b", "y.example")}
	if !reflect.DeepEqual(got, []bool{true, false, true}) {
		t.Errorf("%v", got)
	}
}

// BenchmarkRun measures the whole pipeline on synthetic records.
func BenchmarkRun(b *testing.B) {
	var buf bytes.Buffer
	names := []string{"www", "api", "dev-app", "admin", "static", "mail", "vpn", "shop"}
	for i := range 50000 {
		n := names[i%len(names)]
		fmt.Fprintf(&buf, `{"timestamp":"2026-11-03T09:00:00Z","port":"443","url":"https://%s-%d.example%d.com","input":"%s-%d.example%d.com","title":"Page %d","scheme":"https","webserver":"nginx/1.24.0","content_type":"text/html","method":"GET","host":"%s-%d.example%d.com","host_ip":"192.0.2.1","path":"/","time":"52ms","a":["192.0.2.1"],"tech":["Nginx:1.24.0","HSTS","PHP:8.1.2"],"words":%d,"lines":10,"status_code":%d,"content_length":5118,"failed":false}`+"\n",
			n, i, i%50, n, i, i%50, i%300, n, i, i%50, i%900, []int{200, 301, 403, 404}[i%4])
	}
	o := options(b)
	b.SetBytes(int64(buf.Len()))
	b.ReportAllocs()
	for b.Loop() {
		run(b, o, Source{Name: "bench", Open: bytes.NewReader(buf.Bytes())})
	}
}

func TestInventory(t *testing.T) {
	plain := options(t)
	o := plain
	var s signature.Set
	if err := s.LoadFS(signatures.FS); err != nil {
		t.Fatal(err)
	}
	var err error
	if o.Catalogue, err = fingerprint.Load(fingerprints.FS, nil, &s); err != nil {
		t.Fatal(err)
	}
	dump := func(r *Result) string {
		var b strings.Builder
		for _, a := range r.Inventory.Assets {
			fmt.Fprintf(&b, "%s %s %s", a.URL, a.Port, a.Class)
			for _, d := range a.Tech {
				fmt.Fprintf(&b, " %s/%s:%s", d.Tech.Category, d.Tech.Name, d.Version)
			}
			b.WriteByte('\n')
		}
		for _, u := range r.Inventory.Techs {
			fmt.Fprintln(&b, u.Tech.Name, u.Confirmed, u.Unconfirmed, u.Hosts, u.Domains, u.Versions)
		}
		return b.String()
	}
	src := []Source{file("sample.txt"), file("urls.txt"), file("sample.jsonl")}
	o.Workers = 1
	one := run(t, o, src...)
	o.Workers = 8
	if many := run(t, o, src...); dump(one) != dump(many) {
		t.Error("the inventory depends on the number of workers")
	}
	if len(one.Inventory.Assets) != one.Summary.Assets {
		t.Errorf("%d assets in the inventory, %d in the summary", len(one.Inventory.Assets), one.Summary.Assets)
	}
	// Fingerprinting must not change the findings.
	without := run(t, plain, src...)
	if without.Inventory != nil {
		t.Error("inventory without a catalogue")
	}
	if !reflect.DeepEqual(without.Summary, one.Summary) || len(without.Groups) != len(one.Groups) {
		t.Errorf("findings differ:\n%+v\n%+v", without.Summary, one.Summary)
	}
	// Signatures that identify a product feed the inventory.
	got := dump(run(t, o, file("sample.jsonl")))
	for _, want := range []string{"remote-access/Palo Alto GlobalProtect", "devops-monitoring/Jenkins:2.440.1", "application-servers/Jetty:10.0.18", "9090/graph 9090 live"} {
		if !strings.Contains(got, want) {
			t.Errorf("the inventory lacks %q", want)
		}
	}
}

func TestTargets(t *testing.T) {
	o := options(t)
	o.Targets = true
	r := run(t, o, file("sample.jsonl"), file("sample.txt"))
	assets, statuses, live := 0, 0, 0
	for i, x := range r.Targets {
		assets, live = assets+x.Assets, live+x.Live
		for _, n := range x.Status {
			statuses += n
		}
		if x.Hosts < 1 || x.Hosts > x.Assets || (i > 0 && x.Assets > r.Targets[i-1].Assets) {
			t.Errorf("target %+v", x)
		}
	}
	if len(r.Targets) != r.Summary.Domains || assets != r.Summary.Assets || statuses != assets || live != r.Summary.ByClass["live"] {
		t.Errorf("%d targets with %d assets, %d statuses, %d live; summary %+v", len(r.Targets), assets, statuses, live, r.Summary)
	}
}
