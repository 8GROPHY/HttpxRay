package analyze

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/8GROPHY/httpxray/internal/signature"
)

func baseline(t *testing.T, o Options, src ...Source) Options {
	t.Helper()
	b, err := NewBaseline(context.Background(), o, src)
	if err != nil {
		t.Fatal(err)
	}
	o.Baseline = b
	return o
}

func rec(url string, status int, title string) string {
	return fmt.Sprintf(`{"url":%q,"status_code":%d,"title":%q,"words":50}`, url, status, title)
}

func TestBaseline(t *testing.T) {
	before := []string{
		rec("https://same.example.com", 200, "Order 17 on same.example.com"),
		rec("https://status.example.com", 403, "Forbidden"),
		rec("https://title.example.com", 200, "Coming soon"),
		rec("https://limited.example.com", 429, "Slow down"),
		rec("https://gone.example.com", 200, "Bye"),
		`{"url":"https://dead.example.com","failed":true,"error":"timeout"}`,
		rec("https://port.example.com", 200, "Shop"),
		rec("https://key.example.com", 200, "Old page"),
	}
	now := []string{
		rec("https://same.example.com", 200, "Order 99 on same.example.com"),
		rec("https://status.example.com", 200, "Sign in [Jenkins]"),
		rec("https://title.example.com", 200, "Grafana"),
		rec("https://limited.example.com", 200, "Shop"),
		rec("https://dead.example.com", 200, "Alive"),
		rec("https://port.example.com", 200, "Shop"),
		rec("https://port.example.com:8443", 200, "Shop"),
		rec("https://dev.new.example.com", 200, "Hello"),
		rec("https://key.example.com", 200, "Old page"),
	}
	o := baseline(t, options(t), text(before...))
	r := run(t, o, text(now...))
	got := map[string]string{}
	for _, a := range r.Changes {
		got[a.URL] = a.Change + "|" + a.Was
	}
	want := map[string]string{
		"https://status.example.com/":    "changed|[403] Forbidden",
		"https://title.example.com/":     "changed|[200] Coming soon",
		"https://dead.example.com/":      "changed|no response",
		"https://port.example.com:8443/": "new-url|",
		"https://dev.new.example.com/":   "new-host|",
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("changes:\n%v\nwant\n%v", got, want)
	}
	c := r.Summary.Changes
	if c.NewHosts != 1 || c.NewURLs != 1 || c.Changed != 3 || c.Gone != 1 || c.BaselineAssets != len(before) {
		t.Errorf("counts: %+v", c)
	}

	// Against itself a scan has no news, whatever the filters were.
	o.OnlyNew = true
	o.Filter.MinSeverity = 1
	o = baseline(t, o, text(now...))
	if r := run(t, o, text(now...)); len(r.Changes) != 0 || r.Summary.Findings != 0 || r.Summary.Changes.Gone != 0 {
		t.Errorf("same scan: %d changes, %d findings, %+v", len(r.Changes), r.Summary.Findings, r.Summary.Changes)
	}
}

func TestBaselineOnlyNew(t *testing.T) {
	o := baseline(t, options(t), text(rec("https://dev.example.com", 200, "Hello")))
	o.OnlyNew = true
	got := rulesOf(run(t, o, text(rec("https://dev.example.com", 200, "Dashboard [Jenkins]"))), "dev.example.com")
	if !got["panel-jenkins"] || got["host-nonprod"] {
		t.Errorf("findings: %v", got)
	}
}

// Leaving answers out of scope must not make them gone or new.
func TestBaselineScope(t *testing.T) {
	o := options(t)
	var err error
	lines := []string{rec("https://a.example.com", 200, "A"), rec("https://b.example.com", 403, "B"), rec("https://c.example.org", 200, "C")}
	r, err := signature.ParseStatus("200")
	if err != nil {
		t.Fatal(err)
	}
	o.Scope.Status, o.Scope.Domains = r, []string{"example.com"}
	o = baseline(t, o, text(lines...))
	if c := run(t, o, text(lines...)).Summary.Changes; c.Gone != 0 || c.NewHosts != 0 || c.BaselineAssets != 2 {
		t.Errorf("%+v", c)
	}
}

// A list of names as the baseline says which hosts are new, and nothing else.
func TestBaselineHostList(t *testing.T) {
	o := baseline(t, options(t), text("a.example.com", "b.example.com"))
	r := run(t, o, text(rec("http://a.example.com", 200, "A"), rec("https://b.example.com", 200, "B"), rec("https://c.example.com", 200, "C")))
	if len(r.Changes) != 1 || r.Changes[0].Host != "c.example.com" || r.Summary.Changes.Gone != 0 {
		t.Errorf("%+v %+v", r.Changes, r.Summary.Changes)
	}
}

func TestBaselineMasksOldSecrets(t *testing.T) {
	key := "AKIA" + "QWERTYUIOPASDFGH"
	o := baseline(t, options(t), text(fmt.Sprintf(`{"url":"https://a.example.com","status_code":200,"title":"k %s","body":"aws %s"}`, key, key)))
	r := run(t, o, text(rec("https://a.example.com", 404, "Nothing")))
	if len(r.Changes) != 1 || strings.Contains(r.Changes[0].Was, key) {
		t.Errorf("%+v", r.Changes)
	}
}
