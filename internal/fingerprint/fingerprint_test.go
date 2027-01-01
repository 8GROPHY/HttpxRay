package fingerprint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/8GROPHY/httpxray/fingerprints"
	"github.com/8GROPHY/httpxray/internal/model"
	"github.com/8GROPHY/httpxray/internal/signature"
	"github.com/8GROPHY/httpxray/signatures"
)

func sigs(t testing.TB) *signature.Set {
	t.Helper()
	var s signature.Set
	if err := s.LoadFS(signatures.FS); err != nil {
		t.Fatal(err)
	}
	return &s
}

func builtin(t testing.TB, paths ...string) *Catalogue {
	t.Helper()
	c, err := Load(fingerprints.FS, paths, sigs(t))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// show runs the modules and prints the result as "Name:version?".
func show(t testing.TB, c *Catalogue, r *model.Record, modules ...string) string {
	t.Helper()
	d, err := c.NewDetector(modules)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, x := range d.Detect(r, nil) {
		s := x.Tech.Name
		if x.Version != "" {
			s += ":" + x.Version
		}
		if x.Confidence == model.Tentative {
			s += "?"
		}
		out = append(out, s)
	}
	return strings.Join(out, ", ")
}

func TestServerHeaders(t *testing.T) {
	c := builtin(t)
	for header, want := range map[string]string{
		"nginx":        "Nginx",
		"nginx/1.18.0": "Nginx:1.18.0",
		"Apache/2.4.37 (Red Hat Enterprise Linux) OpenSSL/1.1.1k mod_wsgi/4.6": "Red Hat, Apache HTTP Server:2.4.37, OpenSSL:1.1.1k, mod_wsgi:4.6",
		"Apache/2.4.58 (Win64) PHP/8.2.1":                                      "Windows Server, Apache HTTP Server:2.4.58, PHP:8.2.1",
		"Jetty(10.0.18)":                                                       "Jetty:10.0.18",
		"Microsoft-IIS/10.0":                                                   "IIS:10.0",
		"awselb/2.0":                                                           "Amazon ELB:2.0",
		"Google Frontend":                                                      "Google Cloud Load Balancing",
		"Apache-Coyote/1.1":                                                    "Apache Tomcat",
		"SecureTransport 5.5-20250101 - Linux":                                 "Axway SecureTransport:5.5-20250101, Linux",
		"Posit Connect v2025.01.0":                                             "Posit Connect:2025.01.0",
		"Caddy istio-envoy":                                                    "Caddy, Envoy",
		"nginx + Phusion Passenger":                                            "Nginx",
		"BunnyCDN-XX1-100":                                                     "Bunny",
		"Acme Gateway/3.1":                                                     "Acme Gateway:3.1",
		"none":                                                                 "",
		"*":                                                                    "",
		"(((":                                                                  "",
		"/":                                                                    "",
		"\x1b[31mnginx\x1b[0m":                                                 "Nginx",
	} {
		if got := show(t, c, &model.Record{WebServer: header}, "server"); got != want {
			t.Errorf("%q: got %q, want %q", header, got, want)
		}
	}
}

func TestTechNames(t *testing.T) {
	c := builtin(t)
	for name, want := range map[string]string{
		"Nginx:1.18.0":               "Nginx:1.18.0",
		"SonarQubes":                 "SonarQube",
		"All in One SEO:pro 4.6.3":   "All in One SEO:4.6.3",
		"Acquia Cloud Platform:next": "Acquia Cloud Platform",
		"Something: Else":            "Something: Else",
		"Model:X":                    "Model:X",
	} {
		if got := show(t, c, &model.Record{Tech: []string{name}}, "tech"); got != want {
			t.Errorf("%q: got %q, want %q", name, got, want)
		}
	}
	d, _ := c.NewDetector(nil)
	for name, want := range map[string]string{"Foo.js": "javascript-libraries", "Foo for WordPress": "cms-extensions", "Whatever": Unclassified} {
		if got := d.Detect(&model.Record{Tech: []string{name}}, nil)[0].Tech; got.Category != want || got.Known {
			t.Errorf("%s: %+v, want category %s", name, got, want)
		}
	}
}

func TestModulesAgreeOnOneDetection(t *testing.T) {
	c := builtin(t)
	r := &model.Record{
		Tech: []string{"Nginx", "PHP"}, WebServer: "nginx/1.25.3", CDNName: "cloudflare",
		Headers: []string{"x-powered-by: PHP/8.3.1", "x-jenkins: 2.440.1", "set-cookie: JSESSIONID=1"},
		CNAME:   []string{"d1.cloudfront.net", "shop.azurewebsites.net"}, WPPlugins: []string{"my-plugin"},
		CPE: []string{"cpe:2.3:a:apache:tomcat:*:*", "cpe:2.3:a:php:php:*:*", "broken"}, StatusCode: 200,
	}
	want := "Nginx:1.25.3, PHP:8.3.1, Azure App Service, Java, Jenkins:2.440.1, Cloudflare, my-plugin, Apache Tomcat?"
	if got := show(t, c, r); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if got := show(t, c, r, "cpe"); got != "Apache Tomcat?, PHP?" {
		t.Errorf("only cpe: %s", got)
	}
	if _, err := c.NewDetector([]string{"nope"}); err == nil {
		t.Error("unknown module accepted")
	}
}

// A hosted status page called "Swagger UI" does not run it.
func TestTenantPagesAreNotProducts(t *testing.T) {
	c := builtin(t)
	r := &model.Record{Title: "Swagger UI", StatusCode: 200}
	if got := show(t, c, r); got != "Swagger UI" {
		t.Fatalf("plain page: %q", got)
	}
	r.Tech = []string{"Atlassian Statuspage"}
	r.CNAME = []string{"x.stspg-customer.com"}
	r.Class = "kept"
	if got := show(t, c, r); strings.Contains(got, "Swagger") {
		t.Errorf("tenant page: %q", got)
	}
	if r.Class != "kept" {
		t.Errorf("the detector changed the class to %q", r.Class)
	}
}

func TestBuiltinCatalogue(t *testing.T) {
	c := builtin(t)
	known := map[string]bool{}
	for _, r := range sigs(t).Rules {
		known[r.ID] = true
	}
	for _, id := range c.RuleIDs() {
		if !known[id] {
			t.Errorf("the catalogue refers to signature %q, which does not exist", id)
		}
	}
	for _, x := range c.Techs() {
		if c.Descriptions[x.Category] == "" {
			t.Errorf("category %s has no description", x.Category)
		}
	}
	if techs, rules, ports := c.Counts(); techs < 900 || rules < 100 || ports < 80 {
		t.Errorf("only %d technologies, %d matchers, %d ports", techs, rules, ports)
	}
	if p, ok := c.Port("9200"); !ok || !p.Important || p.Service != "Elasticsearch" {
		t.Errorf("port 9200: %+v", p)
	}
}

func TestCustomFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(text string) string {
		p := filepath.Join(dir, "x.yaml")
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	c := builtin(t, write(`
version: 1
category: in-house
description: Ours
names: [Nginx]
technologies:
  - {name: Acme, version: 'acme/([\d.]+)', match: [{field: webserver, prefix: [acme]}]}
ports:
  "8123": {service: Acme admin, important: true}
`))
	d, _ := c.NewDetector(nil)
	got := d.Detect(&model.Record{WebServer: "acme/7.1", Tech: []string{"nginx"}}, nil)
	if len(got) != 2 || got[0].Tech.Category != "in-house" || got[1].Tech.Name != "Acme" || got[1].Version != "7.1" {
		t.Errorf("%+v", got)
	}
	if p, _ := c.Port("8123"); p.Service != "Acme admin" {
		t.Errorf("port: %+v", p)
	}
	for text, want := range map[string]string{
		"version: 2\n": "version is 2",
		"version: 1\ncategory: ../x\nnames: [A]\n":                                                  "category",
		"version: 1\ncategory: a\nnmaes: [A]\n":                                                     "nmaes",
		"version: 1\ncategory: a\ntechnologies: [{name: A}]\n":                                      "needs match or rules",
		"version: 1\ncategory: a\ntechnologies: [{name: A, version: 'x', rules: [b]}]\n":            "one group",
		"version: 1\ncategory: a\ntechnologies: [{name: A, match: [{field: nope, equals: [b]}]}]\n": "unknown field",
		"version: 1\nports: {\"99999\": {service: x}}\n":                                            "not a port",
	} {
		if _, err := Load(nil, []string{write(text)}, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", text, err, want)
		}
	}
}

func FuzzServerHeader(f *testing.F) {
	c := builtin(f)
	d, err := c.NewDetector(nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Add("Apache/2.4.37 (Red Hat) OpenSSL/1.1.1k")
	f.Add("a(1)(b/2 c")
	f.Fuzz(func(t *testing.T, s string) {
		for _, x := range d.Detect(&model.Record{WebServer: s, Tech: []string{s}}, nil) {
			if x.Tech.Name == "" || strings.ContainsAny(x.Tech.Name+x.Version, "\x1b\n\r") {
				t.Errorf("%q gives %q %q", s, x.Tech.Name, x.Version)
			}
		}
	})
}
