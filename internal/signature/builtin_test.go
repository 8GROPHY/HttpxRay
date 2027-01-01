package signature_test

import (
	"testing"

	"github.com/8GROPHY/httpxray/internal/model"
	"github.com/8GROPHY/httpxray/internal/signature"
	"github.com/8GROPHY/httpxray/signatures"
)

func builtin(t testing.TB) *signature.Engine {
	t.Helper()
	var s signature.Set
	if err := s.LoadFS(signatures.FS); err != nil {
		t.Fatal(err)
	}
	e, err := signature.Compile(&s, signature.Overrides{})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestBuiltinPacksCompile(t *testing.T) {
	d, c, k := builtin(t).Counts()
	if d < 150 || c < 5 || k < 8 {
		t.Fatalf("got %d detection, %d classification, %d correlation rules", d, c, k)
	}
	t.Logf("%d detection, %d classification, %d correlation rules", d, c, k)
}

// The literal filter must never change results: compare it with evaluating
// every rule, over every sample record and its mutations.
func TestPrefilterIsTransparent(t *testing.T) { signature.CheckPrefilter(t, builtin(t)) }

func BenchmarkAnalyze(b *testing.B) {
	e := builtin(b)
	s := e.NewScratch()
	r := &model.Record{URL: "https://api.dev.example.com/", Host: "api.dev.example.com", Root: "example.com", Subdomain: "api.dev",
		Scheme: "https", Port: "443", Path: "/", Title: "403 Forbidden", WebServer: "nginx/1.24.0", ContentType: "text/html",
		Tech: []string{"Nginx:1.24.0", "HSTS"}, HostIP: "192.0.2.1", StatusCode: 403}
	var dst []model.Finding
	b.ReportAllocs()
	for b.Loop() {
		dst = e.Analyze(r, s, dst[:0])
	}
}
