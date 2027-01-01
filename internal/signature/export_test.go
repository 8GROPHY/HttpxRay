package signature

import (
	"bufio"
	"os"
	"path/filepath"
	"testing"

	"github.com/8GROPHY/httpxray/internal/input"
	"github.com/8GROPHY/httpxray/internal/model"
)

// CheckPrefilter compares an engine with a copy that evaluates every rule.
func CheckPrefilter(t *testing.T, e *Engine) {
	slow := &Engine{rules: e.rules, classRules: e.classRules}
	for i := range e.rules {
		slow.always = append(slow.always, int32(i))
	}
	f, err := os.Open(filepath.Join("..", "..", "testdata", "sample.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s1, s2 := e.NewScratch(), slow.NewScratch()
	n := 0
	rd := input.Reader{}
	_, err = rd.Read("sample", bufio.NewReader(f), func(b *input.Batch) bool {
		b.Decode(func(r *model.Record, err error) {
			a, b := e.Analyze(r, s1, nil), slow.Analyze(r, s2, nil)
			if len(a) != len(b) {
				t.Errorf("%s: %d findings with the filter, %d without", r.URL, len(a), len(b))
				return
			}
			for i := range a {
				if a[i] != b[i] {
					t.Errorf("%s: finding %d differs: %v, %v", r.URL, i, a[i], b[i])
				}
			}
			n += len(a)
		})
		return true
	})
	if err != nil || n < 50 {
		t.Fatalf("compared %d findings, error %v", n, err)
	}
}
