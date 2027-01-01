// Package httpxray_test holds checks on the repository as a whole.
package httpxray_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// forbidden packages can open a connection or start another program. net/url
// and net/netip only parse text and are fine.
var forbidden = regexp.MustCompile(`^(net|net/(http|rpc|smtp|mail|textproto)(/.*)?|crypto/tls|os/exec|plugin|log/syslog|expvar|golang\.org/x/net(/.*)?|C)$`)

// TestNoNetworkCodeIsLinked proves the "100% passive" promise: the finished
// program contains no package that could send a request.
func TestNoNetworkCodeIsLinked(t *testing.T) {
	for _, goos := range []string{"linux", "windows", "darwin"} {
		cmd := exec.Command("go", "list", "-deps", "./cmd/httpxray")
		cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list: %v", err)
		}
		deps := strings.Fields(string(out))
		if len(deps) < 30 {
			t.Fatalf("only %d dependencies listed", len(deps))
		}
		for _, d := range deps {
			if forbidden.MatchString(d) {
				t.Errorf("%s: the binary links %s", goos, d)
			}
		}
	}
}

// TestNoRawSyscalls closes the remaining door: reaching sockets through
// syscall or unsafe from our own code.
func TestNoRawSyscalls(t *testing.T) {
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, im := range f.Imports {
			if n, _ := strconv.Unquote(im.Path.Value); n == "syscall" || n == "unsafe" || strings.HasPrefix(n, "golang.org/x/sys") || forbidden.MatchString(n) {
				t.Errorf("%s imports %s", p, n)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestNoRealDataCommitted keeps scan data of real targets out of the datasets.
func TestNoRealDataCommitted(t *testing.T) {
	host := regexp.MustCompile(`https?://([A-Za-z0-9.-]+)`)
	ok := regexp.MustCompile(`(^|\.)(example\.(com|net|org)|login\.microsoftonline\.com)$|^10\.20\.30\.40$`)
	files, _ := filepath.Glob(filepath.Join("testdata", "*"))
	if len(files) < 5 {
		t.Fatal("testdata is missing")
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range host.FindAllSubmatch(b, -1) {
			if !ok.Match(m[1]) {
				t.Errorf("%s names %s", f, m[1])
			}
		}
	}
}
