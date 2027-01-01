package input

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/8GROPHY/httpxray/internal/model"
)

func readAll(t testing.TB, rd *Reader, name string, data []byte) (recs []*model.Record, bad int, st Stats) {
	t.Helper()
	st, err := rd.Read(name, bytes.NewReader(data), func(b *Batch) bool {
		b.Decode(func(r *model.Record, err error) {
			if err != nil {
				bad++
				return
			}
			recs = append(recs, r)
		})
		return true
	})
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return recs, bad, st
}

func sample(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFormatsAgree(t *testing.T) {
	want, bad, st := readAll(t, &Reader{}, "jsonl", sample(t, "sample.jsonl"))
	if len(want) != 110 || bad != 0 || st.Format != JSONL {
		t.Fatalf("got %d records, %d bad, format %s", len(want), bad, st.Format)
	}
	csvRecs, bad, st := readAll(t, &Reader{}, "csv", sample(t, "sample.csv"))
	if len(csvRecs) != len(want) || bad != 0 || st.Format != CSV {
		t.Fatalf("csv: got %d records, %d bad, format %s", len(csvRecs), bad, st.Format)
	}
	txt, bad, st := readAll(t, &Reader{}, "txt", sample(t, "sample.txt"))
	if len(txt) != len(want) || bad != 0 || st.Format != Text {
		t.Fatalf("txt: got %d records, %d bad, format %s", len(txt), bad, st.Format)
	}
	for i, w := range want {
		c, x := csvRecs[i], txt[i]
		if c.URL != w.URL || c.Title != w.Title || c.StatusCode != w.StatusCode || !reflect.DeepEqual(c.Tech, w.Tech) ||
			!reflect.DeepEqual(c.CNAME, w.CNAME) || c.WebServer != w.WebServer || !reflect.DeepEqual(c.WPPlugins, w.WPPlugins) || !reflect.DeepEqual(c.CPE, w.CPE) {
			t.Errorf("csv record %d differs:\n%+v\n%+v", i, c, w)
		}
		if x.URL != w.URL || x.Title != w.Title || x.StatusCode != w.StatusCode || !reflect.DeepEqual(x.Tech, w.Tech) {
			t.Errorf("txt record %d differs: %q %q %v, want %q %q %v", i, x.URL, x.Title, x.Tech, w.URL, w.Title, w.Tech)
		}
	}
	arr, _, st := readAll(t, &Reader{}, "json", sample(t, "sample.json"))
	if len(arr) != 12 || st.Format != JSON || arr[2].Title != want[2].Title {
		t.Fatalf("json: %d records, format %s", len(arr), st.Format)
	}
}

func TestLegacyAndMalformed(t *testing.T) {
	recs, bad, _ := readAll(t, &Reader{}, "legacy", sample(t, "legacy.jsonl"))
	if len(recs) != 2 || bad != 3 {
		t.Fatalf("got %d records, %d bad", len(recs), bad)
	}
	r := recs[0]
	if r.StatusCode != 200 || r.ContentLength != 5120 || r.Port != "8443" || r.HostIP != "192.0.2.77" ||
		r.Host != "old-format.example.com" || len(r.Tech) != 1 || r.CNAME[0] != "lb.example.net" {
		t.Fatalf("legacy record: %+v", r)
	}
}

func TestEncodings(t *testing.T) {
	plain := "https://a.example.com [200] [Café 🦊] [Nginx]\r\n\r\nhttps://b.example.com [404]"
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(plain))
	zw.Close()
	le, be := []byte{0xff, 0xfe}, []byte{0xfe, 0xff}
	for _, u := range utf16.Encode([]rune(plain)) {
		le = append(le, byte(u), byte(u>>8))
		be = append(be, byte(u>>8), byte(u))
	}
	for name, data := range map[string][]byte{"plain": []byte(plain), "bom": append([]byte{0xef, 0xbb, 0xbf}, plain...),
		"gzip": gz.Bytes(), "utf16le": le, "utf16be": be} {
		recs, bad, _ := readAll(t, &Reader{}, name, data)
		if len(recs) != 2 || bad != 0 || recs[0].Title != "Café 🦊" || recs[1].StatusCode != 404 {
			t.Errorf("%s: %d records, %d bad", name, len(recs), bad)
		}
	}
}

func TestDetect(t *testing.T) {
	for in, want := range map[string]Format{
		`{"url":"https://a.example"}` + "\n": JSONL, "{\n  \"url\": 1": JSON, `[{"url":1}]`: JSON,
		"url,title,status_code\n": CSV, "timestamp,port,url,input\n": CSV, "https://a.example [200]\n": Text, "": Text, "a.example\n": Text,
	} {
		if got := Detect([]byte(in)); got != want {
			t.Errorf("Detect(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestLongLine(t *testing.T) {
	body := strings.Repeat("x", 3<<20)
	data := `{"url":"https://a.example.com","body":"` + body + `"}` + "\n" + `{"url":"https://b.example.com"}` + "\n"
	recs, bad, _ := readAll(t, &Reader{}, "long", []byte(data))
	if len(recs) != 2 || bad != 0 || len(recs[0].Body) != len(body) {
		t.Fatalf("got %d records, %d bad", len(recs), bad)
	}
}

func TestText(t *testing.T) {
	for _, c := range []struct {
		line   string
		layout string
		want   model.Record
	}{
		{line: "https://a.example.com", want: model.Record{}},
		{line: "https://a.example.com [301,200] [Home] [Nginx:1.2,PHP]", want: model.Record{StatusCode: 200, Title: "Home", Tech: []string{"Nginx:1.2", "PHP"}}},
		{line: "https://a.example.com [200] [Nginx]", want: model.Record{StatusCode: 200, Tech: []string{"Nginx"}}},
		{line: "https://a.example.com [200] [IIS Windows Server]", want: model.Record{StatusCode: 200, Title: "IIS Windows Server"}},
		{line: "https://a.example.com [404] [404] [HSTS]", want: model.Record{StatusCode: 404, Title: "404", Tech: []string{"HSTS"}}},
		{line: "https://a.example.com [200] [[WATCH] Film] [HSTS]", want: model.Record{StatusCode: 200, Title: "[WATCH] Film", Tech: []string{"HSTS"}}},
		{line: "https://a.example.com [200] [A] [B] [HSTS]", want: model.Record{StatusCode: 200, Title: "A] [B", Tech: []string{"HSTS"}}},
		{line: "https://a.example.com [\x1b[32m200\x1b[0m] [\x1b[35m/login\x1b[0m] [\x1b[35m1234\x1b[0m] [text/html] [\x1b[36mHi\x1b[0m] [nginx/1.2] [192.0.2.1] [Nginx:1.2]",
			want: model.Record{StatusCode: 200, Location: "/login", ContentLength: 1234, ContentType: "text/html", Title: "Hi", WebServer: "nginx/1.2", HostIP: "192.0.2.1", Tech: []string{"Nginx:1.2"}}},
		{line: "https://a.example.com [200] [nginx] [Secret Tool]", layout: "status,title,tech", want: model.Record{StatusCode: 200, Title: "nginx", Tech: []string{"Secret Tool"}}},
		{line: "https://a.example.com [200] [A] [B] [X]", layout: "status,title,tech", want: model.Record{StatusCode: 200, Title: "A] [B", Tech: []string{"X"}}},
		{line: "https://a.example.com [200] [HSTS]", layout: "status,title,tech", want: model.Record{StatusCode: 200, Tech: []string{"HSTS"}}},
	} {
		layout, err := ParseTextLayout(c.layout)
		if err != nil {
			t.Fatal(err)
		}
		r, err := decodeText(c.line, layout)
		if err != nil {
			t.Errorf("%q: %v", c.line, err)
			continue
		}
		got := model.Record{StatusCode: r.StatusCode, Title: r.Title, Tech: r.Tech, Location: r.Location, ContentLength: r.ContentLength,
			ContentType: r.ContentType, WebServer: r.WebServer, HostIP: r.HostIP}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q:\n got %+v\nwant %+v", c.line, got, c.want)
		}
	}
	for _, bad := range []string{"just some words", "https://a.example.com [200", "ftp://a.example.com", "<html>"} {
		if r, err := decodeText(bad, nil); err == nil {
			t.Errorf("%q was accepted as %q", bad, r.URL)
		}
	}
	if _, err := ParseTextLayout("status,nope"); err == nil {
		t.Error("bad layout accepted")
	}
}

func TestURLNormalisation(t *testing.T) {
	for in, want := range map[string][4]string{
		"HTTPS://WWW.Example.CO.UK:443":     {"https://www.example.co.uk/", "example.co.uk", "www", "443"},
		"http://a.b.example.com:8080/x?y":   {"http://a.b.example.com:8080/x?y", "example.com", "a.b", "8080"},
		"https://user:pw@example.com/#f":    {"https://example.com/", "example.com", "", "443"},
		"https://[2001:db8::1]:8443/a":      {"https://[2001:db8::1]:8443/a", "2001:db8::1", "", "8443"},
		"http://192.0.2.7":                  {"http://192.0.2.7/", "192.0.2.7", "", "80"},
		"project.github.io":                 {"https://project.github.io/", "project.github.io", "", "443"},
		"example.com:80":                    {"http://example.com/", "example.com", "", "80"},
		"https://a.example.com/q?u=http://": {"https://a.example.com/q?u=http://", "example.com", "a", "443"},
	} {
		r := &model.Record{URL: in}
		if !finish(r) {
			t.Errorf("%q rejected", in)
			continue
		}
		if got := [4]string{r.URL, r.Root, r.Subdomain, r.Port}; got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func FuzzDecoders(f *testing.F) {
	f.Add(`{"url":"https://a.example.com","status_code":"200","tech":"a,b","header":{"x":["1",2]},"tls":{"subject_an":"x"}}`)
	f.Add("https://a.example.com [200] [x] [y]")
	f.Add("https://[::1 [\x1b[")
	f.Fuzz(func(t *testing.T, s string) {
		for _, dec := range []func() (*model.Record, error){
			func() (*model.Record, error) { return decodeJSON([]byte(s)) },
			func() (*model.Record, error) { return decodeText(s, nil) },
			func() (*model.Record, error) { return decodeText(s, []string{"status", "title", "tech"}) },
			func() (*model.Record, error) { return decodeCSVRow([]string{"url", "title"}, strings.Split(s, ",")) },
		} {
			if r, err := dec(); err == nil && (r.Host == "" || r.Root == "") {
				t.Fatalf("accepted record without a host: %+v", r)
			}
		}
	})
}

func BenchmarkDecodeJSON(b *testing.B) {
	line := bytes.SplitN(sample(b, "sample.jsonl"), []byte("\n"), 2)[0]
	b.SetBytes(int64(len(line)))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := decodeJSON(line); err != nil {
			b.Fatal(err)
		}
	}
}
