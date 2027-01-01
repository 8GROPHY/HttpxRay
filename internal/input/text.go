package input

import (
	_ "embed"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/8GROPHY/httpxray/internal/model"
	"github.com/8GROPHY/httpxray/internal/textutil"
)

//go:embed technames.txt
var techNamesFile string

var techNames = sync.OnceValue(func() map[string]bool {
	m := map[string]bool{}
	for _, l := range strings.Split(techNamesFile, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			m[l] = true
		}
	}
	return m
})

var (
	reStatus   = regexp.MustCompile(`^[1-9]\d\d(,[1-9]\d\d)*$`)
	reNumber   = regexp.MustCompile(`^\d+$`)
	reMethod   = regexp.MustCompile(`^(GET|POST|HEAD|PUT|DELETE|PATCH|OPTIONS|TRACE|CONNECT)$`)
	reMIME     = regexp.MustCompile(`^(text|application|image|audio|video|font|multipart|message|model|binary)/[\w.+*-]+$`)
	reDuration = regexp.MustCompile(`^\d+(\.\d+)?(ns|µs|us|ms|s|m\d.*s)$`)
	reServer   = regexp.MustCompile(`(?i)^(nginx|apache|cloudflare|openresty|litespeed|caddy|envoy|istio-envoy|gws|akamaighost|amazons3|cloudfront|varnish|kestrel|gunicorn|uvicorn|tengine|bigip|heroku|vercel|netlify|cowboy|lighttpd)$|^[\w.-]+/\d[\w.]*( .*)?$`)
	reVersion  = regexp.MustCompile(`^.+:v?\d[\w.]*$`)
	reJARM     = regexp.MustCompile(`^[0-9a-f]{62}$`)
)

// TextFields are the field names accepted for an explicit text layout.
var TextFields = []string{"status", "location", "method", "length", "type", "title", "server",
	"ip", "cname", "cdn", "time", "tech", "favicon", "jarm", "lines", "words", "skip"}

// ParseTextLayout validates a comma-separated list of text field names.
func ParseTextLayout(s string) ([]string, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	var out []string
	for _, f := range strings.Split(s, ",") {
		f = strings.ToLower(strings.TrimSpace(f))
		ok := false
		for _, k := range TextFields {
			ok = ok || k == f
		}
		if !ok {
			return nil, fmt.Errorf("unknown text field %q (want %s)", f, strings.Join(TextFields, ", "))
		}
		out = append(out, f)
	}
	return out, nil
}

// decodeText parses one line of httpx's plain output, such as
//
//	https://example.com [200] [Title] [Nginx,PHP:8.3]
//
// The text format does not label its fields and leaves empty ones out, so
// without an explicit layout each bracket is recognised by its shape and its
// position in httpx's fixed output order. A bare URL or hostname is valid too.
func decodeText(line string, layout []string) (*model.Record, error) {
	line = strings.TrimSpace(textutil.StripANSI(line))
	target, rest, _ := strings.Cut(line, " ")
	r := &model.Record{URL: target, Quality: qualityText}
	rest = strings.TrimSpace(rest)
	if rest == "" {
		r.Quality = qualityURL
	} else if rest[0] != '[' || rest[len(rest)-1] != ']' {
		return nil, errNotRecord
	}
	if !finish(r) {
		return nil, errNotRecord
	}
	if rest == "" {
		return r, nil
	}
	tokens := strings.Split(rest[1:len(rest)-1], "] [")
	for i := range tokens {
		tokens[i] = strings.TrimSpace(tokens[i])
	}
	if layout != nil {
		applyLayout(r, tokens, layout)
	} else {
		guessFields(r, tokens)
	}
	return r, nil
}

func applyLayout(r *model.Record, tokens, layout []string) {
	// Extra brackets can only come from a title that contains "] [".
	if extra := len(tokens) - len(layout); extra > 0 {
		for i, f := range layout {
			if f == "title" {
				joined := strings.Join(tokens[i:i+extra+1], "] [")
				tokens = append(append(append([]string{}, tokens[:i]...), joined), tokens[i+extra+1:]...)
				break
			}
		}
	}
	// Fewer brackets mean httpx left out an empty title or tech list.
	skipTitle := false
	if missing := len(layout) - len(tokens); missing > 0 {
		last := tokens[len(tokens)-1]
		skipTitle = missing > 1 || (layout[len(layout)-1] == "tech" && looksLikeTech(last))
	}
	i := 0
	for _, f := range layout {
		if i >= len(tokens) {
			return
		}
		if f == "title" && skipTitle {
			continue
		}
		setField(r, f, tokens[i])
		i++
	}
}

func setField(r *model.Record, field, v string) {
	switch field {
	case "status":
		setStatus(r, v)
	case "location":
		r.Location = v
	case "method":
		r.Method = v
	case "length":
		r.ContentLength, _ = strconv.Atoi(v)
	case "type":
		r.ContentType = v
	case "title":
		r.Title = v
	case "server":
		r.WebServer = v
	case "ip":
		r.HostIP = strings.Split(v, ",")[0]
	case "cname":
		r.CNAME = toList(v)
	case "cdn":
		r.CDNName = v
	case "tech":
		r.Tech = toList(v)
	case "favicon":
		r.Favicon = v
	case "jarm":
		r.JARM = v
	case "lines":
		r.Lines, _ = strconv.Atoi(v)
	case "words":
		r.Words, _ = strconv.Atoi(v)
	}
}

func setStatus(r *model.Record, v string) {
	for _, s := range strings.Split(v, ",") {
		if n, err := strconv.Atoi(s); err == nil {
			r.ChainStatus = append(r.ChainStatus, n)
		}
	}
	if n := len(r.ChainStatus); n > 0 {
		r.StatusCode = r.ChainStatus[n-1]
		if n == 1 {
			r.ChainStatus = nil
		}
	}
}

// guessFields assigns unlabelled brackets. httpx's order is: status, location,
// method, length, type, title, server, flags, ip, cname, cdn, time, tech, ...
func guessFields(r *model.Record, tokens []string) {
	var loose []string
	for i, t := range tokens {
		switch {
		case t == "":
		case i == 0 && reStatus.MatchString(t):
			setStatus(r, t)
		case i == 1 && r.StatusCode != 0 && (strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") || strings.HasPrefix(t, "/")):
			r.Location = t
		case reMethod.MatchString(t):
			r.Method = t
		case reMIME.MatchString(t):
			r.ContentType = t
		case reNumber.MatchString(t) && t != tokens[0] && len(loose) == 0 && r.ContentLength == 0 && i+1 < len(tokens):
			r.ContentLength, _ = strconv.Atoi(t)
		case reDuration.MatchString(t), reJARM.MatchString(t),
			t == "websocket", t == "http2", t == "vhost", t == "pipeline":
		case isIPList(t):
			r.HostIP = strings.Split(t, ",")[0]
		default:
			loose = append(loose, t)
		}
	}
	// An unknown value after the title can only be a technology httpx knows and
	// we do not, or a server header.
	if n := len(loose); n > 0 && (looksLikeTech(loose[n-1]) || (n > 1 && !reServer.MatchString(loose[n-1]))) {
		r.Tech = toList(loose[n-1])
		loose = loose[:n-1]
	}
	if n := len(loose); n > 0 && reServer.MatchString(loose[n-1]) && (n > 1 || r.Tech != nil) {
		r.WebServer = loose[n-1]
		loose = loose[:n-1]
	}
	r.Title = strings.Join(loose, "] [")
}

func looksLikeTech(t string) bool {
	parts := strings.Split(t, ",")
	known := 0
	for _, p := range parts {
		p = strings.TrimSpace(p)
		name, _, versioned := strings.Cut(p, ":")
		if techNames()[name] || (versioned && reVersion.MatchString(p) && len(parts) > 1) {
			known++
		}
	}
	return known*2 >= len(parts)
}
