package input

import (
	"net/netip"
	"strings"

	"github.com/8GROPHY/httpxray/internal/model"
	"github.com/8GROPHY/httpxray/internal/publicsuffix"
)

// finish fills in everything that can be derived from a record's URL. It
// reports false when the record does not name a usable host.
func finish(r *model.Record) bool {
	raw := strings.TrimSpace(r.URL)
	if raw == "" {
		raw = strings.TrimSpace(r.Input)
	}
	if raw == "" && r.Host != "" {
		raw = r.Host
		if r.Port != "" && !strings.Contains(raw, ":") {
			raw += ":" + r.Port
		}
	}
	scheme, rest, ok := strings.Cut(raw, "://")
	if !ok {
		scheme, rest = r.Scheme, raw
		if scheme == "" {
			switch {
			case r.Port == "80", strings.HasSuffix(strings.SplitN(rest, "/", 2)[0], ":80"):
				scheme = "http"
			default:
				scheme = "https"
			}
		}
	}
	scheme = strings.ToLower(scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}

	authority, tail := rest, ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		authority, tail = rest[:i], rest[i:]
	}
	if i := strings.LastIndexByte(authority, '@'); i >= 0 {
		authority = authority[i+1:] // never keep credentials
	}
	host, port := splitPort(authority)
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !validHost(host) {
		return false
	}
	if port == "" {
		port = r.Port
	}
	if port == "" {
		port = defaultPort(scheme)
	}
	if i := strings.IndexByte(tail, '#'); i >= 0 {
		tail = tail[:i]
	}
	path, query, _ := strings.Cut(tail, "?")
	if path == "" {
		path = "/"
	}

	r.Scheme, r.Host, r.Port, r.Query = scheme, host, port, query
	// httpx reports the requested path separately; prefer the URL's own.
	if path != "/" || r.Path == "" {
		r.Path = path
	}

	var b strings.Builder
	b.Grow(len(raw) + 1)
	b.WriteString(scheme)
	b.WriteString("://")
	if strings.IndexByte(host, ':') >= 0 {
		b.WriteByte('[')
		b.WriteString(host)
		b.WriteByte(']')
	} else {
		b.WriteString(host)
	}
	if port != defaultPort(scheme) {
		b.WriteByte(':')
		b.WriteString(port)
	}
	b.WriteString(path)
	if query != "" {
		b.WriteByte('?')
		b.WriteString(query)
	}
	r.URL = b.String()

	r.Root, r.Subdomain = splitRoot(host)
	return true
}

func defaultPort(scheme string) string {
	if scheme == "http" {
		return "80"
	}
	return "443"
}

func splitPort(a string) (host, port string) {
	if strings.HasPrefix(a, "[") {
		if i := strings.IndexByte(a, ']'); i > 0 {
			return a[1:i], strings.TrimPrefix(a[i+1:], ":")
		}
		return a, ""
	}
	if strings.Count(a, ":") == 1 {
		h, p, _ := strings.Cut(a, ":")
		return h, p
	}
	return a, ""
}

func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	if strings.IndexByte(h, ':') >= 0 {
		_, err := netip.ParseAddr(h)
		return err == nil
	}
	dot := false
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c == '.':
			dot = true
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '*', c >= 0x80:
		default:
			return false
		}
	}
	return dot || h == "localhost"
}

func splitRoot(host string) (root, sub string) {
	if c := host[len(host)-1]; (c >= '0' && c <= '9') || strings.IndexByte(host, ':') >= 0 {
		if _, err := netip.ParseAddr(host); err == nil {
			return host, ""
		}
	}
	root, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return host, ""
	}
	return root, strings.TrimSuffix(strings.TrimSuffix(host, root), ".")
}
