package input

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"strings"
)

// ReadScope reads a programme's scope: one domain, host glob or address per
// line. "!" in front excludes, and "#" starts a comment.
func ReadScope(path string) (include, exclude []string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	br, err := normalise(f)
	if err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	sc := bufio.NewScanner(br)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(line, '#'); i == 0 || (i > 0 && (line[i-1] == ' ' || line[i-1] == '\t')) {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		to := &include
		if line[0] == '!' {
			to, line = &exclude, strings.TrimSpace(line[1:])
		}
		host, err := scopeHost(line)
		if err != nil {
			return nil, nil, fmt.Errorf("%s:%d: %w", path, n, err)
		}
		*to = append(*to, host)
	}
	if err := sc.Err(); err != nil {
		return nil, nil, fmt.Errorf("%s: %w", path, err)
	}
	// An empty list would put everything in scope.
	if len(include)+len(exclude) == 0 {
		return nil, nil, fmt.Errorf("%s names no domain", path)
	}
	return include, exclude, nil
}

// scopeHost takes the host out of an entry. What a host cannot express is an
// error, because dropping it would silently widen or narrow the scope.
func scopeHost(s string) (string, error) {
	if _, err := netip.ParsePrefix(s); err == nil {
		return "", fmt.Errorf("%q is a network; list hosts or domains", s)
	}
	host := s
	if _, rest, ok := strings.Cut(s, "://"); ok {
		host = rest
	}
	host = strings.TrimSuffix(host, "/")
	if strings.ContainsAny(host, "/?") {
		return "", fmt.Errorf("%q has a path; scope works on whole hosts", s)
	}
	host, _ = splitPort(host)
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if !validHost(host) {
		return "", fmt.Errorf("%q is not a domain, host or host pattern", s)
	}
	return host, nil
}
