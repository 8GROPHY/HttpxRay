package signature

import (
	"fmt"
	"strconv"
	"strings"
)

// version is a dotted version number. Suffixes such as "2k" or "3-beta" keep
// only their leading digits.
type version []int

func parseVersion(s string) (version, bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	var v version
	for _, p := range strings.Split(s, ".") {
		n := 0
		for n < len(p) && p[n] >= '0' && p[n] <= '9' {
			n++
		}
		if n == 0 || n > 9 {
			break
		}
		x, _ := strconv.Atoi(p[:n])
		v = append(v, x)
		if n < len(p) {
			break
		}
	}
	return v, len(v) > 0
}

// compare orders v against a bound. ok is false when v is too coarse to tell:
// "8" says nothing about "8.3".
func (v version) compare(bound version) (c int, ok bool) {
	for i, b := range bound {
		if i >= len(v) {
			for _, rest := range bound[i:] {
				if rest != 0 {
					return 0, false
				}
			}
			return 0, true
		}
		if v[i] != b {
			if v[i] < b {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

type versionBound struct {
	op string
	v  version
}

// versionRange is a list of alternatives, each a list of bounds that all hold.
type versionRange [][]versionBound

func parseRange(s string) (versionRange, error) {
	var out versionRange
	for _, alt := range strings.Split(s, "||") {
		var bounds []versionBound
		for _, f := range strings.Fields(alt) {
			op := "="
			for _, o := range []string{"<=", ">=", "<", ">", "="} {
				if strings.HasPrefix(f, o) {
					op, f = o, f[len(o):]
					break
				}
			}
			v, ok := parseVersion(f)
			if !ok {
				return nil, fmt.Errorf("bad version range %q", s)
			}
			bounds = append(bounds, versionBound{op, v})
		}
		if len(bounds) == 0 {
			return nil, fmt.Errorf("empty version range %q", s)
		}
		out = append(out, bounds)
	}
	return out, nil
}

func (r versionRange) contains(v version) bool {
next:
	for _, bounds := range r {
		for _, b := range bounds {
			c, ok := v.compare(b.v)
			if !ok {
				continue next
			}
			switch b.op {
			case "<":
				ok = c < 0
			case "<=":
				ok = c <= 0
			case ">":
				ok = c > 0
			case ">=":
				ok = c >= 0
			default:
				ok = c == 0
			}
			if !ok {
				continue next
			}
		}
		return true
	}
	return false
}

// versionAfter finds "<product><sep><version>" in lower-cased text and returns
// the version text.
func versionAfter(s, product string, sep byte) string {
	for from := 0; ; {
		i := strings.Index(s[from:], product)
		if i < 0 {
			return ""
		}
		i += from
		end := i + len(product)
		from = end
		if (i > 0 && isWordByte(s[i-1])) || end+1 >= len(s) || s[end] != sep {
			continue
		}
		j := end + 1
		for j < len(s) && (s[j] == '.' || isWordByte(s[j])) {
			j++
		}
		return s[end+1 : j]
	}
}

func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80
}
