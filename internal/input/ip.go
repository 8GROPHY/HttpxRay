package input

import (
	"net/netip"
	"strings"
)

func isIP(s string) bool {
	_, err := netip.ParseAddr(s)
	return err == nil
}

func isIPList(s string) bool {
	if s == "" || (s[0] != ':' && (s[0] < '0' || s[0] > '9') && !strings.Contains(s, ":")) {
		return false
	}
	for _, p := range strings.Split(s, ",") {
		if !isIP(strings.TrimSpace(p)) {
			return false
		}
	}
	return true
}
