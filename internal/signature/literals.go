package signature

import (
	"regexp/syntax"
	"strings"
)

const (
	minLiteral  = 2  // shorter literals filter too little to be worth it
	maxLiterals = 64 // per regex
)

// requiredLiterals returns lower-case strings of which at least one occurs in
// the lower-cased form of any text the regex matches, or nil when the regex
// has no such set.
func requiredLiterals(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		s := strings.ToLower(string(re.Rune))
		if len(s) < minLiteral {
			return nil
		}
		return []string{s}
	case syntax.OpCapture, syntax.OpPlus:
		return requiredLiterals(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return requiredLiterals(re.Sub[0])
		}
	case syntax.OpConcat:
		var best []string
		for _, sub := range re.Sub {
			if l := requiredLiterals(sub); betterAnchor(l, best) {
				best = l
			}
		}
		return best
	case syntax.OpAlternate:
		var all []string
		for _, sub := range re.Sub {
			l := requiredLiterals(sub)
			if l == nil {
				return nil
			}
			all = append(all, l...)
		}
		if len(all) > maxLiterals {
			return nil
		}
		return all
	}
	return nil
}

func shortest(l []string) int {
	n := 1 << 30
	for _, s := range l {
		n = min(n, len(s))
	}
	return n
}

// betterAnchor prefers sets whose weakest member is longest.
func betterAnchor(a, b []string) bool {
	if a == nil {
		return false
	}
	if b == nil {
		return true
	}
	if x, y := shortest(a), shortest(b); x != y {
		return x > y
	}
	return len(a) < len(b)
}
