package signature

import (
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/8GROPHY/httpxray/internal/model"
)

// Correlation is a compiled CorrelationSpec.
type Correlation struct {
	Meta    *model.RuleMeta
	PerHost bool
	all     [][]selector
	none    [][]selector
}

type selector struct{ kind, value string }

func compileCorrelation(s *CorrelationSpec, severity string) (Correlation, error) {
	c := Correlation{}
	if s.Category == "" {
		s.Category = "correlation"
	}
	var err error
	c.Meta, err = metaOf(s.ID, s.Name, s.Category, severity, s.Confidence, append(List{"correlation"}, s.Tags...), s.References, s.Description, s.NextSteps)
	if err != nil {
		return c, err
	}
	switch s.Scope {
	case "", "asset":
	case "host":
		c.PerHost = true
	default:
		return c, fmt.Errorf("scope is %q, want asset or host", s.Scope)
	}
	if len(s.All) < 2 {
		return c, errors.New("all needs at least two selectors")
	}
	if c.all, err = parseSelectors(s.All); err != nil {
		return c, err
	}
	c.none, err = parseSelectors(s.None)
	return c, err
}

func parseSelectors(in List) ([][]selector, error) {
	var out [][]selector
	for _, s := range in {
		var alts []selector
		for _, p := range strings.Split(s, "|") {
			k, v, ok := strings.Cut(strings.TrimSpace(p), ":")
			if !ok || v == "" || (k != "rule" && k != "tag" && k != "category" && k != "class") {
				return nil, fmt.Errorf("bad selector %q (want rule:, tag:, category: or class:)", p)
			}
			if _, err := path.Match(v, ""); err != nil {
				return nil, fmt.Errorf("bad selector %q", p)
			}
			alts = append(alts, selector{k, v})
		}
		out = append(out, alts)
	}
	return out, nil
}

func (s selector) matches(class string, f *model.Finding) bool {
	switch s.kind {
	case "class":
		return class == s.value
	case "tag":
		return f != nil && f.Rule.HasTag(s.value)
	case "category":
		return f != nil && f.Rule.Category == s.value
	}
	if f == nil {
		return false
	}
	ok, _ := path.Match(s.value, f.Rule.ID)
	return ok
}

// Match tests the correlation against assets taken together and returns the
// findings that satisfied each selector.
func (c *Correlation) Match(assets ...*model.Asset) ([]model.Finding, bool) {
	find := func(alts []selector) (model.Finding, bool) {
		for _, s := range alts {
			for _, a := range assets {
				if s.matches(a.Class, nil) {
					return model.Finding{}, true
				}
				for i := range a.Findings {
					if s.matches(a.Class, &a.Findings[i]) {
						return a.Findings[i], true
					}
				}
			}
		}
		return model.Finding{}, false
	}
	var used []model.Finding
	for _, alts := range c.all {
		f, ok := find(alts)
		if !ok {
			return nil, false
		}
		if f.Rule != nil {
			used = append(used, f)
		}
	}
	for _, alts := range c.none {
		if _, ok := find(alts); ok {
			return nil, false
		}
	}
	return used, true
}
