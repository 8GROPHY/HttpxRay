// Package analyze runs records through the signature engine, merges
// duplicates, correlates what is left and ranks the result.
package analyze

import (
	"path"
	"strings"

	"github.com/8GROPHY/httpxray/internal/fingerprint"
	"github.com/8GROPHY/httpxray/internal/input"
	"github.com/8GROPHY/httpxray/internal/model"
	"github.com/8GROPHY/httpxray/internal/signature"
)

// Scope decides which records are analysed at all.
type Scope struct {
	Domains, ExcludeDomains []string // "example.com" covers its subdomains; globs match whole hosts
	Status, ExcludeStatus   [][2]int
	Classes, ExcludeClasses []string
}

// Filter decides which findings are reported.
type Filter struct {
	MinSeverity                   model.Severity
	Severities                    map[model.Severity]bool // empty allows all
	MinConfidence                 model.Confidence
	MinScore                      int
	Categories, ExcludeCategories []string
	Tags, ExcludeTags             []string
	Rules, ExcludeRules           []string // ID globs
}

// Suppression hides a rule on matching hosts.
type Suppression struct {
	Rule string `yaml:"rule"`
	Host string `yaml:"host"`
	Note string `yaml:"note"`
}

// Options configures a run.
type Options struct {
	Engine            *signature.Engine
	Workers           int
	Format            input.Format
	Layout            []string
	Scope             Scope
	Filter            Filter
	Suppress          []Suppression
	Outliers          bool
	OutlierMinAssets  int
	Origins           bool
	MassClusterAssets int                    // clusters at least this big lower the score of their members
	Catalogue         *fingerprint.Catalogue // nil skips the technology inventory
	Modules           []string               // fingerprint modules to run, empty for all
	Targets           bool                   // count assets, hosts and answers per domain
	Everything        bool                   // fill in Result.All, which keeps every asset in memory
	Baseline          *Baseline              // an earlier scan to compare with, or nil
	OnlyNew           bool                   // report only findings that the baseline lacks
	Progress          func(records int)

	record *Baseline // filled in by this run
}

func domainMatch(patterns []string, host string) bool {
	for _, p := range patterns {
		if strings.ContainsAny(p, "*?[") {
			if ok, _ := path.Match(p, host); ok {
				return true
			}
			continue
		}
		if host == p || (len(host) > len(p) && strings.HasSuffix(host, p) && host[len(host)-len(p)-1] == '.') {
			return true
		}
	}
	return false
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func (s *Scope) host(h string) bool {
	return (len(s.Domains) == 0 || domainMatch(s.Domains, h)) && !domainMatch(s.ExcludeDomains, h)
}

func (s *Scope) response(r *model.Record) bool {
	return (len(s.Status) == 0 || signature.StatusIn(s.Status, r.StatusCode)) &&
		!signature.StatusIn(s.ExcludeStatus, r.StatusCode) &&
		(len(s.Classes) == 0 || contains(s.Classes, r.Class)) &&
		!contains(s.ExcludeClasses, r.Class)
}

func anyTag(m *model.RuleMeta, tags []string) bool {
	for _, t := range tags {
		if m.HasTag(t) {
			return true
		}
	}
	return false
}

func (f *Filter) keep(m *model.RuleMeta) bool {
	return m.Severity >= f.MinSeverity && (len(f.Severities) == 0 || f.Severities[m.Severity]) && m.Confidence >= f.MinConfidence &&
		(len(f.Categories) == 0 || contains(f.Categories, m.Category)) &&
		!contains(f.ExcludeCategories, m.Category) &&
		(len(f.Tags) == 0 || anyTag(m, f.Tags)) && !anyTag(m, f.ExcludeTags) &&
		(len(f.Rules) == 0 || signature.MatchAny(f.Rules, m.ID)) &&
		!signature.MatchAny(f.ExcludeRules, m.ID)
}

func suppressed(list []Suppression, rule, host string) bool {
	for _, s := range list {
		if (s.Rule == "" || signature.MatchAny([]string{s.Rule}, rule)) &&
			(s.Host == "" || domainMatch([]string{s.Host}, host)) {
			return true
		}
	}
	return false
}
