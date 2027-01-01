package analyze

import (
	"math"
	"sort"
	"strings"

	"github.com/8GROPHY/httpxray/internal/model"
)

// Findings made by comparing assets rather than by signatures.
var (
	outlierMeta = &model.RuleMeta{
		ID: "analysis-outlier", Name: "Distinct application among uniform hosts", Category: "outlier",
		Severity: model.Low, Confidence: model.Tentative, Tags: []string{"outlier", "analysis"},
		Description: "Nearly every host on this domain gives one of a few standard answers. This one serves its own page.",
		NextSteps:   "Look at it early: one-off systems are often less maintained than the platform around them.",
	}
	originMeta = &model.RuleMeta{
		ID: "analysis-origin-exposed", Name: "Same page served outside the CDN or WAF", Category: "origin",
		Severity: model.Medium, Confidence: model.Tentative, Tags: []string{"origin", "waf-bypass", "analysis"},
		Description: "A page with the same title and word count is served by a protected host and by this one, which has no CDN or WAF in front.",
		NextSteps:   "Confirm by hand that both reach the same application. If so, the protection can be bypassed.",
	}
)

// BuiltinRules lists the findings that come from analysis code.
func BuiltinRules() []*model.RuleMeta { return []*model.RuleMeta{outlierMeta, originMeta} }

func addFinding(a *model.Asset, opt *Options, f model.Finding) {
	if !suppressed(opt.Suppress, f.Rule.ID, a.Host) {
		a.Findings = append(a.Findings, f)
	}
}

func genericPage(a *model.Asset) bool {
	for i := range a.Findings {
		if c := a.Findings[i].Rule.Category; c == "default-page" {
			return true
		}
	}
	return false
}

// findOutliers flags live pages that are unique on a domain where unique pages
// are rare.
func findOutliers(assets []*model.Asset, rootCount map[string]int, clusters map[uint64]*clusterInfo, opt *Options) {
	byRoot := map[string][]*model.Asset{}
	for _, a := range assets {
		if a.Class != model.ClassLive || a.Title == "" || rootCount[a.Root] < opt.OutlierMinAssets || genericPage(a) {
			continue
		}
		if c := clusters[a.Fingerprint]; c != nil && c.count == 1 {
			byRoot[a.Root] = append(byRoot[a.Root], a)
		}
	}
	for root, list := range byRoot {
		if len(list)*20 > rootCount[root] { // over 5% is not an exception
			continue
		}
		for _, a := range list {
			addFinding(a, opt, model.Finding{Rule: outlierMeta, Field: "title", Evidence: a.Title})
		}
	}
}

func protected(a *model.Asset) bool { return a.CDNType == "waf" || a.CDNType == "cdn" }

// findOrigins looks for a protected page that is also served directly.
func findOrigins(assets []*model.Asset, opt *Options) {
	type key struct {
		root, title string
		words       int
	}
	keyOf := func(a *model.Asset) (key, bool) {
		if a.Class != model.ClassLive || len(a.Title) < 6 || a.Words < 20 || a.IP == "" || genericPage(a) {
			return key{}, false
		}
		return key{a.Root, normTitle(a.Title, a.Host), a.Words}, true
	}
	shielded := map[key]*model.Asset{}
	for _, a := range assets {
		if k, ok := keyOf(a); ok && protected(a) {
			if prev := shielded[k]; prev == nil || a.URL < prev.URL {
				shielded[k] = a
			}
		}
	}
	if len(shielded) == 0 {
		return
	}
	for _, a := range assets {
		k, ok := keyOf(a)
		if !ok || protected(a) {
			continue
		}
		if s := shielded[k]; s != nil && s.Host != a.Host {
			addFinding(a, opt, model.Finding{Rule: originMeta, Field: "title",
				Evidence: "same page as " + withoutQuery(s.URL) + " (" + s.CDNName + "), direct at " + a.IP})
		}
	}
}

// correlate applies the correlation rules to each asset, then to hosts that
// appear under several URLs.
func correlate(assets []*model.Asset, opt *Options) {
	cs := opt.Engine.Correlations
	if len(cs) == 0 {
		return
	}
	apply := func(target *model.Asset, perHost bool, group ...*model.Asset) {
		var found []model.Finding
		for i := range cs {
			if cs[i].PerHost != perHost {
				continue
			}
			if used, ok := cs[i].Match(group...); ok {
				found = append(found, model.Finding{Rule: cs[i].Meta, Field: "correlation", Evidence: describe(used)})
			}
		}
		for _, f := range found {
			addFinding(target, opt, f)
		}
	}
	hostRules := false
	for i := range cs {
		hostRules = hostRules || cs[i].PerHost
	}
	for _, a := range assets {
		if len(a.Findings) > 0 {
			apply(a, false, a)
		}
	}
	if !hostRules {
		return
	}
	byHost := map[string][]*model.Asset{}
	for _, a := range assets {
		byHost[a.Host] = append(byHost[a.Host], a)
	}
	for _, list := range byHost {
		sort.Slice(list, func(i, j int) bool { return list[i].URL < list[j].URL })
		target := list[0]
		for _, a := range list {
			if len(a.Findings) > len(target.Findings) {
				target = a
			}
		}
		apply(target, true, list...)
	}
}

func describe(used []model.Finding) string {
	var parts []string
	seen := map[string]bool{}
	for _, f := range used {
		if !seen[f.Rule.ID] {
			seen[f.Rule.ID] = true
			parts = append(parts, f.Rule.Name)
		}
	}
	return strings.Join(parts, " + ")
}

var severityWeight = [...]float64{2, 12, 35, 62, 85}
var confidenceWeight = [...]float64{0.6, 0.85, 1}

// classWeight reflects how much of the application an answer like this shows.
var classWeight = map[string]float64{
	model.ClassLive: 1, model.ClassAuth: 0.95, model.ClassRedirect: 0.8, model.ClassForbidden: 0.65,
	model.ClassServerError: 0.7, model.ClassClientError: 0.65, model.ClassNotFound: 0.5,
	model.ClassRateLimited: 0.5, model.ClassUnknown: 0.5, model.ClassFailed: 0.2, "waf-challenge": 0.4,
	"blocked": 0.4, "placeholder": 0.4, "parked": 0.2, "maintenance": 0.5, "third-party-tenant": 0.3,
}

// score orders an asset's findings by importance and combines them into
// 0-100. Several findings add up with diminishing returns, so many weak signals
// cannot outrank a strong one alone.
func score(a *model.Asset, mass bool) int {
	sort.SliceStable(a.Findings, func(i, j int) bool {
		x, y := a.Findings[i].Rule, a.Findings[j].Rule
		if x.Severity != y.Severity {
			return x.Severity > y.Severity
		}
		return x.Confidence > y.Confidence
	})
	miss := 1.0
	perCategory := map[string]int{}
	for i := range a.Findings {
		r := a.Findings[i].Rule
		p := severityWeight[r.Severity] / 100 * confidenceWeight[r.Confidence]
		// Repeats within a category say less each time.
		p /= float64(int(1) << min(perCategory[r.Category], 4))
		perCategory[r.Category]++
		miss *= 1 - p
	}
	s := (1 - miss) * 100
	w, ok := classWeight[a.Class]
	if !ok {
		w = 0.7
	}
	// Takeover candidates are supposed to answer with an error.
	if perCategory["takeover"] > 0 {
		w = 1
	}
	if mass {
		w *= 0.7
	}
	return int(math.Round(s * w))
}

// withoutQuery keeps one asset's URL parameters, which may be sensitive, out of
// another asset's evidence.
func withoutQuery(u string) string {
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		return u[:i]
	}
	return u
}
