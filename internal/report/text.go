package report

import (
	"bufio"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/8GROPHY/httpxray/internal/analyze"
	"github.com/8GROPHY/httpxray/internal/model"
	"github.com/8GROPHY/httpxray/internal/textutil"
)

var colors = map[string]string{"critical": "1;35", "high": "1;31", "medium": "33", "low": "36", "info": "37", "bold": "1", "dim": "2"}

func paint(on bool, style, s string) string {
	if !on {
		return s
	}
	return "\x1b[" + colors[style] + "m" + s + "\x1b[0m"
}

// Number formats n with thousands separators.
func Number(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func writeText(w *bufio.Writer, r *analyze.Result, opt Options) error {
	s := &r.Summary
	p := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	title := func(t string) { p("\n%s\n%s", paint(opt.Color, "bold", t), strings.Repeat("-", len(t))) }

	p("%s %s", paint(opt.Color, "bold", "HTTPXRay report"), opt.Generated.Format("2006-01-02 15:04"))
	for _, f := range r.Files {
		p("Input: %s (%s)", textutil.Clean(filepath.Base(f.File)), f.Format)
	}

	title("Summary")
	p("Records read      %12s", Number(s.Records))
	p("Unique assets     %12s  on %s domains", Number(s.Assets), Number(s.Domains))
	if s.Duplicates > 0 {
		p("Duplicates merged %12s", Number(s.Duplicates))
	}
	if s.OutOfScope > 0 {
		p("Out of scope      %12s", Number(s.OutOfScope))
	}
	if s.Malformed > 0 {
		p("Malformed         %12s", Number(s.Malformed))
	}
	p("Findings          %12s  on %s assets, in %s groups", Number(s.Findings), Number(s.FlaggedAssets), Number(s.Groups))
	if s.Changes != nil {
		p("Since the baseline  %s", changeWords(s.Changes))
	}
	p("")
	perSev := map[model.Severity]int{}
	for i := range r.Groups {
		perSev[r.Groups[i].Rule.Severity]++
	}
	for _, sv := range model.Severities {
		n := sv.String()
		p("  %s %9s findings %7s groups", paint(opt.Color, n, fmt.Sprintf("%-9s", n)), Number(s.BySeverity[n]), Number(perSev[sv]))
	}

	if len(r.Assets) > 0 {
		title("Look at these first")
		for _, a := range firstLook(r.Assets, 25, 3) {
			p("%3d  %s  %s", a.Score, describeAsset(a, opt), paint(opt.Color, "dim", reasons(a)))
		}
	}

	if len(r.Changes) > 0 {
		title("New and changed since the baseline")
		for i, a := range r.Changes {
			if i == 25 {
				p("... and %s more. The JSON and HTML reports list them.", Number(len(r.Changes)-i))
				break
			}
			p("- %s", describeAsset(a, opt))
		}
	}

	if len(r.Groups) > 0 {
		title("Findings by rule and domain")
		p("Severity is a triage priority. Nothing here was verified against a live target.")
		shown, last := 0, ""
		for i := range r.Groups {
			g := &r.Groups[i]
			if opt.MaxGroups > 0 && shown >= opt.MaxGroups {
				p("\n... %s more groups. The JSON and CSV reports list them all.", Number(len(r.Groups)-shown))
				break
			}
			shown++
			m := g.Rule
			p("\n%s %s  |  %s  |  %s", paint(opt.Color, m.Severity.String(), "["+strings.ToUpper(m.Severity.String())+"]"), m.Name, textutil.Clean(g.Domain), countOf(len(g.Hits), "asset"))
			if m.ID != last { // explain a rule once per run of groups
				p("    %s, %s, %s", m.Category, m.Confidence, m.ID)
				if m.Description != "" {
					p("    %s", m.Description)
				}
				if m.NextSteps != "" {
					p("    Next: %s", m.NextSteps)
				}
				last = m.ID
			}
			for j, h := range g.Hits {
				if opt.MaxPerGroup > 0 && j >= opt.MaxPerGroup {
					p("    ... and %s more", Number(len(g.Hits)-j))
					break
				}
				line := "    - " + describeAsset(h.Asset, opt)
				if e := textutil.Clean(evidence(h.Asset, h.Finding, opt)); e != "" && e != h.Asset.Title && h.Finding.Field != "status" && h.Finding.Field != "subdomain" {
					line += paint(opt.Color, "dim", "  "+h.Finding.Field+"="+textutil.Truncate(e, 100))
				}
				if h.Finding.New && h.Asset.Change != analyze.ChangeNewHost && h.Asset.Change != analyze.ChangeNewURL {
					line += " (new finding)"
				}
				p("%s", line)
			}
		}
	}

	if len(r.Clusters) > 0 {
		title("Largest groups of identical responses")
		for i, c := range r.Clusters {
			if i >= 10 {
				break
			}
			t := maskCluster(c, opt).Title
			if t == "" {
				t = "(no title)"
			}
			p("%9s  %-28s %d  %s", Number(c.Count), textutil.Clean(c.Domain), c.Status, textutil.Truncate(t, 60))
		}
	}
	counts := func(name string, list []analyze.Count) {
		if len(list) == 0 {
			return
		}
		title(name)
		for i, c := range list {
			if i >= 10 {
				break
			}
			p("%9s  %s", Number(c.Count), textutil.Clean(c.Name))
		}
	}
	counts("Top domains", s.TopDomains)
	counts("Top technologies", s.TopTech)
	if len(s.Hints) > 0 {
		title("Getting more from the next scan")
		for _, h := range s.Hints {
			p("- %s", h)
		}
	}
	return nil
}

func countOf(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return Number(n) + " " + noun + "s"
}

func describeAsset(a *model.Asset, opt Options) string {
	s := textutil.Clean(maskedLink(a.URL, a, opt))
	if a.StatusCode > 0 {
		s += " [" + strconv.Itoa(a.StatusCode) + "]"
	}
	if a.Title != "" {
		s += " " + textutil.Truncate(maskText(a.Title, a, opt), 70)
	}
	if a.Change != "" {
		quote := func(s string) string { return textutil.Truncate(s, 60) }
		s += " " + paint(opt.Color, "bold", "("+changeLabel(a, quote)+")")
	}
	return s
}

func reasons(a *model.Asset) string {
	var out []string
	for i := range a.Findings {
		if len(out) == 3 {
			break
		}
		out = append(out, a.Findings[i].Rule.Name)
	}
	return "(" + strings.Join(out, "; ") + ")"
}

// firstLook picks the n best assets, which must be sorted by score. A domain
// gets at most perDomain places unless there is room left at the end.
func firstLook(assets []*model.Asset, n, perDomain int) []*model.Asset {
	pick := make([]bool, len(assets))
	used := map[string]int{}
	left := n
	for i, a := range assets {
		if left > 0 && used[a.Root] < perDomain {
			used[a.Root]++
			pick[i] = true
			left--
		}
	}
	var out []*model.Asset
	for i, a := range assets {
		if !pick[i] && left > 0 {
			pick[i] = true
			left--
		}
		if pick[i] {
			out = append(out, a)
		}
	}
	return out
}
