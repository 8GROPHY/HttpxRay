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

const markdownAssets = 50

// codeSpan shows scanned text in Markdown. Inside a code span it cannot become
// a link, an image that a viewer would load, or HTML.
func codeSpan(s string) string {
	return "`" + strings.ReplaceAll(textutil.Clean(s), "`", "'") + "`"
}

// plainMD escapes text from rule files, which may hold any character.
func plainMD(s string) string {
	return strings.NewReplacer(`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "<", "&lt;", "&", "&amp;").Replace(textutil.Clean(s))
}

// writeMarkdown writes a checklist for a notes application.
func writeMarkdown(w *bufio.Writer, r *analyze.Result, opt Options) error {
	s := &r.Summary
	p := func(format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
	p("# HTTPXRay triage, %s\n", opt.Generated.Format("2006-01-02 15:04"))
	for _, f := range r.Files {
		p("Input: %s  ", codeSpan(filepath.Base(f.File)))
	}
	p("%s on %s, %s in total.", countOf(s.Findings, "finding"), countOf(s.FlaggedAssets, "asset"), countOf(s.Assets, "asset"))
	if c := s.Changes; c != nil {
		p("\nSince the baseline: %s.", changeWords(c))
	}
	p("\nNothing here was verified against a live target.\n")
	p("| Severity | Findings |\n| --- | ---: |")
	for _, sv := range model.Severities {
		p("| %s | %s |", label(sv.String()), Number(s.BySeverity[sv.String()]))
	}
	p("\n## To check")
	for i, a := range r.Assets {
		if i == markdownAssets {
			p("\n%s more in the other reports.", countOf(len(r.Assets)-i, "asset"))
			break
		}
		line := "\n- [ ] **" + strconv.Itoa(a.Score) + "** " + codeSpan(maskedLink(a.URL, a, opt))
		if a.StatusCode > 0 {
			line += " " + strconv.Itoa(a.StatusCode)
		}
		if t := textutil.Clean(maskText(a.Title, a, opt)); t != "" {
			line += " " + codeSpan(textutil.Truncate(t, 100))
		}
		if a.Change != "" {
			line += " (" + changeLabel(a, codeSpan) + ")"
		}
		p("%s", line)
		for j := range a.Findings {
			f := &a.Findings[j]
			m := f.Rule
			line := "  - " + label(m.Severity.String()) + ", " + m.Confidence.String() + ": " + plainMD(m.Name)
			if f.New {
				line += " (new)"
			}
			if e := textutil.Clean(evidence(a, f, opt)); e != "" {
				line += ", " + codeSpan(textutil.Truncate(f.Field+"="+e, 160))
			}
			p("%s", line)
			if m.NextSteps != "" && j < 3 {
				p("    - %s", plainMD(m.NextSteps))
			}
		}
	}
	if len(r.Assets) == 0 {
		p("\nNo finding passed the filters.")
	}
	return nil
}
