package report

import (
	"github.com/8GROPHY/httpxray/internal/analyze"
	"github.com/8GROPHY/httpxray/internal/model"
)

var changeNames = map[string]string{
	analyze.ChangeNewHost: "new host", analyze.ChangeNewURL: "new address", analyze.ChangeChanged: "changed",
}

// changeLabel describes an asset's difference from the baseline. quote wraps
// the old title, which comes from a scanned site.
func changeLabel(a *model.Asset, quote func(string) string) string {
	if a.Was == "" {
		return changeNames[a.Change]
	}
	return "was " + quote(a.Was)
}

func changeWords(c *analyze.Changes) string {
	return countOf(c.NewHosts, "new host") + ", " + countNoun(c.NewURLs, "new address", "new addresses") + " on known hosts, " +
		Number(c.Changed) + " changed, " + Number(c.Gone) + " gone, " + countOf(c.NewFindings, "new finding")
}

func countNoun(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return Number(n) + " " + many
}
