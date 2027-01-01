package analyze

import (
	"context"
	"hash/maphash"
	"sort"
	"strconv"

	"github.com/8GROPHY/httpxray/internal/input"
	"github.com/8GROPHY/httpxray/internal/model"
	"github.com/8GROPHY/httpxray/internal/textutil"
)

// How an asset differs from the baseline.
const (
	ChangeNewHost = "new-host" // the baseline does not know the host
	ChangeNewURL  = "new-url"  // the host is known, this address is not
	ChangeChanged = "changed"  // the address answers with another status or title
)

var changeOrder = map[string]int{ChangeNewHost: 0, ChangeNewURL: 1, ChangeChanged: 2}

// Baseline is what an earlier scan knew, reduced to what a comparison needs.
type Baseline struct {
	Files  []input.Stats
	Assets int

	seed  maphash.Seed
	urls  map[uint64]known
	hosts map[uint64]bool     // whether any record of the host holds an answer
	rules map[uint64]struct{} // by host and rule
	text  []string
}

type known struct {
	title, class int32 // indexes into text
	status       int16
	bare         bool // only a name, which says nothing about the answer
}

// Changes counts the differences from the baseline.
type Changes struct {
	BaselineAssets int `json:"baseline_assets"`
	NewHosts       int `json:"new_hosts"`
	NewURLs        int `json:"new_urls"` // on known hosts
	Changed        int `json:"changed"`
	Gone           int `json:"gone"` // answered in the baseline, absent now
	NewFindings    int `json:"new_findings"`
}

// NewBaseline analyses an earlier scan for use in Options.Baseline. Filters on
// answers are left out, so that an asset that now passes them is not taken for
// a new one.
func NewBaseline(ctx context.Context, opt Options, sources []Source) (*Baseline, error) {
	b := &Baseline{urls: map[uint64]known{}, hosts: map[uint64]bool{}, rules: map[uint64]struct{}{}}
	opt.record, opt.Baseline, opt.OnlyNew = b, nil, false
	opt.Catalogue, opt.Targets, opt.Everything = nil, false, false
	opt.Scope.Status, opt.Scope.ExcludeStatus, opt.Scope.Classes, opt.Scope.ExcludeClasses = nil, nil, nil, nil
	r, err := Run(ctx, opt, sources)
	if err != nil {
		return nil, err
	}
	b.Files, b.Assets = r.Files, r.Summary.Assets
	return b, nil
}

func (b *Baseline) ruleKey(host, rule string) uint64 {
	return maphash.String(b.seed, host+"\x00"+rule)
}

// remember stores the finished state of a run. It is called before finding
// filters, which must not make an old finding look new.
func (b *Baseline) remember(g *aggregator, assets []*model.Asset) {
	b.seed = g.seed
	classes := newTable()
	for h, e := range g.seen {
		class := g.classes.names[e.class]
		failed := class == model.ClassFailed
		b.urls[h] = known{title: e.title, class: classes.id(class), status: e.status, bare: e.qual == 1 && !failed}
		b.hosts[e.host] = b.hosts[e.host] || e.qual > 1 || failed
	}
	offset := int32(len(g.titles.names))
	b.text = append(g.titles.names, classes.names...)
	for h, k := range b.urls {
		k.class += offset
		b.urls[h] = k
	}
	for _, a := range assets {
		for i := range a.Findings {
			b.rules[b.ruleKey(a.Host, a.Findings[i].Rule.ID)] = struct{}{}
		}
	}
}

// storedTitle is the form in which a baseline keeps a title. Its secrets are
// gone, because the later report has no means to recognise them.
func storedTitle(a *model.Asset) string {
	return textutil.Truncate(textutil.Mask(a.Title, a.Secrets), 200)
}

// compare says how an asset differs from the baseline, and what it was.
func (b *Baseline) compare(it *item) (change, was string) {
	a := it.asset
	k, ok := b.urls[it.urlHash]
	if !ok {
		answered, seen := b.hosts[it.hostHash]
		switch {
		case !seen:
			return ChangeNewHost, ""
		case answered:
			return ChangeNewURL, ""
		}
		return "", "" // the baseline lists the host without an address
	}
	failed, hadFailed := a.Class == model.ClassFailed, b.text[k.class] == model.ClassFailed
	switch {
	case k.bare || (it.quality == 1 && !failed) || (failed && hadFailed):
		return "", ""
	case a.Class == model.ClassRateLimited || b.text[k.class] == model.ClassRateLimited:
		return "", "" // says something about the scan, not about the asset
	case hadFailed:
		return ChangeChanged, "no response"
	}
	old := b.text[k.title]
	status := "[" + strconv.Itoa(int(k.status)) + "]"
	if k.status > 0 && old != "" {
		status += " " + old
	}
	now := storedTitle(a)
	switch {
	case failed, k.status > 0 && a.StatusCode > 0 && int(k.status) != a.StatusCode:
		if k.status == 0 {
			status = "an answer"
		}
		return ChangeChanged, status
	case old != "" && now != "" && normTitle(old, a.Host) != normTitle(now, a.Host):
		if k.status == 0 {
			status = old
		}
		return ChangeChanged, status
	}
	return "", ""
}

// mark flags the findings that the baseline does not have. Findings on a known
// address count as known if any address of the host had them, because a rule
// about a whole host may move between its addresses.
func (b *Baseline) mark(assets []*model.Asset) {
	for _, a := range assets {
		fresh := a.Change == ChangeNewHost || a.Change == ChangeNewURL
		for i := range a.Findings {
			f := &a.Findings[i]
			f.New = fresh
			if !fresh {
				_, old := b.rules[b.ruleKey(a.Host, f.Rule.ID)]
				f.New = !old
			}
		}
	}
}

// listChanges lists what differs from the baseline. Finding filters do not apply.
func (g *aggregator) listChanges() ([]*model.Asset, *Changes) {
	b := g.opt.Baseline
	c := &Changes{BaselineAssets: b.Assets}
	list := make([]*model.Asset, 0, len(g.changed))
	hosts := map[string]struct{}{}
	for _, a := range g.changed {
		list = append(list, a)
		switch a.Change {
		case ChangeNewHost:
			hosts[a.Host] = struct{}{}
		case ChangeNewURL:
			c.NewURLs++
		case ChangeChanged:
			c.Changed++
		}
	}
	c.NewHosts = len(hosts)
	for h, k := range b.urls {
		if k.bare || b.text[k.class] == model.ClassFailed {
			continue
		}
		_, seen := g.seen[h]
		_, skipped := g.outside[h]
		if !seen && !skipped {
			c.Gone++
		}
	}
	sort.Slice(list, func(i, j int) bool {
		x, y := list[i], list[j]
		if x.Change != y.Change {
			return changeOrder[x.Change] < changeOrder[y.Change]
		}
		return assetLess(x, y)
	})
	return list, c
}
