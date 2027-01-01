package report

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/8GROPHY/httpxray/internal/analyze"
	"github.com/8GROPHY/httpxray/internal/model"
	"github.com/8GROPHY/httpxray/internal/textutil"
)

const (
	// resultsIndex describes the lists, and tells the next run what to replace.
	resultsIndex  = "_index.json"
	resultsSuffix = "-urls.txt"
	// otherTechs holds technologies that do not get a file of their own.
	otherTechs = "other-technologies"

	kindTechnology = "technology"
	kindFinding    = "finding"
)

// IsResultsFile reports whether WriteResults could write a file of this name.
func IsResultsFile(name string) bool {
	name = strings.ToLower(name)
	return name == resultsIndex || strings.HasSuffix(name, resultsSuffix)
}

// urlList is one file of addresses.
type urlList struct {
	File  string   `json:"file"`
	Kind  string   `json:"kind"`
	Names []string `json:"names"` // technologies or finding categories
	Count int      `json:"urls"`

	urls []string
}

// urlLists sorts every address into the lists it belongs to. Finding
// categories come first, then technologies, each by file name.
func urlLists(r *analyze.Result, opt Options) []*urlList {
	index := map[string]*urlList{}
	put := func(base, kind, name string) *urlList {
		l := index[base]
		if l == nil {
			l = &urlList{File: base + resultsSuffix, Kind: kind}
			index[base] = l
		}
		l.Names = append(l.Names, name)
		return l
	}
	link := func(a *model.Asset) string { return textutil.Clean(maskedLink(a.URL, a, opt)) }

	categories := map[string]*urlList{}
	for _, a := range r.Assets {
		for i := range a.Findings {
			c := a.Findings[i].Rule.Category
			l := categories[c]
			if l == nil {
				l = put(slug(c), kindFinding, c)
				categories[c] = l
			}
			l.urls = append(l.urls, link(a))
		}
	}
	if v := r.Inventory; v != nil {
		custom := 0
		for i := range v.Techs {
			u := &v.Techs[i]
			if len(u.Confirmed) == 0 {
				continue
			}
			base := slug(u.Tech.Name)
			if !u.Tech.Known {
				custom++
			}
			switch l := index[base]; {
			case base == unnamed, !u.Tech.Known && custom > maxCustomFiles:
				base = otherTechs
			case l != nil && l.Kind == kindFinding:
				base += "-technology"
			}
			l := put(base, kindTechnology, u.Tech.Name)
			for _, j := range u.Confirmed {
				l.urls = append(l.urls, link(v.Assets[j].Asset))
			}
		}
	}

	out := make([]*urlList, 0, len(index))
	for _, l := range index {
		l.urls, l.Names = unique(l.urls), unique(l.Names)
		l.Count = len(l.urls)
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		return out[i].File < out[j].File
	})
	return out
}

// unique sorts a list and drops repetitions.
func unique(list []string) []string {
	sort.Strings(list)
	n := 0
	for i, s := range list {
		if i == 0 || s != list[n-1] {
			list[n] = s
			n++
		}
	}
	return list[:n]
}

// WriteResults writes one list of addresses per technology and per finding
// category to dir, and returns how many. Lists of an earlier run are replaced;
// it refuses to touch any other file.
func WriteResults(dir string, r *analyze.Result, opt Options) (int, error) {
	lists := urlLists(r, opt)
	old, err := oldRun(dir, resultsIndex)
	if err != nil {
		return 0, err
	}
	ours := map[string]bool{}
	for _, f := range old {
		ours[f] = true
	}
	files, jobs := []string{}, []job{}
	for _, l := range lists {
		if _, err := os.Lstat(filepath.Join(dir, l.File)); err == nil && !ours[l.File] {
			return 0, fmt.Errorf("%s was not written by httpxray; move it or choose another directory", filepath.Join(dir, l.File))
		} else if err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
		files = append(files, l.File)
		jobs = append(jobs, job{l.File, func(w *bufio.Writer) error {
			for _, u := range l.urls {
				w.WriteString(u)
				if err := w.WriteByte('\n'); err != nil {
					return err
				}
			}
			return nil
		}})
	}
	if err := clearOldRun(dir, resultsIndex); err != nil {
		return 0, err
	}
	// The index goes first, so that the next run can clean up after an
	// interrupted one.
	err = createFile(filepath.Join(dir, resultsIndex), func(w *bufio.Writer) error {
		e := json.NewEncoder(w)
		e.SetEscapeHTML(false)
		e.SetIndent("", "  ")
		return e.Encode(struct {
			Tool      string     `json:"tool"`
			Version   string     `json:"version"`
			Schema    int        `json:"schema_version"`
			Generated string     `json:"generated_at"`
			Lists     []*urlList `json:"lists"`
			Files     []string   `json:"files"`
		}{"httpxray", opt.ToolVersion, SchemaVersion, opt.Generated.UTC().Format(time.RFC3339), lists, append(files, resultsIndex)})
	})
	if err != nil {
		return 0, err
	}
	return len(lists), writeJobs(dir, jobs)
}
