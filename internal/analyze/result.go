package analyze

import (
	"github.com/8GROPHY/httpxray/internal/input"
	"github.com/8GROPHY/httpxray/internal/model"
)

// Result is everything a report needs.
type Result struct {
	Files    []input.Stats
	Summary  Summary
	Groups   []Group
	Assets   []*model.Asset // with findings, best score first
	Clusters []Cluster      // biggest first
	// Inventory is nil unless fingerprinting was asked for. Finding filters do
	// not apply to it.
	Inventory *Inventory
	// All holds every asset, with or without findings, and the ports. It is nil
	// unless Options.Everything was set. Finding filters do not apply to it.
	// Without fingerprinting it names no technologies.
	All *Inventory
	// Targets is nil unless asked for. Finding filters do not apply to it.
	Targets []Target // most assets first
	// Changes is nil without a baseline. Finding filters do not apply to it.
	Changes []*model.Asset // new hosts, new addresses, then changed ones
}

// Target counts what was seen on one registrable domain.
type Target struct {
	Domain string
	Assets int
	Hosts  int
	Live   int    // assets that served a real page
	Status [6]int // by first digit of the status code; 0 is no response
}

// Summary counts what went in and what came out.
type Summary struct {
	Records        int            `json:"records"`
	Malformed      int            `json:"malformed"`
	OutOfScope     int            `json:"out_of_scope"`
	Duplicates     int            `json:"duplicates"`
	Assets         int            `json:"assets"`
	Domains        int            `json:"domains"`
	FlaggedAssets  int            `json:"assets_with_findings"`
	Findings       int            `json:"findings"`
	Groups         int            `json:"groups"`
	BySeverity     map[string]int `json:"findings_by_severity"`
	ByCategory     map[string]int `json:"findings_by_category"`
	ByStatus       map[string]int `json:"assets_by_status"`
	ByClass        map[string]int `json:"assets_by_class"`
	TopDomains     []Count        `json:"top_domains"`
	TopTech        []Count        `json:"top_technologies"`
	FieldCoverage  map[string]int `json:"field_coverage"`
	Hints          []string       `json:"hints,omitempty"`
	FirstMalformed []string       `json:"first_malformed,omitempty"`
	Changes        *Changes       `json:"changes,omitempty"`
}

// Count is a named number.
type Count struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// Group is one rule on one registrable domain, with every asset it matched.
type Group struct {
	Rule   *model.RuleMeta
	Domain string
	Score  int // best score among its assets
	Hits   []Hit
}

// Hit is an asset in a group, with the finding that put it there.
type Hit struct {
	Asset   *model.Asset
	Finding *model.Finding
}

// Cluster is a set of assets on one domain that gave the same answer.
type Cluster struct {
	Domain  string `json:"domain"`
	Count   int    `json:"count"`
	Status  int    `json:"status_code"`
	Class   string `json:"class"`
	Title   string `json:"title,omitempty"`
	Server  string `json:"webserver,omitempty"`
	Example string `json:"example"`

	Secrets     []string `json:"-"` // sensitive text found on the example, for masking
	Fingerprint uint64   `json:"-"` // the one its assets share
}
