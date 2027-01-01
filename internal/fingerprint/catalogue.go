// Package fingerprint identifies technologies, web servers and services from
// httpx records, using a catalogue of YAML files.
package fingerprint

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/8GROPHY/httpxray/internal/model"
	"github.com/8GROPHY/httpxray/internal/signature"
)

// SchemaVersion is the catalogue file version this build understands.
const SchemaVersion = 1

// Categories given to names the catalogue does not know.
const (
	Unclassified  = "unclassified"
	CustomServers = "custom-servers"
	WPPlugins     = "wordpress-plugins"
	WPThemes      = "wordpress-themes"
)

// Tech is one technology.
type Tech struct {
	Name     string
	Category string
	Known    bool // in the catalogue, rather than named only by the scan
}

// Port says what a port is usually used for.
type Port struct {
	Service   string `yaml:"service"`
	Note      string `yaml:"note"`
	Important bool   `yaml:"important"`
}

type techSpec struct {
	Name       string                  `yaml:"name"`
	Aliases    signature.List          `yaml:"aliases"`
	Confidence string                  `yaml:"confidence"`
	Condition  string                  `yaml:"condition"`
	Match      []signature.MatcherSpec `yaml:"match"`
	When       []signature.MatcherSpec `yaml:"when"`
	Unless     []signature.MatcherSpec `yaml:"unless"`
	Rules      signature.List          `yaml:"rules"`   // signature IDs that identify it
	Version    string                  `yaml:"version"` // regex with one group
}

type file struct {
	Version      int                     `yaml:"version"`
	Category     string                  `yaml:"category"`
	Description  string                  `yaml:"description"`
	Names        signature.List          `yaml:"names"`    // "Name|alias|alias"
	Patterns     signature.List          `yaml:"patterns"` // regexes for names not listed
	Unless       []signature.MatcherSpec `yaml:"unless"`
	Technologies []techSpec              `yaml:"technologies"`
	Ports        map[string]Port         `yaml:"ports"`

	name string
}

type pattern struct {
	re       *regexp.Regexp
	category string
}

type identifier struct {
	tech    *Tech
	version *regexp.Regexp
}

// Catalogue holds everything the modules need. It is safe for concurrent use.
type Catalogue struct {
	Descriptions map[string]string // per category
	techs        map[string]*Tech  // lower-case names and aliases
	patterns     []pattern
	ports        map[string]Port
	byRule       map[string][]identifier // signature ID to technologies
	byID         map[string]identifier   // own rule ID to technology
	engine       *signature.Engine
}

// Load reads the built-in files and then the given paths, whose entries win.
// Response classes come from the classification rules in sigs.
func Load(builtin fs.FS, paths []string, sigs *signature.Set) (*Catalogue, error) {
	var files []*file
	add := func(name string, data []byte) error {
		f := &file{name: name}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true)
		if err := dec.Decode(f); err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("%s: %w", name, err)
		}
		if f.Version != SchemaVersion {
			return fmt.Errorf("%s: fingerprint version is %d, want %d", name, f.Version, SchemaVersion)
		}
		files = append(files, f)
		return nil
	}
	for _, p := range paths {
		names, err := yamlFiles(p)
		if err != nil {
			return nil, err
		}
		for _, n := range names {
			data, err := os.ReadFile(n)
			if err != nil {
				return nil, err
			}
			if err := add(n, data); err != nil {
				return nil, err
			}
		}
	}
	if builtin != nil {
		names, err := fs.Glob(builtin, "*.yaml")
		if err != nil {
			return nil, err
		}
		for _, n := range names {
			data, err := fs.ReadFile(builtin, n)
			if err != nil {
				return nil, err
			}
			if err := add(path.Base(n), data); err != nil {
				return nil, err
			}
		}
	}
	return compile(files, sigs)
}

func yamlFiles(p string) ([]string, error) {
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() {
		return []string{p}, nil
	}
	var out []string
	for _, ext := range []string{"*.yaml", "*.yml"} {
		m, err := filepath.Glob(filepath.Join(p, ext))
		if err != nil {
			return nil, err
		}
		out = append(out, m...)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no .yaml or .yml files found", p)
	}
	sort.Strings(out)
	return out, nil
}

var categoryName = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// compile builds the catalogue. The first file to name a technology decides
// its category, so later files can add ways to recognise it.
func compile(files []*file, sigs *signature.Set) (*Catalogue, error) {
	c := &Catalogue{techs: map[string]*Tech{}, ports: map[string]Port{}, byRule: map[string][]identifier{},
		byID: map[string]identifier{}, Descriptions: map[string]string{
			Unclassified:  "Names the scan reported that the catalogue does not list.",
			CustomServers: "Server headers the catalogue does not list. Often in-house software.",
			WPPlugins:     "WordPress plugins, by slug.",
			WPThemes:      "WordPress themes, by slug.",
		}}
	var errs []error
	define := func(f *file, name string, aliases ...string) *Tech {
		key := strings.ToLower(strings.TrimSpace(name))
		if key == "" {
			errs = append(errs, fmt.Errorf("%s: a technology has no name", f.name))
			return nil
		}
		t := c.techs[key]
		if t == nil {
			t = &Tech{Name: strings.TrimSpace(name), Category: f.Category, Known: true}
			c.techs[key] = t
		}
		for _, a := range aliases {
			if a = strings.ToLower(strings.TrimSpace(a)); a != "" && c.techs[a] == nil {
				c.techs[a] = t
			}
		}
		return t
	}
	// Names first, so that a technology's own file wins over a mention elsewhere.
	for _, f := range files {
		if f.Category == "" && len(f.Names)+len(f.Patterns)+len(f.Technologies) > 0 || f.Category != "" && !categoryName.MatchString(f.Category) {
			errs = append(errs, fmt.Errorf("%s: category %q is not a lower-case-name", f.name, f.Category))
		}
		if f.Category != "" && c.Descriptions[f.Category] == "" {
			c.Descriptions[f.Category] = f.Description
		}
		for _, n := range f.Names {
			p := strings.Split(n, "|")
			define(f, p[0], p[1:]...)
		}
		for _, p := range f.Patterns {
			re, err := regexp.Compile("(?i)" + p)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", f.name, err))
				continue
			}
			c.patterns = append(c.patterns, pattern{re, f.Category})
		}
		for n, p := range f.Ports {
			if v, err := strconv.Atoi(n); err != nil || v < 1 || v > 65535 {
				errs = append(errs, fmt.Errorf("%s: %q is not a port", f.name, n))
			}
			if _, ok := c.ports[n]; !ok {
				c.ports[n] = p
			}
		}
	}
	var set signature.Set
	if sigs != nil {
		for _, r := range sigs.Rules {
			if r.Class != "" {
				set.Rules = append(set.Rules, r)
			}
		}
	}
	for _, f := range files {
		for _, s := range f.Technologies {
			t := define(f, s.Name, s.Aliases...)
			if t == nil {
				continue
			}
			id := identifier{tech: t}
			if s.Version != "" {
				re, err := regexp.Compile("(?i)" + s.Version)
				if err == nil && re.NumSubexp() != 1 {
					err = errors.New("version needs exactly one group")
				}
				if err != nil {
					errs = append(errs, fmt.Errorf("%s: %s: %w", f.name, s.Name, err))
					continue
				}
				id.version = re
			}
			for _, r := range s.Rules {
				c.byRule[r] = append(c.byRule[r], id)
			}
			if len(s.Match) == 0 {
				if len(s.Rules) == 0 {
					errs = append(errs, fmt.Errorf("%s: %s: needs match or rules", f.name, s.Name))
				}
				continue
			}
			rid := "fp-" + strconv.Itoa(len(c.byID))
			c.byID[rid] = id
			set.Rules = append(set.Rules, signature.RuleSpec{ID: rid, Name: f.name + ": " + s.Name, Category: "fingerprint", Severity: "info",
				Confidence: s.Confidence, Condition: s.Condition, Match: s.Match, When: s.When,
				Unless: append(append([]signature.MatcherSpec{}, s.Unless...), f.Unless...)})
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	var err error
	if c.engine, err = signature.Compile(&set, signature.Overrides{}); err != nil {
		return nil, err
	}
	return c, nil
}

// Port describes a port; ok is false when the catalogue does not list it.
func (c *Catalogue) Port(p string) (Port, bool) {
	v, ok := c.ports[p]
	return v, ok
}

// Counts returns how many technologies, match rules and ports are defined.
func (c *Catalogue) Counts() (techs, rules, ports int) {
	return len(c.Techs()), len(c.byID) + len(c.byRule), len(c.ports)
}

// Techs lists the known technologies by category and name.
func (c *Catalogue) Techs() []*Tech {
	seen := map[*Tech]bool{}
	var out []*Tech
	for _, t := range c.techs {
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Category != out[j].Category {
			return out[i].Category < out[j].Category
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// RuleIDs lists the signature IDs the catalogue refers to.
func (c *Catalogue) RuleIDs() []string {
	out := make([]string, 0, len(c.byRule))
	for r := range c.byRule {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

// Detection is a technology seen on one record.
type Detection struct {
	Tech       *Tech
	Version    string
	module     uint8
	Confidence model.Confidence
}

// Module names the module with the best evidence.
func (d Detection) Module() string { return modules[d.module].Name }
