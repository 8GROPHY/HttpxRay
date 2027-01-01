// Package signature loads YAML signature files and matches them against
// records.
package signature

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/8GROPHY/httpxray/internal/model"
)

// SchemaVersion is the signature file version this build understands.
const SchemaVersion = 1

// List is a YAML value that may be written as one string or a list.
type List []string

// UnmarshalYAML implements yaml.Unmarshaler.
func (l *List) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*l = List{n.Value}
		return nil
	}
	var v []string
	if err := n.Decode(&v); err != nil {
		return err
	}
	*l = v
	return nil
}

// VersionSpec matches a product whose version falls in a range.
type VersionSpec struct {
	Product List   `yaml:"product"`
	Range   string `yaml:"range"` // e.g. ">=1.2 <3.5.0 || 4.0.0"
}

// MatcherSpec is one condition. All operators given are alternatives.
type MatcherSpec struct {
	Field    List         `yaml:"field"`
	Contains List         `yaml:"contains"`
	Word     List         `yaml:"word"`
	Equals   List         `yaml:"equals"`
	Prefix   List         `yaml:"prefix"`
	Suffix   List         `yaml:"suffix"`
	Regex    List         `yaml:"regex"`
	Exists   *bool        `yaml:"exists"`
	Min      *int         `yaml:"min"`
	Max      *int         `yaml:"max"`
	Status   List         `yaml:"status"`
	Class    List         `yaml:"class"`
	Version  *VersionSpec `yaml:"version"`
}

// RuleSpec is a rule as written in a signature file.
type RuleSpec struct {
	ID          string        `yaml:"id"`
	Name        string        `yaml:"name"`
	Category    string        `yaml:"category"`
	Severity    string        `yaml:"severity"`
	Confidence  string        `yaml:"confidence"`
	Tags        List          `yaml:"tags"`
	Description string        `yaml:"description"`
	NextSteps   string        `yaml:"next_steps"`
	References  List          `yaml:"references"`
	Class       string        `yaml:"class"`     // assigns a response class instead of reporting
	Condition   string        `yaml:"condition"` // any (default) or all
	Match       []MatcherSpec `yaml:"match"`
	When        []MatcherSpec `yaml:"when"`   // all must hold
	Unless      []MatcherSpec `yaml:"unless"` // any one suppresses the rule
	Redact      bool          `yaml:"redact"` // mask the evidence in reports
	Disabled    bool          `yaml:"disabled"`

	file string
}

// CorrelationSpec raises a finding when several others occur together.
// Selectors are "rule:<glob>", "tag:<name>", "category:<name>" or
// "class:<name>"; "a|b" means either.
type CorrelationSpec struct {
	ID          string `yaml:"id"`
	Name        string `yaml:"name"`
	Category    string `yaml:"category"`
	Severity    string `yaml:"severity"`
	Confidence  string `yaml:"confidence"`
	Tags        List   `yaml:"tags"`
	Description string `yaml:"description"`
	NextSteps   string `yaml:"next_steps"`
	References  List   `yaml:"references"`
	Scope       string `yaml:"scope"` // asset (default) or host
	All         List   `yaml:"all"`
	None        List   `yaml:"none"`
	Disabled    bool   `yaml:"disabled"`

	file string
}

// Defaults apply to every rule in a file that does not set the value itself.
// Tags, when and unless are added to the rule's own.
type Defaults struct {
	Category   string        `yaml:"category"`
	Severity   string        `yaml:"severity"`
	Confidence string        `yaml:"confidence"`
	Tags       List          `yaml:"tags"`
	NextSteps  string        `yaml:"next_steps"`
	When       []MatcherSpec `yaml:"when"`
	Unless     []MatcherSpec `yaml:"unless"`
}

// File is a signature file.
type File struct {
	Version      int               `yaml:"version"`
	Name         string            `yaml:"name"`
	Description  string            `yaml:"description"`
	Defaults     Defaults          `yaml:"defaults"`
	Rules        []RuleSpec        `yaml:"rules"`
	Correlations []CorrelationSpec `yaml:"correlations"`
}

// Set is a collection of rules and correlations, unique by ID.
type Set struct {
	Rules        []RuleSpec
	Correlations []CorrelationSpec
}

// Parse reads one signature file. Unknown keys are errors, so that a typo
// cannot silently disable part of a rule.
func Parse(name string, data []byte) (*File, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var f File
	if err := dec.Decode(&f); err != nil {
		if errors.Is(err, io.EOF) {
			return &f, nil
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if f.Version != SchemaVersion {
		return nil, fmt.Errorf("%s: signature version is %d, want %d", name, f.Version, SchemaVersion)
	}
	d := f.Defaults
	for i := range f.Rules {
		r := &f.Rules[i]
		r.file = name
		setDefault(&r.Category, d.Category)
		setDefault(&r.Severity, d.Severity)
		setDefault(&r.Confidence, d.Confidence)
		setDefault(&r.NextSteps, d.NextSteps)
		r.Tags = append(append(List{}, r.Tags...), d.Tags...)
		r.When = append(append([]MatcherSpec{}, r.When...), d.When...)
		r.Unless = append(append([]MatcherSpec{}, r.Unless...), d.Unless...)
	}
	for i := range f.Correlations {
		f.Correlations[i].file = name
	}
	return &f, nil
}

func setDefault(v *string, d string) {
	if *v == "" {
		*v = d
	}
}

// Add merges files that form one source. A rule replaces an earlier source's
// rule with the same ID; two with the same ID inside one source are an error.
func (s *Set) Add(files ...*File) error {
	seen := map[string]string{}
	for _, f := range files {
		for _, r := range f.Rules {
			if prev, ok := seen[r.ID]; ok && r.ID != "" {
				return fmt.Errorf("%s: rule %q is already defined in %s", r.file, r.ID, prev)
			}
			seen[r.ID] = r.file
			replaced := false
			for i := range s.Rules {
				if r.ID != "" && s.Rules[i].ID == r.ID {
					s.Rules[i], replaced = r, true
					break
				}
			}
			if !replaced {
				s.Rules = append(s.Rules, r)
			}
		}
		for _, c := range f.Correlations {
			if prev, ok := seen[c.ID]; ok && c.ID != "" {
				return fmt.Errorf("%s: rule %q is already defined in %s", c.file, c.ID, prev)
			}
			seen[c.ID] = c.file
			replaced := false
			for i := range s.Correlations {
				if s.Correlations[i].ID == c.ID {
					s.Correlations[i], replaced = c, true
					break
				}
			}
			if !replaced {
				s.Correlations = append(s.Correlations, c)
			}
		}
	}
	return nil
}

// LoadFS adds every YAML file at the top of fsys as one source.
func (s *Set) LoadFS(fsys fs.FS) error {
	names, err := fs.Glob(fsys, "*.y*ml")
	if err != nil {
		return err
	}
	sort.Strings(names)
	var files []*File
	for _, n := range names {
		data, err := fs.ReadFile(fsys, n)
		if err != nil {
			return err
		}
		f, err := Parse(path.Base(n), data)
		if err != nil {
			return err
		}
		files = append(files, f)
	}
	return s.Add(files...)
}

// LoadPath adds a signature file, or every YAML file under a directory, as
// one source.
func (s *Set) LoadPath(p string) error {
	st, err := os.Stat(p)
	if err != nil {
		return err
	}
	var names []string
	if st.IsDir() {
		err = filepath.WalkDir(p, func(n string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if e := strings.ToLower(filepath.Ext(n)); !d.IsDir() && (e == ".yaml" || e == ".yml") {
				names = append(names, n)
			}
			return nil
		})
		if err != nil {
			return err
		}
		if len(names) == 0 {
			return fmt.Errorf("%s: no .yaml or .yml files found", p)
		}
	} else {
		names = []string{p}
	}
	var files []*File
	for _, n := range names {
		data, err := os.ReadFile(n)
		if err != nil {
			return err
		}
		f, err := Parse(n, data)
		if err != nil {
			return err
		}
		files = append(files, f)
	}
	return s.Add(files...)
}

func metaOf(id, name, category, severity, confidence string, tags, refs List, desc, next string) (*model.RuleMeta, error) {
	if id == "" {
		return nil, errors.New("id is missing")
	}
	if strings.ContainsAny(id, " \t,|*?[]:") {
		return nil, errors.New("id may not contain spaces or any of ,|*?[]:")
	}
	if name == "" {
		return nil, errors.New("name is missing")
	}
	if category == "" {
		return nil, errors.New("category is missing")
	}
	m := &model.RuleMeta{ID: id, Name: name, Category: category, Confidence: model.Firm,
		Description: strings.TrimSpace(desc), NextSteps: strings.TrimSpace(next), References: refs}
	var err error
	if m.Severity, err = model.ParseSeverity(severity); err != nil {
		return nil, err
	}
	if confidence != "" {
		if m.Confidence, err = model.ParseConfidence(confidence); err != nil {
			return nil, err
		}
	}
	seen := map[string]bool{}
	for _, t := range tags {
		if t = strings.ToLower(t); !seen[t] {
			seen[t] = true
			m.Tags = append(m.Tags, t)
		}
	}
	return m, nil
}
