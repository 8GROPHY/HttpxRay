package cli

import (
	_ "embed"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"text/tabwriter"

	"go.yaml.in/yaml/v3"

	"github.com/8GROPHY/httpxray/internal/analyze"
	"github.com/8GROPHY/httpxray/internal/config"
	"github.com/8GROPHY/httpxray/internal/fingerprint"
	"github.com/8GROPHY/httpxray/internal/model"
	"github.com/8GROPHY/httpxray/internal/report"
	"github.com/8GROPHY/httpxray/internal/signature"
)

//go:embed config.example.yaml
var exampleConfig []byte

func (a *app) config(args []string) error {
	if len(args) > 0 && (isHelp(args[0]) || len(args) > 1 && isHelp(args[1])) {
		a.commandUsage("config", nil)
		return nil
	}
	if len(args) == 0 || args[0] != "init" || len(args) > 2 {
		return usagef("usage: httpxray config init [PATH]")
	}
	path := "httpxray.yaml"
	if len(args) == 2 {
		path = args[1]
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return err // never overwrite an existing file
	}
	if _, err := f.Write(exampleConfig); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(a.out, "Wrote %s\n", path)
	return nil
}

func (a *app) inspect(args []string) error {
	cfg := config.Default()
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(a.errOut)
	fs.StringVar(&cfg.Input.Format, "input-format", cfg.Input.Format, "auto, jsonl, json, csv or txt")
	fs.StringVar(&cfg.Input.TextFields, "text-fields", "", "`order` of the brackets in text input")
	fs.Usage = func() { a.commandUsage("inspect", fs) }
	files, err := parseMixed(fs, args)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return usagef("no input file given")
	}
	opt, err := buildOptions(cfg)
	if err != nil {
		return err
	}
	opt.Outliers, opt.Origins = false, false
	for _, src := range a.sources(files) {
		res, err := analyze.Run(a.ctx, *opt, []analyze.Source{src})
		if err != nil {
			return err
		}
		s := res.Summary
		fmt.Fprintf(a.out, "%s\n  format      %s\n  records     %s\n  malformed   %s\n  duplicates  %s\n  assets      %s on %s domains\n  field coverage\n",
			src.Name, res.Files[0].Format, report.Number(s.Records), report.Number(s.Malformed), report.Number(s.Duplicates), report.Number(s.Assets), report.Number(s.Domains))
		names := make([]string, 0, len(s.FieldCoverage))
		for n := range s.FieldCoverage {
			names = append(names, n)
		}
		sort.Slice(names, func(i, j int) bool {
			x, y := s.FieldCoverage[names[i]], s.FieldCoverage[names[j]]
			return x > y || x == y && names[i] < names[j]
		})
		for _, n := range names {
			fmt.Fprintf(a.out, "    %-13s %5.1f%%\n", n, 100*float64(s.FieldCoverage[n])/float64(max(s.Assets, 1)))
		}
		for _, h := range append(s.Hints, s.FirstMalformed...) {
			fmt.Fprintf(a.out, "  note: %s\n", h)
		}
	}
	return nil
}

func (a *app) rules(args []string) error {
	if len(args) == 0 {
		return usagef("usage: httpxray rules list|show|validate")
	}
	if isHelp(args[0]) {
		a.commandUsage("rules", nil)
		return nil
	}
	cfg := config.Default()
	fs := flag.NewFlagSet("rules "+args[0], flag.ContinueOnError)
	fs.SetOutput(a.errOut)
	noBuiltin := fs.Bool("no-builtin", false, "do not load the built-in signatures")
	fs.Var(&listFlag{to: &cfg.Signatures.Paths}, "signatures", "add signature `files` or directories")
	fs.Usage = func() { a.commandUsage("rules", fs) }
	var categories, tags []string
	minSev := "info"
	if args[0] == "list" {
		fs.Var(&listFlag{to: &categories}, "category", "only these `categories`")
		fs.Var(&listFlag{to: &tags}, "tag", "only these `tags`")
		fs.StringVar(&minSev, "min-severity", minSev, "lowest `severity`")
	}
	rest, err := parseMixed(fs, args[1:])
	if err != nil {
		return err
	}
	cfg.Signatures.Builtin = !*noBuiltin

	switch args[0] {
	case "validate":
		if len(rest) == 0 {
			return usagef("no signature file given")
		}
		cfg.Signatures.Builtin, cfg.Signatures.Paths = false, rest
		e, err := loadEngine(cfg)
		if err != nil {
			return err
		}
		d, c, k := e.Counts()
		fmt.Fprintf(a.out, "OK: %d detection, %d classification and %d correlation rules\n", d, c, k)
		return nil
	case "list", "show":
	default:
		return usagef("unknown command \"rules %s\"", args[0])
	}

	e, err := loadEngine(cfg)
	if err != nil {
		return err
	}
	all := append(e.Rules(), analyze.BuiltinRules()...)
	sort.Slice(all, func(i, j int) bool {
		if all[i].Category != all[j].Category {
			return all[i].Category < all[j].Category
		}
		return all[i].ID < all[j].ID
	})
	if args[0] == "show" {
		if len(rest) == 0 {
			return usagef("no rule ID given")
		}
		for _, id := range rest {
			found := false
			for _, m := range all {
				if !signature.MatchAny([]string{id}, m.ID) {
					continue
				}
				found = true
				b, err := yaml.Marshal(map[string]any{"id": m.ID, "name": m.Name, "category": m.Category, "severity": m.Severity.String(),
					"confidence": m.Confidence.String(), "tags": m.Tags, "description": m.Description, "next_steps": m.NextSteps, "references": m.References})
				if err != nil {
					return err
				}
				fmt.Fprintf(a.out, "---\n%s", b)
			}
			if !found {
				return fmt.Errorf("no rule matches %q", id)
			}
		}
		return nil
	}
	min, err := model.ParseSeverity(minSev)
	if err != nil {
		return usageError{err}
	}
	tw := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tCATEGORY\tSEVERITY\tCONFIDENCE\tNAME")
	n := 0
	for _, m := range all {
		if m.Severity < min || (len(categories) > 0 && !contains(categories, m.Category)) {
			continue
		}
		ok := len(tags) == 0
		for _, t := range tags {
			ok = ok || m.HasTag(t)
		}
		if !ok {
			continue
		}
		n++
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", m.ID, m.Category, m.Severity, m.Confidence, strings.TrimSpace(m.Name))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(a.errOut, "%d rules\n", n)
	return nil
}

func (a *app) fingerprints(args []string) error {
	cfg := config.Default()
	switch {
	case len(args) > 0 && isHelp(args[0]):
		a.commandUsage("fingerprints", nil)
		return nil
	case len(args) == 1 && args[0] == "list":
		c, err := loadCatalogue(cfg)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(a.out, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "MODULE\tFINDS")
		for _, m := range fingerprint.Modules() {
			fmt.Fprintf(tw, "%s\t%s\n", m.Name, m.Description)
		}
		fmt.Fprintln(tw, "\nCATEGORY\tTECHNOLOGY")
		for _, t := range c.Techs() {
			fmt.Fprintf(tw, "%s\t%s\n", t.Category, t.Name)
		}
		return tw.Flush()
	case len(args) > 1 && args[0] == "validate":
		set, err := loadSignatures(cfg)
		if err != nil {
			return err
		}
		c, err := fingerprint.Load(nil, args[1:], set)
		if err != nil {
			return err
		}
		t, r, p := c.Counts()
		fmt.Fprintf(a.out, "OK: %d technologies, %d matchers and %d ports\n", t, r, p)
		return nil
	}
	return usagef("usage: httpxray fingerprints list | validate PATH...")
}
