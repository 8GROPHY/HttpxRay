package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/8GROPHY/httpxray/fingerprints"
	"github.com/8GROPHY/httpxray/internal/analyze"
	"github.com/8GROPHY/httpxray/internal/config"
	"github.com/8GROPHY/httpxray/internal/fingerprint"
	"github.com/8GROPHY/httpxray/internal/input"
	"github.com/8GROPHY/httpxray/internal/model"
	"github.com/8GROPHY/httpxray/internal/report"
	"github.com/8GROPHY/httpxray/internal/signature"
	"github.com/8GROPHY/httpxray/signatures"
)

// configArg finds -config before the other flags are parsed, because they use
// the file's values as their defaults.
func configArg(args []string) string {
	for i, a := range args {
		if a == "--" {
			break
		}
		name, v, eq := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if strings.HasPrefix(a, "-") && name == "config" {
			if eq {
				return v
			}
			if i+1 < len(args) {
				return args[i+1]
			}
		}
	}
	return ""
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func (a *app) analyze(args []string) (int, error) {
	cfg := config.Default()
	if p := configArg(args); p != "" {
		var err error
		if cfg, err = config.Load(p); err != nil {
			return 0, usageError{err}
		}
	}
	fs := flag.NewFlagSet("analyze", flag.ContinueOnError)
	fs.SetOutput(a.errOut)
	var (
		severities, noOutliers, noOrigins = []string(nil), false, false
		noBuiltin, quiet, noColor, noFP   bool
		fpOnly                            bool
		stdout, failOn                    string
	)
	list := func(to *[]string, name, help string) { fs.Var(&listFlag{to: to}, name, help) }

	fs.String("config", "", "read settings from this YAML `file`; flags override it")
	fs.BoolVar(&fpOnly, "fingerprint", false, "only fingerprint the files: print the technology report, or write it with -o")
	fs.StringVar(&cfg.Output.Dir, "o", cfg.Output.Dir, "write reports to this `directory`")
	fs.StringVar(&cfg.Output.HTML, "oT", cfg.Output.HTML, "write an HTML report with statistics and charts to this `file`, e.g. report.html")
	fs.StringVar(&cfg.Output.Results, "results", cfg.Output.Results, "write one list of URLs per technology and finding category to this `directory`, e.g. results")
	fs.StringVar(&cfg.Output.Name, "name", cfg.Output.Name, "base `name` of the report files")
	list(&cfg.Output.Formats, "format", "report `formats` for -o: json,jsonl,csv,txt,md,html (default all)")
	fs.StringVar(&stdout, "stdout", "", "print one report `format` instead of the text summary; also urls")
	fs.IntVar(&cfg.Output.MaxPerGroup, "max-per-group", cfg.Output.MaxPerGroup, "assets shown per group in text, 0 for all")
	fs.IntVar(&cfg.Output.MaxGroups, "max-groups", cfg.Output.MaxGroups, "groups shown in text, 0 for all")
	fs.BoolVar(&cfg.Output.ShowSecrets, "show-secrets", cfg.Output.ShowSecrets, "do not mask secrets in reports")
	fs.BoolVar(&quiet, "q", false, "print nothing but errors and -stdout output")
	fs.BoolVar(&noColor, "no-color", os.Getenv("NO_COLOR") != "", "disable colours")
	fs.StringVar(&failOn, "fail-on", "", "exit with code 3 when a finding has at least this `severity`")

	fs.StringVar(&cfg.Input.Format, "input-format", cfg.Input.Format, "auto, jsonl, json, csv or txt")
	fs.StringVar(&cfg.Input.TextFields, "text-fields", cfg.Input.TextFields, "`order` of the brackets in text input, e.g. status,title,tech")
	fs.IntVar(&cfg.Workers, "workers", cfg.Workers, "parallel workers, 0 for one per CPU")

	list(&cfg.Scope.Domains, "domain", "only analyse these `domains` and their subdomains, or host globs")
	list(&cfg.Scope.ExcludeDomains, "exclude-domain", "skip these `domains`")
	list(&cfg.Scope.Status, "status", "only analyse these status `codes`, e.g. 200,300-399,4xx")
	list(&cfg.Scope.ExcludeStatus, "exclude-status", "skip these status `codes`")
	list(&cfg.Scope.Classes, "class", "only analyse these response `classes`, e.g. live,auth")
	list(&cfg.Scope.ExcludeClasses, "exclude-class", "skip these response `classes`")

	list(&cfg.Scope.Files, "scope", "only analyse the domains in these `files`, one per line; \"!\" excludes")

	list(&cfg.Compare.Baseline, "baseline", "compare with these earlier httpx output `files` and mark what is new")
	fs.BoolVar(&cfg.Compare.OnlyNew, "only-new", cfg.Compare.OnlyNew, "only report findings that -baseline does not have")

	list(&severities, "severity", "only report these `severities`")
	fs.StringVar(&cfg.Filter.MinSeverity, "min-severity", cfg.Filter.MinSeverity, "lowest `severity` to report")
	fs.StringVar(&cfg.Filter.MinConfidence, "min-confidence", cfg.Filter.MinConfidence, "tentative, firm or certain")
	fs.IntVar(&cfg.Filter.MinScore, "min-score", cfg.Filter.MinScore, "lowest asset `score` to report, 0-100")
	list(&cfg.Filter.Categories, "category", "only report these `categories`")
	list(&cfg.Filter.ExcludeCategories, "exclude-category", "hide these `categories`")
	list(&cfg.Filter.Tags, "tag", "only report findings with any of these `tags`")
	list(&cfg.Filter.ExcludeTags, "exclude-tag", "hide findings with any of these `tags`")
	list(&cfg.Filter.Rules, "rule", "only report these rule `IDs` (globs allowed)")
	list(&cfg.Filter.ExcludeRules, "exclude-rule", "hide these rule `IDs` (globs allowed)")

	list(&cfg.Signatures.Paths, "signatures", "add signature `files` or directories")
	fs.BoolVar(&noBuiltin, "no-builtin", !cfg.Signatures.Builtin, "do not load the built-in signatures")
	fs.BoolVar(&noOutliers, "no-outliers", !cfg.Analysis.Outliers, "skip the outlier analysis")
	fs.BoolVar(&noOrigins, "no-origins", !cfg.Analysis.Origins, "skip the exposed-origin analysis")
	fs.BoolVar(&noFP, "no-fingerprints", !cfg.Fingerprint.Enabled, "leave the technology inventory out of -o, -oT and -results")
	list(&cfg.Fingerprint.Modules, "fingerprint-modules", "fingerprint `modules` to run: tech,server,rules,network,wordpress,cpe (default all)")
	list(&cfg.Fingerprint.Paths, "fingerprint-files", "add technology catalogue `files` or directories")
	fs.Usage = func() {
		printFlags(a.errOut, fs)
	}

	files, err := parseMixed(fs, args)
	if err != nil {
		return 0, err
	}
	if len(files) == 0 {
		return 0, usagef("no input file given")
	}
	cfg.Signatures.Builtin = !noBuiltin
	cfg.Analysis.Outliers, cfg.Analysis.Origins = !noOutliers, !noOrigins

	opt, err := buildOptions(cfg)
	if err != nil {
		return 0, err
	}
	switch baseline := cfg.Compare.Baseline; {
	case cfg.Compare.OnlyNew && len(baseline) == 0:
		return 0, usagef("-only-new needs an earlier scan to compare with, given with -baseline")
	case fpOnly && len(baseline) > 0:
		return 0, usagef("-fingerprint and -baseline exclude each other")
	case contains(baseline, "-"):
		return 0, usagef("-baseline cannot read standard input")
	}
	if fpOnly {
		if noFP && flagSet(fs, "no-fingerprints") {
			return 0, usagef("-fingerprint and -no-fingerprints exclude each other")
		}
		if stdout != "" && !contains(report.FingerprintFormats, stdout) {
			return 0, usagef("with -fingerprint, -stdout can be %s", strings.Join(report.FingerprintFormats, ", "))
		}
		noFP = false
	}
	if cfg.Output.HTML != "" {
		// Also catches "-oT scan.jsonl", which would overwrite the scan.
		if ext := strings.ToLower(filepath.Ext(cfg.Output.HTML)); ext != ".html" && ext != ".htm" {
			return 0, usagef("-oT needs the name of the report, ending in .html, but got %q", cfg.Output.HTML)
		}
	}
	// The HTML report shows every asset, the inventory and the counts per domain.
	html := cfg.Output.HTML != "" || stdout == "html"
	opt.Targets = html || (cfg.Output.Dir != "" && contains(cfg.Output.Formats, "html"))
	opt.Everything = opt.Targets
	if (cfg.Output.Dir != "" || cfg.Output.Results != "" || html || fpOnly) && !noFP {
		if opt.Catalogue, err = loadCatalogue(cfg); err != nil {
			return 0, err
		}
		if _, err := opt.Catalogue.NewDetector(cfg.Fingerprint.Modules); err != nil {
			return 0, usageError{err}
		}
		opt.Modules = cfg.Fingerprint.Modules
	}
	only := map[model.Severity]bool{}
	for _, s := range severities {
		sv, err := model.ParseSeverity(s)
		if err != nil {
			return 0, usageError{err}
		}
		only[sv] = true
	}
	opt.Filter.Severities = only
	fail := model.Severity(255)
	if failOn != "" {
		if fail, err = model.ParseSeverity(failOn); err != nil {
			return 0, usageError{err}
		}
	}
	for _, f := range cfg.Output.Formats {
		if !contains(report.Formats, f) {
			return 0, usagef("unknown report format %q (want %s)", f, strings.Join(report.Formats, ", "))
		}
	}
	if known := append([]string{report.URLs}, report.Formats...); stdout != "" && !contains(known, stdout) {
		return 0, usagef("unknown report format %q (want %s)", stdout, strings.Join(known, ", "))
	}
	if cfg.Output.Name == "" || cfg.Output.Name != filepath.Base(cfg.Output.Name) {
		return 0, usagef("-name must be a plain file name")
	}

	if fpOnly {
		cfg.Output.Formats = nil
	}
	if err := protectInputs(cfg, append(append([]string{}, files...), cfg.Compare.Baseline...)); err != nil {
		return 0, err
	}

	start := time.Now()
	progress := !quiet && isTerminal(a.errOut)
	if progress {
		last := time.Time{}
		opt.Progress = func(n int) {
			if now := time.Now(); now.Sub(last) > 200*time.Millisecond {
				last = now
				fmt.Fprintf(a.errOut, "\r%s records", report.Number(n))
			}
		}
	}
	var res *analyze.Result
	if len(cfg.Compare.Baseline) > 0 {
		opt.Baseline, err = analyze.NewBaseline(a.ctx, *opt, a.sources(cfg.Compare.Baseline))
		opt.OnlyNew = cfg.Compare.OnlyNew
	}
	if err == nil {
		res, err = analyze.Run(a.ctx, *opt, a.sources(files))
	}
	if progress {
		fmt.Fprint(a.errOut, "\r\x1b[K")
	}
	if err != nil {
		return 0, err
	}

	ropt := report.Options{ToolVersion: version(), Generated: time.Now(), MaxPerGroup: cfg.Output.MaxPerGroup,
		MaxGroups: cfg.Output.MaxGroups, ShowSecrets: cfg.Output.ShowSecrets}
	var written []string
	if cfg.Output.Dir != "" {
		if err := os.MkdirAll(cfg.Output.Dir, 0o755); err != nil {
			return 0, err
		}
		written = make([]string, len(cfg.Output.Formats))
		errs := make([]error, len(written))
		done := make(chan struct{})
		for i, f := range cfg.Output.Formats {
			go func() {
				written[i] = filepath.Join(cfg.Output.Dir, cfg.Output.Name+"."+f)
				errs[i] = report.WriteFile(written[i], f, res, ropt)
				done <- struct{}{}
			}()
		}
		for range written {
			<-done
		}
		if err := errors.Join(errs...); err != nil {
			return 0, err
		}
		if res.Inventory != nil {
			dir := filepath.Join(cfg.Output.Dir, "fingerprints")
			n, err := report.WriteFingerprints(dir, res, ropt)
			if err != nil {
				return 0, err
			}
			written = append(written, fmt.Sprintf("%s (%s files, start with report.txt)", dir, report.Number(n)))
		}
	}
	if cfg.Output.HTML != "" {
		if err := os.MkdirAll(filepath.Dir(cfg.Output.HTML), 0o755); err != nil {
			return 0, err
		}
		if err := report.WriteFile(cfg.Output.HTML, "html", res, ropt); err != nil {
			return 0, err
		}
		written = append(written, cfg.Output.HTML)
	}
	if dir := cfg.Output.Results; dir != "" {
		n, err := report.WriteResults(dir, res, ropt)
		if err != nil {
			return 0, err
		}
		written = append(written, fmt.Sprintf("%s (%s URL lists)", dir, report.Number(n)))
	}
	brief := cfg.Output.Dir != "" || cfg.Output.HTML != "" || cfg.Output.Results != ""
	switch {
	case fpOnly && (stdout != "" || !quiet):
		format := stdout
		if format == "" {
			format = "txt"
			ropt.Color, ropt.Brief = !noColor && isTerminal(a.out), brief
		}
		if err := report.WriteFingerprint(a.out, format, res, ropt); err != nil {
			return 0, err
		}
	case stdout != "":
		if err := report.Write(a.out, stdout, res, ropt); err != nil {
			return 0, err
		}
	case !quiet:
		ropt.Color = !noColor && isTerminal(a.out)
		if brief {
			ropt.MaxGroups, ropt.MaxPerGroup = 15, 3
		}
		if err := report.Write(a.out, "txt", res, ropt); err != nil {
			return 0, err
		}
	}
	if !quiet {
		for _, w := range written {
			fmt.Fprintf(a.errOut, "Wrote %s\n", w)
		}
		el := time.Since(start)
		fmt.Fprintf(a.errOut, "Analysed %s records in %s\n", report.Number(res.Summary.Records), el.Round(time.Millisecond))
	}
	for s, n := range res.Summary.BySeverity {
		if sv, _ := model.ParseSeverity(s); n > 0 && sv >= fail {
			return exitFailOn, nil
		}
	}
	return exitOK, nil
}

// protectInputs refuses to run when a report would replace a scan, as in
// "-o . -name scan scan.jsonl".
func protectInputs(cfg *config.Config, inputs []string) error {
	var outputs []string
	if cfg.Output.Dir != "" {
		for _, f := range cfg.Output.Formats {
			outputs = append(outputs, filepath.Join(cfg.Output.Dir, cfg.Output.Name+"."+f))
		}
	}
	if cfg.Output.HTML != "" {
		outputs = append(outputs, cfg.Output.HTML)
	}
	for _, o := range outputs {
		to, err := os.Stat(o)
		if err != nil {
			continue
		}
		for _, in := range inputs {
			if from, err := os.Stat(in); err == nil && os.SameFile(from, to) {
				return usagef("the report %s would overwrite the input file %s; choose another -o or -name", o, in)
			}
		}
	}
	// Lists of an earlier run are replaced, also those this run does not write.
	if dir := cfg.Output.Results; dir != "" {
		to, err := os.Stat(dir)
		if err != nil {
			return nil
		}
		for _, in := range inputs {
			if from, err := os.Stat(filepath.Dir(in)); in != "-" && err == nil && os.SameFile(from, to) && report.IsResultsFile(filepath.Base(in)) {
				return usagef("-results %s would replace the input file %s; choose another directory", dir, in)
			}
		}
	}
	return nil
}

func contains(l []string, v string) bool {
	for _, x := range l {
		if x == v {
			return true
		}
	}
	return false
}

func (a *app) sources(files []string) []analyze.Source {
	out := make([]analyze.Source, len(files))
	for i, f := range files {
		out[i] = analyze.Source{Name: f}
		if f == "-" {
			out[i] = analyze.Source{Name: "stdin", Open: a.in}
		}
	}
	return out
}

func loadSignatures(cfg *config.Config) (*signature.Set, error) {
	var set signature.Set
	if cfg.Signatures.Builtin {
		if err := set.LoadFS(signatures.FS); err != nil {
			return nil, err
		}
	}
	for _, p := range cfg.Signatures.Paths {
		if err := set.LoadPath(p); err != nil {
			return nil, err
		}
	}
	if len(set.Rules) == 0 {
		return nil, usagef("no signatures loaded")
	}
	return &set, nil
}

func loadCatalogue(cfg *config.Config) (*fingerprint.Catalogue, error) {
	set, err := loadSignatures(cfg)
	if err != nil {
		return nil, err
	}
	return fingerprint.Load(fingerprints.FS, cfg.Fingerprint.Paths, set)
}

func loadEngine(cfg *config.Config) (*signature.Engine, error) {
	set, err := loadSignatures(cfg)
	if err != nil {
		return nil, err
	}
	for g, s := range cfg.Signatures.Severity {
		if _, err := model.ParseSeverity(s); err != nil {
			return nil, usagef("severity override for %q: %v", g, err)
		}
	}
	return signature.Compile(set, signature.Overrides{Disable: cfg.Signatures.Disable, Severity: cfg.Signatures.Severity})
}

func lower(l []string) []string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = strings.ToLower(strings.TrimSpace(s))
	}
	return out
}

func statuses(l []string) ([][2]int, error) {
	var out [][2]int
	for _, s := range l {
		r, err := signature.ParseStatus(s)
		if err != nil {
			return nil, usageError{err}
		}
		out = append(out, r...)
	}
	return out, nil
}

func buildOptions(cfg *config.Config) (*analyze.Options, error) {
	opt := &analyze.Options{Workers: cfg.Workers, Suppress: cfg.Suppress, Outliers: cfg.Analysis.Outliers,
		OutlierMinAssets: cfg.Analysis.OutlierMinAssets, Origins: cfg.Analysis.Origins, MassClusterAssets: cfg.Analysis.MassCluster}
	var err error
	if opt.Format, err = input.ParseFormat(cfg.Input.Format); err != nil {
		return nil, usageError{err}
	}
	if opt.Layout, err = input.ParseTextLayout(cfg.Input.TextFields); err != nil {
		return nil, usageError{err}
	}
	s, f := &opt.Scope, &opt.Filter
	s.Domains, s.ExcludeDomains = lower(cfg.Scope.Domains), lower(cfg.Scope.ExcludeDomains)
	for _, p := range cfg.Scope.Files {
		in, out, err := input.ReadScope(p)
		if err != nil {
			return nil, usageError{err}
		}
		s.Domains, s.ExcludeDomains = append(s.Domains, in...), append(s.ExcludeDomains, out...)
	}
	s.Classes, s.ExcludeClasses = lower(cfg.Scope.Classes), lower(cfg.Scope.ExcludeClasses)
	if s.Status, err = statuses(cfg.Scope.Status); err != nil {
		return nil, err
	}
	if s.ExcludeStatus, err = statuses(cfg.Scope.ExcludeStatus); err != nil {
		return nil, err
	}
	if f.MinSeverity, err = model.ParseSeverity(cfg.Filter.MinSeverity); err != nil {
		return nil, usageError{err}
	}
	if f.MinConfidence, err = model.ParseConfidence(cfg.Filter.MinConfidence); err != nil {
		return nil, usageError{err}
	}
	f.MinScore = cfg.Filter.MinScore
	f.Categories, f.ExcludeCategories = lower(cfg.Filter.Categories), lower(cfg.Filter.ExcludeCategories)
	f.Tags, f.ExcludeTags = lower(cfg.Filter.Tags), lower(cfg.Filter.ExcludeTags)
	f.Rules, f.ExcludeRules = cfg.Filter.Rules, cfg.Filter.ExcludeRules
	if opt.Engine, err = loadEngine(cfg); err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, m := range append(opt.Engine.Rules(), analyze.BuiltinRules()...) {
		known[m.Category] = true
	}
	for _, c := range append(append([]string{}, f.Categories...), f.ExcludeCategories...) {
		if !known[c] {
			return nil, usagef("unknown category %q (have %s)", c, strings.Join(sortedKeys(known), ", "))
		}
	}
	return opt, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
