package cli

import (
	"flag"
	"fmt"
	"io"
	"strings"
)

// flagGroups orders the flags of "analyze" in its help text. A test checks that
// every flag is in exactly one group and in docs/cli.md.
var flagGroups = []struct {
	title string
	names []string
}{
	{"Input", []string{"config", "input-format", "text-fields", "workers"}},
	{"Output", []string{"o", "oT", "results", "name", "format", "stdout", "max-per-group", "max-groups", "show-secrets", "q", "no-color", "fail-on"}},
	{"Scope: which records to analyse", []string{"scope", "domain", "exclude-domain", "status", "exclude-status", "class", "exclude-class"}},
	{"Comparison with an earlier scan", []string{"baseline", "only-new"}},
	{"Filters: which findings to report", []string{"severity", "min-severity", "min-confidence", "min-score", "category", "exclude-category", "tag", "exclude-tag", "rule", "exclude-rule"}},
	{"Fingerprinting", []string{"fingerprint", "fingerprint-modules", "fingerprint-files", "no-fingerprints"}},
	{"Signatures and analysis", []string{"signatures", "no-builtin", "no-outliers", "no-origins"}},
}

const ungrouped = "Other flags"

func printFlag(w io.Writer, f *flag.Flag) {
	kind, text := flag.UnquoteUsage(f)
	head := "  -" + f.Name
	if kind != "" {
		head += " " + kind
	}
	if d := f.DefValue; d != "" && d != "0" && d != "false" && !strings.Contains(text, "default") {
		text += " (default " + d + ")"
	}
	fmt.Fprintf(w, "%-32s %s\n", head, text)
}

func printFlags(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprint(w, "Usage: httpxray [analyze] [flags] FILE...\n\n"+
		"Flags may come before or after the files. Lists may be comma-separated or repeated.\n"+
		"\"-\" reads standard input.\n")
	grouped := map[string]bool{}
	for _, g := range flagGroups {
		fmt.Fprintf(w, "\n%s\n", g.title)
		for _, n := range g.names {
			grouped[n] = true
			if f := fs.Lookup(n); f != nil {
				printFlag(w, f)
			}
		}
	}
	// A flag without a group is a mistake that a test reports, but never hide it.
	fs.VisitAll(func(f *flag.Flag) {
		if !grouped[f.Name] {
			fmt.Fprintf(w, "\n%s\n", ungrouped)
			printFlag(w, f)
		}
	})
	fmt.Fprint(w, "\nExit codes: 0 success, 1 error, 2 wrong usage, 3 -fail-on matched.\n")
}

var commandHelp = map[string]string{
	"inspect": `Usage: httpxray inspect [flags] FILE...

Shows each file's format, record counts and field coverage, and which httpx flags
would add more evidence.
`,
	"rules": `Usage:
  httpxray rules list [flags]        list rules; filter with -category, -tag, -min-severity
  httpxray rules show [flags] ID...  show rules in full; IDs may be globs such as "panel-*"
  httpxray rules validate PATH...    check signature files or directories

"list" and "show" also accept -signatures and -no-builtin.
`,
	"fingerprints": `Usage:
  httpxray fingerprints list              list modules and the technologies in the catalogue
  httpxray fingerprints validate PATH...  check technology catalogue files or directories

To fingerprint a scan, use: httpxray -fingerprint FILE...
`,
	"config": `Usage: httpxray config init [PATH]

Writes a commented configuration file, httpxray.yaml by default. It never overwrites
an existing file. Use the file with: httpxray -config httpxray.yaml FILE...
`,
	"version": `Usage: httpxray version

Shows the version, the Go release it was built with and the platform.
`,
}

func isHelp(s string) bool {
	return s == "-h" || s == "-help" || s == "--help" || s == "help"
}

// commandUsage prints help on a command. fs holds its flags, if it has any.
func (a *app) commandUsage(name string, fs *flag.FlagSet) {
	fmt.Fprint(a.errOut, commandHelp[name])
	if fs != nil {
		fmt.Fprintln(a.errOut, "\nFlags:")
		fs.VisitAll(func(f *flag.Flag) { printFlag(a.errOut, f) })
	}
}

// help shows what "COMMAND -h" shows, on standard output because it was asked for.
func (a *app) help(name string) (int, error) {
	b := *a
	b.errOut = a.out
	switch name {
	case "analyze", "analyse", "inspect", "rules", "fingerprints", "config":
		return b.dispatch([]string{name, "-h"})
	case "version":
		b.commandUsage(name, nil)
		return exitOK, nil
	}
	return 0, usagef("unknown command %q", name)
}

// flagSet reports whether the user gave the flag.
func flagSet(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) { found = found || f.Name == name })
	return found
}
