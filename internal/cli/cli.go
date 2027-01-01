// Package cli implements the httpxray command line.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"runtime"
	"runtime/debug"
	"strings"
)

// Version is set at build time with -ldflags "-X ...cli.Version=v1.2.3".
var Version = "dev"

// Exit codes.
const (
	exitOK     = 0
	exitError  = 1
	exitUsage  = 2
	exitFailOn = 3
)

type app struct {
	ctx    context.Context
	in     io.Reader
	out    io.Writer
	errOut io.Writer
}

// usageError marks mistakes in how the command was called.
type usageError struct{ error }

func usagef(format string, a ...any) error { return usageError{fmt.Errorf(format, a...)} }

const usage = `HTTPXRay turns httpx output into ranked, categorised findings.
It works on local files only and never sends a network request.

Usage:
  httpxray [analyze] [flags] FILE...     analyse httpx output ("-" reads stdin)
  httpxray -fingerprint [flags] FILE...  identify technologies, servers and ports only
  httpxray inspect FILE...               show format and field coverage
  httpxray rules list [filters]          list detection rules
  httpxray rules show ID...              show rules in full
  httpxray rules validate PATH...        check signature files
  httpxray fingerprints list             list fingerprint modules and technologies
  httpxray fingerprints validate PATH... check technology catalogue files
  httpxray config init [PATH]            write a commented configuration file
  httpxray version                       show version and platform
  httpxray help [COMMAND]                show this text, or help on one command

Examples:
  httpxray scan.jsonl
  httpxray -o report scan.jsonl
  httpxray -oT report.html scan.jsonl
  httpxray -fingerprint scan.jsonl
  httpxray -min-severity medium -domain example.com scan.jsonl.gz
  httpxray -stdout jsonl -severity high,critical scan.jsonl | jq .url

Run "httpxray help analyze" for every flag.
Documentation: https://github.com/8GROPHY/HttpxRay/tree/main/docs
`

// Run executes the command line and returns the process exit code.
func Run(ctx context.Context, args []string, in io.Reader, out, errOut io.Writer) int {
	a := &app{ctx: ctx, in: in, out: out, errOut: errOut}
	code, err := a.dispatch(args)
	switch {
	case err == nil:
		return code
	case errors.Is(err, flag.ErrHelp):
		return exitOK
	case errors.Is(err, context.Canceled):
		fmt.Fprintln(errOut, "httpxray: interrupted")
		return exitError
	}
	fmt.Fprintf(errOut, "httpxray: %v\n", err)
	var ue usageError
	if errors.As(err, &ue) {
		fmt.Fprintln(errOut, `Run "httpxray help" for usage.`)
		return exitUsage
	}
	return exitError
}

func (a *app) dispatch(args []string) (int, error) {
	if len(args) == 0 {
		fmt.Fprint(a.errOut, usage)
		return exitUsage, nil
	}
	switch args[0] {
	case "help", "-h", "-help", "--help":
		if len(args) > 1 {
			return a.help(args[1])
		}
		fmt.Fprint(a.out, usage)
		return exitOK, nil
	case "version", "-version", "--version":
		fmt.Fprintf(a.out, "httpxray %s (%s, %s/%s)\n", version(), runtime.Version(), runtime.GOOS, runtime.GOARCH)
		return exitOK, nil
	case "analyze", "analyse":
		return a.analyze(args[1:])
	case "inspect":
		return exitOK, a.inspect(args[1:])
	case "rules":
		return exitOK, a.rules(args[1:])
	case "fingerprints":
		return exitOK, a.fingerprints(args[1:])
	case "config":
		return exitOK, a.config(args[1:])
	}
	return a.analyze(args)
}

func version() string {
	if Version != "dev" {
		return Version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && strings.HasPrefix(bi.Main.Version, "v") {
		return bi.Main.Version
	}
	return Version
}

// parseMixed parses flags that may come before, between or after arguments.
func parseMixed(fs *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, usageError{err}
		}
		if fs.NArg() == 0 {
			return rest, nil
		}
		// flag stops after "--"; everything that follows is an argument.
		if n := len(args) - fs.NArg(); n > 0 && args[n-1] == "--" {
			return append(rest, fs.Args()...), nil
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// listFlag collects comma-separated and repeated values.
type listFlag struct {
	to  *[]string
	set bool
}

func (l *listFlag) String() string { return "" }

func (l *listFlag) Set(v string) error {
	if !l.set { // the first use replaces the configured value
		*l.to, l.set = nil, true
	}
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*l.to = append(*l.to, p)
		}
	}
	return nil
}
