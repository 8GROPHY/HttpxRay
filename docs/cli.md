# Command line reference

Every command and every flag, with an example. The examples use
`testdata/sample.jsonl`, a synthetic scan in this repository, so you can run them as
they are. Replace it with your own file.

- [Commands](#commands)
- [Input flags](#input-flags)
- [Output flags](#output-flags)
- [Scope flags](#scope-flags)
- [Comparison flags](#comparison-flags)
- [Filter flags](#filter-flags)
- [Fingerprinting flags](#fingerprinting-flags)
- [Signature and analysis flags](#signature-and-analysis-flags)
- [Exit codes](#exit-codes)

**Conventions.** Flags may come before or after the file names, and with one dash or
two. Flags that take a list accept commas or repetition: `-tag vpn,panel` equals
`-tag vpn -tag panel`. A flag overrides the same setting in the
[configuration file](usage.md#configuration-file), whose key is given in brackets.

## Commands

### `httpxray [analyze] [flags] FILE...`

Analyses one or more httpx output files. The word `analyze` is optional. `-` reads
standard input. Without `-o` it prints a summary; with `-o` it also writes reports.

```sh
httpxray testdata/sample.jsonl
httpxray -o report testdata/sample.jsonl testdata/urls.txt
cat testdata/sample.jsonl | httpxray -
```

### `httpxray -fingerprint [flags] FILE...`

Answers only "what is running here?": technologies, versions, web servers, ports and
indicators, without the ranked findings. See [`-fingerprint`](#-fingerprint).

```sh
httpxray -fingerprint testdata/sample.jsonl
```

### `httpxray inspect [flags] FILE...`

Shows each file's detected format, how many records are damaged or duplicated, and how
often each field is filled, followed by httpx flags that would add evidence. Run it
first on a file you do not know. It accepts `-input-format` and `-text-fields`.

```sh
httpxray inspect testdata/sample.jsonl
```

### `httpxray rules list [flags]`

Lists detection rules with category, severity and confidence. Flags: `-category`,
`-tag`, `-min-severity`, `-signatures`, `-no-builtin`.

```sh
httpxray rules list -category takeover
httpxray rules list -tag vpn -min-severity medium
```

### `httpxray rules show [flags] ID...`

Prints rules in full. IDs may be globs. Flags: `-signatures`, `-no-builtin`.

```sh
httpxray rules show panel-jenkins
httpxray rules show "takeover-*"
```

### `httpxray rules validate PATH...`

Checks [signature files](signatures.md) or directories and names the file and rule of
any mistake.

```sh
httpxray rules validate examples/signatures/custom.yaml
```

### `httpxray fingerprints list`

Lists the fingerprint modules and every technology in the catalogue by category.

```sh
httpxray fingerprints list
```

### `httpxray fingerprints validate PATH...`

Checks [technology catalogue files](signatures.md#technology-catalogue).

```sh
httpxray fingerprints validate examples/fingerprints/custom.yaml
```

### `httpxray config init [PATH]`

Writes a commented configuration file with every default, `httpxray.yaml` unless you
name another. It never overwrites a file.

```sh
httpxray config init my-settings.yaml
```

### `httpxray version`

Prints the version, the Go release and the platform.

```sh
httpxray version
```

### `httpxray help [COMMAND]`

Prints an overview, or help on one command. `COMMAND -h` does the same.

```sh
httpxray help
httpxray help analyze
```

## Input flags

### `-config`

`-config FILE` reads settings from a YAML file. HTTPXRay never loads one on its own.

```sh
httpxray -config examples/httpxray.yaml testdata/sample.jsonl
```

### `-input-format`

`auto` (default), `jsonl`, `json`, `csv` or `txt`. The format is recognised from the
file's contents, so this is only needed when that goes wrong. [`input.format`]

```sh
httpxray -input-format csv testdata/sample.csv
```

### `-text-fields`

Names the order of the brackets in httpx's text output, which does not label them.
Names: `status`, `location`, `method`, `length`, `type`, `title`, `server`, `ip`,
`cname`, `cdn`, `time`, `tech`, `favicon`, `jarm`, `lines`, `words`, `skip`.
[`input.text_fields`]

```sh
httpxray -text-fields status,title,tech scan.txt
```

### `-workers`

Number of parallel workers; `0` (default) means one per CPU. Lower it to leave the
computer free for other work. The results do not depend on it. [`workers`]

```sh
httpxray -workers 2 testdata/sample.jsonl
```

## Output flags

### `-o`

`-o DIR` writes reports in every [format](#-format) to a directory, which is created if
needed, and the
[technology inventory](output.md#technology-inventory) to `DIR/fingerprints`.
Start with `DIR/httpxray.html`. HTTPXRay stops if a report would replace an input file.
[`output.dir`]

```sh
httpxray -o report testdata/sample.jsonl
```

### `-oT`

`-oT FILE` writes an [HTML report](output.md#html) with statistics and charts on the
findings, the scan and its targets. The name must end in `.html` or `.htm`, so that a
forgotten name cannot overwrite a scan. It works alone or together with `-o`, and filters
apply. [`output.html`]

```sh
httpxray -oT report.html testdata/sample.jsonl
httpxray -o report -oT report/summary.html testdata/sample.jsonl
```

### `-results`

`-results DIR` writes [lists of URLs](output.md#url-lists) to one directory, one file per
detected technology and per finding category, such as `php-urls.txt` and
`takeover-urls.txt`. It works alone or together with `-o`, `-oT` and `-fingerprint`.
Filters apply to the finding categories and not to the technologies. A new run replaces the
lists of the last one and leaves your own files alone. [`output.results`]

```sh
httpxray -results results testdata/sample.jsonl
httpxray -results results -min-severity medium testdata/sample.jsonl
```

### `-name`

Base name of the report files, `httpxray` by default. Use it to keep several reports
in one directory. The technology inventory always goes to `fingerprints`.
[`output.name`]

```sh
httpxray -o report -name january testdata/sample.jsonl
```

### `-format`

Report formats to write with `-o`: `json`, `jsonl`, `csv`, `txt`, `md`, `html`. Default: all.
[`output.formats`]

```sh
httpxray -o report -format csv,txt testdata/sample.jsonl
```

### `-stdout`

Prints one complete report to standard output instead of the summary: `json`, `jsonl`,
`csv`, `txt`, `md` or `html`, or `urls` for one address per line. With `-fingerprint`: `json`, `csv` or `txt`. Made for pipes.

```sh
httpxray -q -stdout urls -category takeover testdata/sample.jsonl
httpxray -q -stdout jsonl testdata/sample.jsonl | jq -r .title
```

### `-max-per-group`

Assets shown per group in text output; `10` by default, `0` for all. Other formats are
always complete. [`output.max_per_group`]

```sh
httpxray -max-per-group 3 testdata/sample.jsonl
```

### `-max-groups`

Groups shown in text output; `200` by default, `0` for all. [`output.max_groups`]

```sh
httpxray -max-groups 20 testdata/sample.jsonl
```

### `-show-secrets`

Prints secrets in full. By default they are masked everywhere, including in URLs and
titles; plain URL lists leave out the query string instead. Think before sharing a report made with this flag. [`output.show_secrets`]

```sh
httpxray -show-secrets -category secrets testdata/sample.jsonl
```

### `-q`

Quiet: prints only errors and what `-stdout` asks for.

```sh
httpxray -q -o report testdata/sample.jsonl
```

### `-no-color`

Turns colours off. They are also off when output is not a terminal, and when the
environment variable `NO_COLOR` is set.

```sh
httpxray -no-color testdata/sample.jsonl
```

### `-fail-on`

Exits with code 3 if a reported finding has at least this severity. Filters apply
first. Useful in scripts.

```sh
httpxray -q -fail-on critical testdata/sample.jsonl
```

## Scope flags

Scope decides which **records** are analysed. Anything outside it is ignored
everywhere, including the technology inventory.

### `-scope`

`-scope FILE` reads the scope from a text file with one domain, host, IP address or
pattern per line. `!` in front excludes, and `#` starts a comment. The forms are those of
`-domain`, and a URL counts as its host. An entry that cannot be kept exactly, such as a
network range or a URL with a path, is an error, so that the scope never grows or shrinks
unnoticed. Entries add to `-domain` and `-exclude-domain`. [`scope.files`]

```text
example.com
*.api.example.net
!status.example.com    # hosted by a third party
```

```sh
httpxray -scope examples/scope.txt testdata/sample.jsonl
```

### `-domain`

Only these domains and their subdomains. A value with `*` is compared with the whole
host. [`scope.domains`]

```sh
httpxray -domain example.com testdata/sample.jsonl
httpxray -domain "*.internal.example.com" testdata/sample.jsonl
```

### `-exclude-domain`

Skips domains, in the same form. It wins over `-domain`. [`scope.exclude_domains`]

```sh
httpxray -exclude-domain status.example.com testdata/sample.jsonl
```

### `-status`

Only these status codes: single codes, ranges or classes. [`scope.status`]

```sh
httpxray -status 200,300-399,401 testdata/sample.jsonl
```

### `-exclude-status`

Skips these status codes. [`scope.exclude_status`]

```sh
httpxray -exclude-status 429,5xx testdata/sample.jsonl
```

### `-class`

Only these [response classes](features.md#response-classes). [`scope.classes`]

```sh
httpxray -class live,auth testdata/sample.jsonl
```

### `-exclude-class`

Skips these response classes. [`scope.exclude_classes`]

```sh
httpxray -exclude-class placeholder,parked,waf-challenge testdata/sample.jsonl
```

## Comparison flags

### `-baseline`

`-baseline FILE` compares the input with an earlier scan and marks new hosts, new
addresses, changed answers and new findings in every report. Several files count as one
scan. Any [input format](usage.md#input) works, also a plain list of hosts. See
[comparing two scans](features.md#comparing-two-scans). It cannot be combined with
`-fingerprint`. [`compare.baseline`]

```sh
httpxray -baseline testdata/sample.txt testdata/sample.jsonl
```

### `-only-new`

Reports only findings that the baseline does not have. With `-fail-on`, a script hears
about news and nothing else. Other filters apply too. [`compare.only_new`]

```sh
httpxray -baseline testdata/sample.jsonl -only-new testdata/sample.jsonl testdata/urls.txt
```

## Filter flags

Filters decide which **findings** are reported. Scores are computed before filtering,
so a filter never changes an asset's score. Filters do not change the technology
inventory, except its lists of indicators.

### `-severity`

Only these severities: `info`, `low`, `medium`, `high`, `critical`.

```sh
httpxray -severity high,critical testdata/sample.jsonl
```

### `-min-severity`

The lowest severity to report; `info` by default. [`filter.min_severity`]

```sh
httpxray -min-severity medium testdata/sample.jsonl
```

### `-min-confidence`

`tentative` (default), `firm` or `certain`. `firm` hides guesses that rest on a
hostname alone. [`filter.min_confidence`]

```sh
httpxray -min-confidence firm testdata/sample.jsonl
```

### `-min-score`

The lowest asset [score](features.md#severity-confidence-and-score) to report, 0 to
100. [`filter.min_score`]

```sh
httpxray -min-score 60 testdata/sample.jsonl
```

### `-category`

Only these [categories](features.md#finding-categories). [`filter.categories`]

```sh
httpxray -category takeover,exposure testdata/sample.jsonl
```

### `-exclude-category`

Hides these categories. [`filter.exclude_categories`]

```sh
httpxray -exclude-category technology,hostname testdata/sample.jsonl
```

### `-tag`

Only findings with any of these tags. `httpxray rules show ID` prints a rule's tags.
[`filter.tags`]

```sh
httpxray -tag ci-cd,vpn testdata/sample.jsonl
```

### `-exclude-tag`

Hides findings with any of these tags. [`filter.exclude_tags`]

```sh
httpxray -exclude-tag login testdata/sample.jsonl
```

### `-rule`

Only these rule IDs; globs work. [`filter.rules`]

```sh
httpxray -rule "panel-*" testdata/sample.jsonl
```

### `-exclude-rule`

Hides these rule IDs; globs work. To hide a rule on one host only, use
[`suppress`](usage.md#configuration-file). [`filter.exclude_rules`]

```sh
httpxray -exclude-rule "host-*" testdata/sample.jsonl
```

## Fingerprinting flags

### `-fingerprint`

Fingerprints the input files and nothing else. They can be in any
[input format](usage.md#input).

- Alone, it prints the full technology report.
- With `-o DIR`, it writes only `DIR/fingerprints` and prints statistics, ports and
  web servers.
- With `-stdout json` or `-stdout csv`, it prints the counts or one row per asset for
  other programs.

```sh
httpxray -fingerprint testdata/sample.jsonl
httpxray -fingerprint -o report testdata/sample.jsonl testdata/sample.txt
httpxray -q -fingerprint -stdout csv testdata/sample.jsonl
```

### `-fingerprint-modules`

Runs only some of the [modules](fingerprinting.md#modules): `tech`, `server`, `rules`,
`network`, `wordpress`, `cpe`. Default: all. [`fingerprint.modules`]

```sh
httpxray -fingerprint -fingerprint-modules server,rules testdata/sample.jsonl
```

### `-fingerprint-files`

Adds technology catalogue files or directories of your own. They win over the built-in
catalogue. [`fingerprint.paths`]

```sh
httpxray -fingerprint -fingerprint-files examples/fingerprints/custom.yaml testdata/sample.jsonl
```

### `-no-fingerprints`

Leaves the technology inventory out of `-o` and `-oT`, and the technologies out
of `-results`. Runs faster and needs less memory. It
cannot be combined with `-fingerprint`. [`fingerprint.enabled`]

```sh
httpxray -o report -no-fingerprints testdata/sample.jsonl
```

## Signature and analysis flags

### `-signatures`

Adds [signature files](signatures.md) or directories. A rule that reuses a built-in ID
replaces it. [`signatures.paths`]

```sh
httpxray -signatures examples/signatures/custom.yaml testdata/sample.jsonl
```

### `-no-builtin`

Uses only the signatures given with `-signatures`. [`signatures.builtin`]

```sh
httpxray -no-builtin -signatures examples/signatures/custom.yaml testdata/sample.jsonl
```

### `-no-outliers`

Skips the search for unique pages on otherwise uniform domains.
[`analysis.outliers`]

```sh
httpxray -no-outliers testdata/sample.jsonl
```

### `-no-origins`

Skips the search for pages served both behind and outside a CDN. [`analysis.origins`]

```sh
httpxray -no-origins testdata/sample.jsonl
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success, whether or not anything was found |
| 1 | An error, such as an unreadable file |
| 2 | Wrong usage, such as an unknown flag |
| 3 | `-fail-on` matched |
