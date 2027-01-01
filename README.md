<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
    <img src="assets/banner-light.svg" width="760" alt="HTTPXRay: see through your httpx scans, without touching a target">
  </picture>
</p>

<p align="center">
  <a href="https://github.com/8GROPHY/HttpxRay/actions/workflows/ci.yml"><img src="https://github.com/8GROPHY/HttpxRay/actions/workflows/ci.yml/badge.svg?branch=main" alt="Tests"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-MIT-101A2B" alt="MIT licence"></a>
  <img src="https://img.shields.io/badge/go-1.25%2B-101A2B" alt="Go 1.25 or newer">
  <img src="https://img.shields.io/badge/network%20requests-none-FFB224" alt="No network requests">
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#commands">Commands</a> ·
  <a href="#flags">Flags</a> ·
  <a href="docs/workflows.md">Workflows</a> ·
  <a href="docs/README.md">Documentation</a>
</p>

HTTPXRay turns the output of ProjectDiscovery's
[httpx](https://github.com/projectdiscovery/httpx) into a ranked, categorised
list of things worth a bug bounty hunter's time.

<p align="center">
  <a href="assets/demo.mp4"><img src="assets/demo.gif" width="760" alt="Demo: inspecting a scan, ranking its hosts, filtering for takeover candidates, comparing it with an earlier scan, listing technologies and saving reports with HTTPXRay"></a>
</p>

<p align="center"><sub>A one-minute tour on made-up data. Also available as an <a href="assets/demo.mp4">MP4 video</a>.</sub></p>

A large scan is mostly noise: block pages, parked names, thousands of copies of
the same error. HTTPXRay reads the file you already have and tells you which
hosts are login portals, exposed consoles, takeover candidates, outdated
servers, test systems or one-off applications, why it thinks so, and what to
check next.

**It is 100% passive.** HTTPXRay reads local files and writes local files. It
never sends HTTP, DNS or any other traffic, and it could not if it wanted to:
the program is built without Go's networking packages, and
[a test](passive_test.go) fails the build if one is ever linked.

## Features

- Reads httpx JSONL, JSON, CSV and plain text, and bare URL lists. Gzip and the
  UTF-16 files that Windows PowerShell writes work too.
- More than 200 signatures in readable YAML, covering panels, VPNs and edge
  devices, login flows, APIs, exposures, takeovers, secrets, old software,
  cloud storage and hostname patterns.
- Technology inventory: six fingerprint modules sort everything a scan reveals into
  one file per technology, with versions, web servers, ports, and separate lists of
  vulnerability and data exposure indicators.
- Plain URL lists for your other tools: `-results` writes `php-urls.txt`, `jenkins-urls.txt`,
  `takeover-urls.txt` and so on, one file per technology and finding category.
- Your own rules, with regex, word, version-range, status and numeric matchers.
- Recognises what kind of answer a host gave (real page, WAF challenge, parked,
  placeholder, soft 404) and lets that shape rules and scores.
- Correlation: an admin panel on a test host outranks either fact alone. It also
  finds pages served both behind and outside a CDN, and unique applications on
  otherwise uniform domains.
- Compares a scan with an earlier one and shows only what is new: hosts, addresses,
  changed answers and findings.
- Reads a programme's scope from a file, exclusions included.
- Merges duplicates across files and keeps the record with the most detail.
- Severity, confidence and a 0-100 score, with filters for all of them.
- Reports in JSON, JSONL, CSV and text, a Markdown checklist for your notes, and a
  single-file HTML report with statistics, charts and a way to tick off what you have
  checked. Secrets are masked by default.
- Fast: a scan of about 400,000 records takes 5 to 7 seconds on a
  four-core desktop, using about 300 MB of memory. With the technology inventory
  it takes 15 to 25 seconds and about 800 MB.

## Install

Download a program for Windows, macOS, Linux or FreeBSD from
[Releases](https://github.com/8GROPHY/HttpxRay/releases), or install it with Go 1.25 or
newer:

```sh
go install github.com/8GROPHY/httpxray/cmd/httpxray@latest
```

To build from a checkout of this repository:

```sh
go build -trimpath -o bin/ ./cmd/httpxray
```

On Windows, `powershell -File scripts/build.ps1` does the same. To build for
every platform, use `scripts/build.sh` or `scripts/build.ps1 -All`.

## Quick start

```sh
# Record a scan with as much passive evidence as possible
httpx -l hosts.txt -json -irh -favicon -tls-grab -o scan.jsonl

# Read the summary in the terminal
httpxray scan.jsonl

# Write every report to a directory: open report/httpxray.html first
httpxray -o report scan.jsonl

# Write only the HTML report
httpxray -oT report.html scan.jsonl

# One list of URLs per technology and finding category
httpxray -results results scan.jsonl

# Next week: what is new since the last scan?
httpxray -baseline scan.jsonl -only-new new-scan.jsonl

# Only ask what is running: technologies, versions, servers and ports
httpxray -fingerprint scan.jsonl
```

Try it on the synthetic data in this repository:

```sh
httpxray testdata/sample.jsonl
```

This is part of the result. All hosts in it are made up.

<p align="center"><img src="assets/terminal.svg" width="760" alt="HTTPXRay output for a synthetic scan: assets ranked by score, each with its reasons"></p>

## Common tasks

```sh
# Only strong leads on one programme
httpxray -domain example.com -min-severity medium -min-confidence firm scan.jsonl

# Takeover candidates as a plain URL list
httpxray -q -stdout urls -category takeover scan.jsonl

# Stay inside a programme's scope, listed in a file
httpxray -scope scope.txt scan.jsonl

# Ignore rate-limited answers and placeholder pages
httpxray -exclude-status 429 -exclude-class placeholder,waf-challenge scan.jsonl

# Merge several files; the most detailed record for each URL wins
httpxray -o report scan.jsonl older-scan.txt subdomains.txt

# Add your own signatures
httpxray -signatures examples/signatures/custom.yaml scan.jsonl

# See what a file contains and which httpx flags would add more
httpxray inspect scan.jsonl

# Fail a pipeline when something critical appears (exit code 3)
httpxray -q -fail-on critical scan.jsonl
```

## Watch for changes

New hosts and changed answers are where bugs are still unclaimed. Keep your last scan and
compare the next one with it:

```sh
httpxray -baseline last-week.jsonl -only-new -o report today.jsonl
```

```text
Since the baseline  3 new hosts, 0 new addresses on known hosts, 1 changed, 1 gone, 13 new findings

- https://jenkins.dev.example.com/ [200] Dashboard [Jenkins] (new host)
- https://files.example.com/ [200] Index of / (was [403] 403 Forbidden)
```

[How the comparison works](docs/features.md#comparing-two-scans) ·
[Use it in a pipeline](docs/workflows.md#watch-a-programme)

## HTML report

```sh
httpxray -oT report.html scan.jsonl
```

<p align="center"><img src="assets/html-report.png" width="760" alt="HTML report for a synthetic scan: menu, findings by severity, key figures and the URLs to start with"></p>

One file to open in a browser, print or share. It holds every URL of the scan, and every
number is a link: go from a chart to a technology, web server, service, port or finding, and on to
its URLs and subdomains. Search all of it with words such as `tech:nginx status:403`, and filter by
severity, category and tag. Tick off URLs as you check them; the marks carry over to your next report. It loads nothing from
the network. [Report formats](docs/output.md#html) describes every view.

## Fingerprinting

`-fingerprint` takes httpx output files and reports what runs on them. Six modules
read technologies, server headers, catalogue rules, networks, WordPress data and CPEs.

```sh
httpxray -fingerprint scan.jsonl                  # print the report
httpxray -fingerprint -o report scan.jsonl        # write one file per technology
httpxray -q -fingerprint -stdout csv scan.jsonl   # one row per asset, for other tools
```

With `-o DIR`, here and in a normal run, the inventory goes to `DIR/fingerprints`:

```text
fingerprints/
  report.txt                     statistics, servers, versions, ports, indicators
  fingerprints.json              the same counts for other programs
  assets.csv                     every asset with its servers and technologies
  technologies/
    web-servers/nginx.txt        one list of assets per technology
    devops-monitoring/jenkins.txt
    unconfirmed/...              guesses by httpx that nothing else supports
  ports/8080-http.txt            assets per port
  indicators/
    vulnerabilities.csv          old versions, dangling names, open installers
    data-exposure.csv            secrets, debug pages, listings, internal names
```

[Fingerprinting](docs/fingerprinting.md) explains the modules and how to add your own
technologies and ports.

## URL lists

```sh
httpxray -results results scan.jsonl
```

```text
results/
  php-urls.txt              one file per technology
  java-urls.txt
  jenkins-urls.txt
  exposed-panel-urls.txt    one file per finding category
  takeover-urls.txt
  _index.json               what each file holds, with counts
```

Each file holds one URL per line, without duplicates, ready for other tools. Files appear
only for what the scan contains. [Details](docs/output.md#url-lists)

## Commands

| Command | Purpose |
| --- | --- |
| `httpxray [analyze] [flags] FILE...` | Analyse httpx output. `-` reads standard input. |
| `httpxray -fingerprint [flags] FILE...` | Identify technologies, servers and ports only. |
| `httpxray inspect FILE...` | Show format, record counts and field coverage, and which httpx flags would help. |
| `httpxray rules list [filters]` | List detection rules. Filters: `-category`, `-tag`, `-min-severity`. |
| `httpxray rules show ID...` | Show rules in full. Globs such as `"panel-*"` work. |
| `httpxray rules validate PATH...` | Check your signature files. |
| `httpxray fingerprints list` | List fingerprint modules and known technologies. |
| `httpxray fingerprints validate PATH...` | Check your technology catalogue files. |
| `httpxray config init [PATH]` | Write a commented configuration file. |
| `httpxray version` | Show version and platform. |
| `httpxray help [COMMAND]` | Show help. `httpxray help analyze` lists every flag. |

Exit codes: 0 success, 1 error, 2 wrong usage, 3 `-fail-on` matched.

## Flags

Flags work before or after the file names. Lists may be comma-separated or repeated.
The [command line reference](docs/cli.md) explains each one with an example.

**Input**

| Flag | Meaning |
| --- | --- |
| `-config FILE` | Read settings from this YAML file; flags override it. |
| `-input-format STRING` | Auto, jsonl, json, csv or txt (default auto). |
| `-text-fields ORDER` | Order of the brackets in text input, e.g. status,title,tech. |
| `-workers INT` | Parallel workers, 0 for one per CPU. |

**Output**

| Flag | Meaning |
| --- | --- |
| `-o DIRECTORY` | Write reports to this directory. |
| `-oT FILE` | Write an HTML report with statistics and charts to this file, e.g. report.html. |
| `-results DIRECTORY` | Write one list of URLs per technology and finding category to this directory, e.g. results. |
| `-name NAME` | Base name of the report files (default httpxray). |
| `-format FORMATS` | Report formats for `-o`: json,jsonl,csv,txt,md,html (default all). |
| `-stdout FORMAT` | Print one report format instead of the text summary; also urls. |
| `-max-per-group INT` | Assets shown per group in text, 0 for all (default 10). |
| `-max-groups INT` | Groups shown in text, 0 for all (default 200). |
| `-show-secrets` | Do not mask secrets in reports. |
| `-q` | Print nothing but errors and `-stdout` output. |
| `-no-color` | Disable colours. |
| `-fail-on SEVERITY` | Exit with code 3 when a finding has at least this severity. |

**Scope: which records to analyse**

| Flag | Meaning |
| --- | --- |
| `-scope FILES` | Only analyse the domains in these files, one per line; "!" excludes. |
| `-domain DOMAINS` | Only analyse these domains and their subdomains, or host globs. |
| `-exclude-domain DOMAINS` | Skip these domains. |
| `-status CODES` | Only analyse these status codes, e.g. 200,300-399,4xx. |
| `-exclude-status CODES` | Skip these status codes. |
| `-class CLASSES` | Only analyse these response classes, e.g. live,auth. |
| `-exclude-class CLASSES` | Skip these response classes. |

**Comparison with an earlier scan**

| Flag | Meaning |
| --- | --- |
| `-baseline FILES` | Compare with these earlier httpx output files and mark what is new. |
| `-only-new` | Only report findings that `-baseline` does not have. |

**Filters: which findings to report**

| Flag | Meaning |
| --- | --- |
| `-severity SEVERITIES` | Only report these severities. |
| `-min-severity SEVERITY` | Lowest severity to report (default info). |
| `-min-confidence STRING` | Tentative, firm or certain (default tentative). |
| `-min-score SCORE` | Lowest asset score to report, 0-100. |
| `-category CATEGORIES` | Only report these categories. |
| `-exclude-category CATEGORIES` | Hide these categories. |
| `-tag TAGS` | Only report findings with any of these tags. |
| `-exclude-tag TAGS` | Hide findings with any of these tags. |
| `-rule IDS` | Only report these rule IDs (globs allowed). |
| `-exclude-rule IDS` | Hide these rule IDs (globs allowed). |

**Fingerprinting**

| Flag | Meaning |
| --- | --- |
| `-fingerprint` | Only fingerprint the files: print the technology report, or write it with `-o`. |
| `-fingerprint-modules MODULES` | Fingerprint modules to run: tech,server,rules,network,wordpress,cpe (default all). |
| `-fingerprint-files FILES` | Add technology catalogue files or directories. |
| `-no-fingerprints` | Leave the technology inventory out of `-o`, `-oT` and `-results`. |

**Signatures and analysis**

| Flag | Meaning |
| --- | --- |
| `-signatures FILES` | Add signature files or directories. |
| `-no-builtin` | Do not load the built-in signatures. |
| `-no-outliers` | Skip the outlier analysis. |
| `-no-origins` | Skip the exposed-origin analysis. |

## Reading the results

- **Severity** (info to critical) is how urgently to look. Nothing is verified
  against the target, so it is a triage priority and not a confirmed bug.
- **Confidence** (tentative, firm, certain) is how sure the evidence makes the
  identification.
- **Score** (0-100) ranks assets. It adds up findings with diminishing returns,
  then lowers the result for blocked or missing pages and for answers that
  dozens of hosts share.

## Documentation

- [Workflows](docs/workflows.md): recipes from first scan to pipelines
- [Command line reference](docs/cli.md): every command and flag with an example
- [Features](docs/features.md): what is detected and how it is ranked
- [Fingerprinting](docs/fingerprinting.md): modules, technologies, ports, indicators
- [Usage and configuration](docs/usage.md): input formats, filters, configuration file
- [Report formats](docs/output.md): every output file
- [Writing signatures](docs/signatures.md): your own rules and technologies
- [Architecture](docs/architecture.md), [visual identity](docs/brand.md),
  [contributing](CONTRIBUTING.md) and [security policy](SECURITY.md)

## Responsible use

Analyse only data you are allowed to hold, and follow each programme's rules
when you check a finding by hand.

## Licence

[MIT](LICENSE). Third-party material is listed in [NOTICE](NOTICE). HTTPXRay is
independent and not affiliated with ProjectDiscovery.
