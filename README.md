# HTTPXRay

HTTPXRay turns the output of ProjectDiscovery's
[httpx](https://github.com/projectdiscovery/httpx) into a ranked, categorised
list of things worth a bug bounty hunter's time.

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
- Your own rules, with regex, word, version-range, status and numeric matchers.
- Recognises what kind of answer a host gave (real page, WAF challenge, parked,
  placeholder, soft 404) and lets that shape rules and scores.
- Correlation: an admin panel on a test host outranks either fact alone. It also
  finds pages served both behind and outside a CDN, and unique applications on
  otherwise uniform domains.
- Merges duplicates across files and keeps the record with the most detail.
- Severity, confidence and a 0-100 score, with filters for all of them.
- Reports in JSON, JSONL, CSV and text. Secrets are masked by default.
- Fast: a scan of about 400,000 records takes 5 to 7 seconds on a
  four-core desktop, using about 300 MB of memory. With the technology inventory
  it takes 15 to 25 seconds and about 800 MB.

## Install

With Go 1.25 or newer, from a checkout of this repository:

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

# Write report/httpxray.json, .jsonl, .csv and .txt, and the technology
# inventory in report/fingerprints
httpxray -o report scan.jsonl
```

Try it on the synthetic data in this repository:

```sh
httpxray testdata/sample.jsonl
```

Part of the output:

```text
Look at these first
-------------------
 87  https://test.example.com/ [200] phpinfo()  (phpinfo() output; Information exposure on a non-production host; End-of-life PHP)
 81  https://jenkins.dev.example.com/ [200] Dashboard [Jenkins]  (Jenkins; Management interface on a non-production host; Non-production host)
 79  https://db.example.com/ [200] phpMyAdmin  (phpMyAdmin; Management interface on outdated software; End-of-life PHP)
 65  https://promo.example.com/ [404] 404 Not Found  (S3 bucket does not exist; Unclaimed service fingerprint in body)
```

## Common tasks

```sh
# Only strong leads on one programme
httpxray -domain example.com -min-severity medium -min-confidence firm scan.jsonl

# Takeover candidates as a plain URL list
httpxray -q -stdout jsonl -category takeover scan.jsonl | jq -r .url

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

## Technology inventory

With `-o DIR`, HTTPXRay also writes `DIR/fingerprints`:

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

Use `-no-fingerprints` to skip it. The [output reference](docs/output.md#technology-inventory)
explains each file, and [your own catalogue](docs/signatures.md#technology-catalogue)
can add technologies, versions and ports.

## Commands

| Command | Purpose |
| --- | --- |
| `httpxray [analyze] [flags] FILE...` | Analyse files. `-` reads standard input. |
| `httpxray inspect FILE...` | Show format, record counts and field coverage. |
| `httpxray rules list` | List rules. Filters: `-category`, `-tag`, `-min-severity`. |
| `httpxray rules show ID...` | Show rules in full. Globs work. |
| `httpxray rules validate PATH...` | Check signature files. |
| `httpxray fingerprints list` | List fingerprint modules and known technologies. |
| `httpxray fingerprints validate PATH...` | Check technology catalogue files. |
| `httpxray config init [PATH]` | Write a commented configuration file. |

`httpxray analyze -h` lists every flag. Exit codes: 0 success, 1 error, 2 wrong
usage, 3 `-fail-on` matched.

## Reading the results

- **Severity** (info to critical) is how urgently to look. Nothing is verified
  against the target, so it is a triage priority and not a confirmed bug.
- **Confidence** (tentative, firm, certain) is how sure the evidence makes the
  identification.
- **Score** (0-100) ranks assets. It adds up findings with diminishing returns,
  then lowers the result for blocked or missing pages and for answers that
  dozens of hosts share.

## Documentation

- [Usage and configuration](docs/usage.md)
- [Writing signatures](docs/signatures.md)
- [Report formats](docs/output.md)
- [Architecture](docs/architecture.md)
- [Contributing](CONTRIBUTING.md) and [security policy](SECURITY.md)

## Responsible use

Analyse only data you are allowed to hold, and follow each programme's rules
when you check a finding by hand.

## Licence

[MIT](LICENSE). Third-party material is listed in [NOTICE](NOTICE). HTTPXRay is
independent and not affiliated with ProjectDiscovery.
