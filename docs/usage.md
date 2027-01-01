# Usage and configuration

## Input

| Format | Notes |
| --- | --- |
| `jsonl` | `httpx -json`. The best input: every field is labelled. Output of old releases with names such as `status-code` works too. |
| `json` | One array of records, or pretty-printed objects. |
| `csv` | `httpx -csv`. Columns are matched by name. |
| `txt` | `httpx -sc -title -td` and similar, with or without colours, or one URL or hostname per line. |

The format is detected from the file's contents; `-input-format` overrides it.
Files may be gzip-compressed and encoded as UTF-8 or UTF-16. Damaged lines are
counted and skipped.

### Text input

httpx's text output does not label its brackets and leaves out empty ones, so
HTTPXRay recognises each by shape and position. Titles that look like a
technology, or plain numbers, can be misread. When that matters, name the order:

```sh
httpxray -text-fields status,title,tech scan.txt
```

Names: `status`, `location`, `method`, `length`, `type`, `title`, `server`, `ip`,
`cname`, `cdn`, `time`, `tech`, `favicon`, `jarm`, `lines`, `words`, `skip`.

### Which httpx flags help

HTTPXRay can only judge what httpx recorded. The report ends with the flags that
would have helped. The most useful are `-irh` (headers), `-favicon`,
`-tls-grab`, and `-irr` (full responses, needed for secrets and most takeover
fingerprints; the files become large).

### Several files

Records are merged by URL after normalising case, default ports and empty paths.
The most detailed record wins: JSON, then CSV, then text. A bare hostname is
dropped when any file holds a response for that host.

## Filters

Scope flags decide what is analysed: `-scope`, `-domain`, `-exclude-domain`, `-status`,
`-exclude-status`, `-class`, `-exclude-class`.

Finding flags decide what is reported: `-severity`, `-min-severity`,
`-min-confidence`, `-min-score`, `-category`, `-tag`, `-rule`, and
`-exclude-category`, `-exclude-tag`, `-exclude-rule`.

`-only-new` reports only what an earlier scan, given with `-baseline`, does not have.

Lists may be comma-separated or repeated. Domains cover their subdomains; a
value with `*` is matched against the whole host. Statuses accept `200`,
`300-399` and `4xx`. Scores are computed before findings are filtered, so a
filter never changes an asset's score.

Response classes: `live`, `redirect`, `auth`, `forbidden`, `not-found`,
`rate-limited`, `client-error`, `server-error`, `failed`, `unknown`, and those
set by signatures: `waf-challenge`, `blocked`, `placeholder`, `parked`,
`maintenance`, `third-party-tenant`.

## Output

Without `-o`, a text summary goes to the terminal. With `-o DIR`, reports are
written to the directory and a short summary is printed. `-stdout FORMAT` prints
one report instead of the summary. Progress and timing go to standard error.
Files are replaced atomically.

`-results DIR` writes one plain list of URLs per technology and finding category.

`-max-per-group` and `-max-groups` shorten the text report only.

`-o` also writes a technology inventory to `DIR/fingerprints`. `-no-fingerprints`
skips it, `-fingerprint-modules tech,server` runs only some of the modules, and
`-fingerprint-files` adds your own catalogue. A new run deletes the files the last
one listed in `fingerprints.json` and leaves any others in place.

Scope flags apply to the inventory. Finding filters do not, except in its lists of
indicators.

Keys and tokens in a query string are recognised by their form (AWS, Google, GitHub, Slack,
Stripe, JWT) or by the name of the parameter, such as `api_key` or `client_secret`. Secrets, and the query strings of URLs that hold them, are masked unless
`-show-secrets` is given.

## Configuration file

`httpxray config init` writes a commented file; the same text is in
[examples/httpxray.yaml](../examples/httpxray.yaml). Load it with `-config`.
HTTPXRay never loads one on its own. Flags override the file, and a list flag
replaces the file's list. Unknown keys are errors.

Two sections have no flag:

```yaml
signatures:
  disable: [host-mail, "tech-*"]
  severity: {panel-grafana: high, "host-*": info}   # the longest pattern wins

suppress:
  - rule: panel-grafana
    host: metrics.example.com
    note: intentionally public
```

Paths of signatures, catalogues, scope files and baselines are relative to the file.

## Performance

Files are streamed, never loaded whole. Memory grows with the number of unique
URLs (a few dozen bytes each) and with the assets that have findings. Use
`-workers` to limit CPU use.

`-baseline` reads both scans one after the other, which doubles the time. It remembers a few
dozen bytes per address of the earlier one.

The technology inventory keeps every asset in memory, about 2 KB each at the peak,
and writes one file per technology, which takes most of the extra time. Use
`-no-fingerprints` when you only need the findings.
