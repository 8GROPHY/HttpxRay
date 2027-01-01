# Features

What HTTPXRay does with a scan, in the order it happens.

## Reading

It recognises httpx JSONL, JSON, CSV and text output and bare URL lists by their
contents, also inside gzip files and in the UTF-16 that Windows PowerShell writes.
Damaged lines are counted and skipped. Files are streamed, so a scan may be larger than
memory. Details: [input formats](usage.md#input).

Records for the same URL are merged across files. The most detailed one wins, so you
can add an old text scan to a new JSON scan without losing anything.

## Response classes

Much of a large scan is not an application at all. Every response gets one class:

| Class | Meaning |
| --- | --- |
| `live` | A normal answer |
| `redirect` | Sends the visitor elsewhere |
| `auth` | Asks for credentials (401, 407) |
| `forbidden` | 403 without a sign of a WAF |
| `waf-challenge`, `blocked` | A CDN or WAF answered instead of the application |
| `placeholder`, `parked`, `maintenance` | Default, parking and maintenance pages |
| `third-party-tenant` | A page hosted by a service such as a status page |
| `not-found`, `client-error`, `server-error`, `rate-limited` | Errors, including "not found" pages sent with status 200 |
| `failed`, `unknown` | httpx recorded an error, or no status |

The class lowers the score of answers that say little, and rules use it: a hosted
status page titled "Grafana" is not reported as a Grafana console. Filter on it with
`-class` and `-exclude-class`.

## Detection

Signatures in YAML look at titles, headers, technologies, versions, hostnames, paths,
redirects, CNAMEs, certificates, favicon hashes and, if httpx recorded them, bodies.
Each says why it matters and what to check next. `httpxray rules list` shows them all,
and you can [write your own](signatures.md).

### Finding categories

| Category | Contains |
| --- | --- |
| `exposed-panel` | Administration consoles: CI, monitoring, databases, hypervisors |
| `remote-access` | VPNs, gateways and remote desktops |
| `authentication` | Logins, single sign-on, registration, password reset |
| `api` | API documentation, GraphQL, gateways |
| `exposure`, `information-disclosure` | Debug pages, directory listings, error details |
| `secrets` | Keys and tokens in URLs, headers or bodies |
| `takeover` | Names that point at a service nobody has claimed |
| `vulnerable-software` | Versions with a known, serious vulnerability |
| `outdated-software` | Versions that no longer get updates |
| `cloud-storage` | Buckets and blob stores |
| `origin` | Servers reachable without their CDN |
| `non-production`, `legacy`, `hostname`, `internal-naming` | What names reveal: test, old and internal systems |
| `interesting-path` | Paths worth a look by hand |
| `default-page` | Servers still showing their installation page |
| `technology` | Frameworks and platforms that change your approach |
| `outlier` | One-off applications on uniform domains |
| `correlation` | Combinations of the above |

## Correlation and comparison

**Correlations** combine findings on one asset or host. A Jenkins login is
interesting, and a test host is too; Jenkins on a test host deserves its own, higher
finding.

**Outliers** are found by comparing the answers within a domain. If 500 hosts show the
same page and one shows something else, that one is reported.

**Exposed origins** are pages that answer identically behind a CDN and from an address
outside it. The second address may bypass the CDN's protection.

## Comparing two scans

`-baseline old.jsonl` analyses the earlier scan with the same rules and then marks what
differs:

| Mark | Meaning |
| --- | --- |
| New host | The earlier scan does not hold the host at all |
| New address | The host is known, this port, path or scheme is not |
| Changed | The same address answers with another status or title, or answers for the first time |
| Gone | It answered before and is absent now. Only counted, since httpx leaves out hosts that do not answer. |
| New finding | No address of the host had this finding, or the address is new |

- Titles are compared without digits and hostnames, so counters and dates are no change.
- Rate-limited answers are never compared, because they describe the scan.
- Scope flags apply to both scans. Finding filters do not change what counts as new.
- Scan both times with the same httpx flags. Fields that only the later scan has lead to
  findings that are new to the report but not to the target.
- If the baseline is a list of hosts, only new hosts are marked, and every finding that
  needs a response is new.

## Severity, confidence and score

- **Severity** (`info` to `critical`) says how urgently to look.
- **Confidence** (`tentative`, `firm`, `certain`) says how sure the identification is.
  A hostname alone is always `tentative`.
- **Score** (0 to 100) ranks assets. Findings add up with diminishing returns. Blocked
  pages and answers shared by 50 or more hosts score lower. The
  [formula](architecture.md#scoring) is documented.

None of these is proof. HTTPXRay never contacts a target, so each finding is a lead to
check by hand.

## Technology inventory

Six modules turn the scan into one file per technology and port, with versions,
statistics and lists of vulnerability and data exposure indicators. See
[fingerprinting](fingerprinting.md).

## URL lists

`-results` writes one plain list of URLs per technology and finding category to a single
folder, to open quickly or to pass to another tool. See [URL lists](output.md#url-lists).

## Reports

An [HTML report](output.md#html) with statistics and charts, a text report to read, a
[Markdown checklist](output.md#markdown) for notes, CSV for spreadsheets, and JSON and JSONL
for programs. See
[report formats](output.md). Secrets are masked in all of them, formulas in CSV cells
are disarmed, and control characters from scanned pages are removed.

## Passive by construction

HTTPXRay opens local files and nothing else. The program contains no networking code,
and [a test](../passive_test.go) fails if any is ever linked in.
