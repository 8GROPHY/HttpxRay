# Report formats

All formats hold the same findings after filters. The text and HTML reports shorten long
lists; the others are complete.

## JSON

One document:

| Key | Content |
| --- | --- |
| `tool`, `version`, `schema_version`, `generated_at` | Provenance. `schema_version` changes when the layout does. |
| `inputs` | File, detected format and size |
| `summary` | Counts of records, assets, duplicates and findings, by severity, category, status and class; top domains and technologies; field coverage; hints |
| `rules` | Every rule that matched, with description, next steps and references |
| `response_clusters` | The 100 largest sets of hosts on one domain that gave the same answer |
| `groups` | Findings grouped by rule and registrable domain: `rule`, `domain`, `score`, `count`, `urls` |
| `assets` | Every asset with findings, best score first |

With `-baseline`, `summary.changes` holds counts, `changes` lists every new or changed asset
with or without findings, assets carry `change` (`new-host`, `new-url` or `changed`) and
`was`, and new findings carry `"new": true`.

## JSONL

One asset per line, in the same form as in `assets`:

```json
{"url":"https://files.example.com/","host":"files.example.com","domain":"example.com","score":82,"class":"live","status_code":200,"title":"Index of /","webserver":"Apache/2.4.49 (Unix)","content_type":"text/html","content_length":1382,"ip":"192.0.2.25","tech":["Apache HTTP Server:2.4.49"],"findings":[{"rule":"vuln-apache-2449","name":"Apache HTTP Server path traversal (CVE-2021-41773 / CVE-2021-42013)","category":"vulnerable-software","severity":"critical","confidence":"firm","field":"tech","evidence":"Apache HTTP Server:2.4.49"}]}
```

`field` is the record field that matched and `evidence` is its value.

```sh
jq -r 'select(.score >= 60) | [.score, .url, .findings[0].name] | @tsv' httpxray.jsonl
```

## CSV

One finding per row: `severity`, `confidence`, `score`, `category`, `rule`,
`name`, `url`, `domain`, `status_code`, `class`, `title`, `webserver`, `ip`,
`cdn`, `tech`, `field`, `evidence`, `next_steps`, `change`, `new`. Cells that a spreadsheet would
run as a formula start with a quote, because page titles are controlled by the
scanned site.

## Text

A summary, the 25 assets to look at first (at most three per domain), findings
grouped by rule and domain, the largest clusters, and hints for the next scan.
Control characters and terminal escape sequences from scanned pages are removed.

With `-baseline`, it also lists new and changed assets and tags new findings.

## Markdown

`httpxray.md` is a checklist of the 50 highest-scoring assets with their findings, evidence
and next steps, for Obsidian, Notion, GitHub or any other notes. Everything that comes from a
scanned site is in code spans, so a page title cannot become a link or an image that your
notes application loads.

## HTML

`-o DIR` writes one page for people to `DIR/httpxray.html`, and `-oT report.html` writes
only that page. The sample scan in this repository gives this:

<img src="../assets/html-report.png" width="760" alt="Overview of the HTML report for a synthetic scan">

The menu on the left opens one view at a time:

| View | Content |
| --- | --- |
| Overview | Findings by severity, key figures, the assets to start with (each for a different reason), the domains to focus on and the kinds of issue |
| Issues | Every rule that matched, once, with its meaning, next step, best examples and number of assets and domains |
| Assets | Assets with findings, best score first, with the evidence for each finding |
| Domains | Your targets with findings by severity, assets, live pages, top score and how they answered |
| Changes | Only with `-baseline`: counts, and every new or changed asset with its earlier answer |
| Technology | Technologies with versions, ports, web servers and CDN or WAF coverage |
| Scan details | Status codes, kinds of response, scores, duplicates and scope, groups of identical responses, and how complete the httpx data is |
| How to read this | What severity, confidence, score and the marks mean |

**Find something.** Each list has a search field, filters and sortable columns. The severity
buttons show how many entries match and can be combined. Select an entry to see its details
beside the list, then go on with "Next" or the `J` and `K` keys. `/` goes to the search field
and `Esc` closes the details.

**Follow a lead.** An issue or a domain opens its assets with one button. The view and its
filters are part of the page's address, so the browser's Back button and bookmarks work.

**Work through a list.** Tick "Checked" on an asset once you have looked at it, and set "Show"
to "Not checked yet" to see what is left. The marks are kept in your browser's storage as short
hashes. They carry over to later reports, and an asset counts as unchecked again when its
findings change. "Copy addresses" copies the filtered list.

**Adjust it.** Choose compact rows, a light or dark theme and the number of rows per page; your
browser remembers them. The page works with a keyboard and a screen reader, fits a phone, and
prints every view.

- **Nothing is loaded.** Styles, script and data are inside the file, and a content
  security policy blocks everything else. Addresses are text, not links, because browsers
  may look up linked hosts on their own. Use the copy buttons.
- **Scanned text stays text.** Titles and headers cannot add markup or script to the page.
- **Large scans.** Figures and charts always count everything. The list of assets holds the
  10,000 with the highest scores, and examples of every issue and of up to 5,000 more domains.
  Other lists stop at 20,000 domains and 5,000 technologies. The page says when a list is cut.
  The JSON and CSV reports are complete.
- **Without the inventory.** `-no-fingerprints` leaves out most of the technology section
  and saves time and memory.

## Technology inventory

Written to `fingerprints` below the output directory. It covers every asset in scope,
with or without findings.

| File | Content |
| --- | --- |
| `report.txt` | Statistics, ports, web and application servers with versions, operating systems, CDNs and WAFs, applications, rare technologies, and both kinds of indicators with examples |
| `fingerprints.json` | All counts, versions, categories, ports and indicators, and the list of files |
| `assets.csv` | One row per asset: address, port, status, server header, recognised web servers, CDN and technologies. `Name:1.2` carries a version and `Name?` is unconfirmed. |
| `technologies/<category>/<name>.txt` | Assets that run one technology |
| `technologies/unconfirmed/<name>.txt` | Assets where only httpx's CPE guess names it. Many of these are wrong. |
| `ports/<port>-<scheme>.txt` | Assets that answered on a port |
| `indicators/vulnerabilities.csv` | Findings that hint at a known weakness |
| `indicators/data-exposure.csv` | Findings that hint at leaked data |

Lists look like httpx's own text output, `URL [status] [version] [title]`, without
the parts that are unknown. To get only the URLs:

```sh
cut -d' ' -f1 report/fingerprints/technologies/web-servers/nginx.txt
```

`httpxray -fingerprint -stdout json` and `-stdout csv` print `fingerprints.json` and
`assets.csv` without writing files; the JSON then has no `file` keys.

**Modules.** `tech` reads httpx's technology list, `server` takes the server header
apart, `rules` applies the catalogue's matchers and the product signatures, `network`
names the CDN or cloud, `wordpress` lists plugins and themes, and `cpe` reads CPEs.
They agree on one entry per technology, preferring higher confidence and then a
version.

**Ports.** httpx only records ports that answered HTTP. The usual service of a port is
a hint, not an identification. `important` marks ports that often carry admin
consoles, databases or development servers.

**Indicators.** Vulnerability indicators are findings in the categories
`vulnerable-software`, `outdated-software`, `takeover` and `origin`, and open
installers. Data exposure indicators are `secrets`, `exposure`,
`information-disclosure`, `cloud-storage` and `internal-naming`. A rule of your own
joins a list with the tag `vulnerability` or `data-exposure`.
