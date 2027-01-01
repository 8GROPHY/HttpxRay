# Report formats

All formats hold the same findings after filters. The text report and the Markdown checklist
shorten long lists; the others are complete. The HTML report also lists URLs without findings.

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

The page holds every URL of the scan, with or without findings. The menu on the left opens one
view at a time, and the search field above it looks through all of them:

| View | Content |
| --- | --- |
| Overview | Findings by severity, key figures, the URLs to start with (each for a different reason), and charts of domains, categories, technologies, web servers, answers and ports |
| Findings | Every rule that matched, once, with its meaning, next step, tags, evidence, URLs and subdomains |
| Changes | Only with `-baseline`: counts, and every new or changed URL with its earlier answer |
| Domains, Subdomains, URLs, IP addresses | Your targets at each level, with findings by severity and top score |
| Technologies, Web servers, Services, Ports | What the URLs run, with versions. Services are the technologies that run or are bought as a service, such as sign-in, databases, DevOps, cloud and CDN |
| Scan details | Status codes, kinds of response, scores, duplicates and scope, groups of identical responses, and how complete the httpx data is |
| How to read this | What severity, confidence, score and the marks mean, and the search syntax |

**From a number to its results.** Each number and name in a chart, list or detail opens the
results it counts. Select "Nginx" and you get its versions, the findings on it, the best-scoring
URLs and its subdomains; "Show all" opens the complete list. Above a list of URLs you can switch
to the subdomains that hold them and back, and the filters stay.

**Search and filter.** Combine the severity buttons with category, tag, status code, kind of
response and words. All words have to match, `-word` excludes one and `"two words"` is a phrase.
A word can name a field:

| Search | Finds |
| --- | --- |
| `tech:nginx`, `tech:php/7` | a technology, with the start of its version |
| `server:` `port:8443` `ip:` `cdn:` `cname:` | what a URL runs on |
| `host:` `domain:` `path:` `url:` `title:` `location:` `type:` | parts of the address and the answer |
| `status:403`, `status:5xx`, `kind:live` | how it answered |
| `sev:high` `tag:login` `cat:` `finding:` `evidence:` | what was found |
| `score:70` | that score or more |

For example, `tag:login status:200 -host:staging`.

**Move around.** Sort by any column, and show 10 to 500 rows per page. Details open beside the
list; "Next" or the `J` and `K` keys go on, and `Esc` closes them. `/` searches everything and
`F` the current list. The view, its filters, the page and the open entry are part of the page's
address, so the browser's Back button and bookmarks work.

**Work through a list.** Tick "Checked" on a URL once you have looked at it, and set "Show"
to "Not checked yet" to see what is left. The marks are kept in your browser's storage as short
hashes. They carry over to later reports, and a URL counts as unchecked again when its
findings change. "Copy" copies the whole filtered list, not only the page you see.

**Adjust it.** Choose compact rows, a light or dark theme and the number of rows per page; your
browser remembers them. The page works with a keyboard and a screen reader, fits a phone, and
prints the first page of every list.

- **Nothing is loaded.** Styles, script and data are inside the file, and a content
  security policy blocks everything else. Addresses are text, not links, because browsers
  may look up linked hosts on their own. Use the copy buttons.
- **Scanned text stays text.** Titles and headers cannot add markup or script to the page.
- **Large scans.** Nothing is cut from the lists. The data is compressed inside the file and your
  browser unpacks it, which needs a browser from 2023 or later. Made-up scans of
  415,000 URLs gave files of 6 MB, and of 33 MB with a different name, title and address for
  almost every URL. They were ready in about one second.
- **Without the inventory.** `-no-fingerprints` lists only the technologies that httpx named and
  leaves out services. It saves time and memory.

## URL lists

`-results results` writes plain lists to one folder, one URL per line, sorted and without
duplicates:

| File | Content |
| --- | --- |
| `<technology>-urls.txt` | URLs that run one technology, such as `php-urls.txt` or `apache-http-server-urls.txt` |
| `<category>-urls.txt` | URLs with a finding in one [category](features.md#finding-categories), such as `exposed-panel-urls.txt` or `takeover-urls.txt` |
| `other-technologies-urls.txt` | Only when needed: names outside the catalogue after the first 1,000, and names without Latin letters or digits |
| `_index.json` | Every list with its name, kind and number of URLs |

- A file exists only if the scan has something to put in it.
- Technologies come from every URL in scope. Finding categories follow the filters.
- Technologies whose names give the same file name share the file. One named like a finding
  category gets `-technology` added, as in `api-technology-urls.txt`.
- Technologies that only httpx's CPE guess names are left out. They are in the
  [inventory](#technology-inventory) under `unconfirmed`.
- If a secret was found on a URL, the list holds the URL without its query string, so that other
  tools can still read it. `-stdout urls` does the same. `-show-secrets` keeps the query.
- A new run replaces the lists named in `_index.json` and nothing else. If a file of yours
  has the name of a list, HTTPXRay stops before it writes or deletes anything there.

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
