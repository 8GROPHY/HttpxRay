# Changelog

## 1.1.0

- `-results results` writes plain lists of URLs to one folder, a file per technology and per
  finding category: `php-urls.txt`, `jenkins-urls.txt`, `takeover-urls.txt`.
- Keys in a URL's query string are recognised by their form under any parameter name, and under
  more names such as `client_secret`, and masked. URL lists leave out such a query string.
- New interface for the HTML report, which now holds every URL of the scan instead of the best
  scores only. The data is compressed inside the file.
- Every number and name leads to its results: from a chart to a finding, technology, web server,
  service, port, domain or IP address, and on to its URLs and subdomains.
- Views for findings, URLs, subdomains, domains, IP addresses, technologies, web servers, services
  and ports, each with search, severity buttons, sorting and 10 to 500 rows per page.
- One search field for everything. Searches can name fields (`tech:nginx status:403 tag:login`),
  hold phrases and exclude words. URLs can be filtered by category, tag, status and kind of response.
- Findings are listed once each, with meaning, next step, evidence and tags. Details open beside
  the list. Views, filters and open entries can be bookmarked.
- Compact rows, rows per page and the theme are remembered. Better on phones, in print, with a
  keyboard and with a screen reader.

## 1.0.0

First stable release.

- `-baseline old.jsonl` compares a scan with an earlier one: new hosts, new addresses, changed
  answers and new findings are marked in every report. `-only-new` reports nothing else.
- `-scope scope.txt` reads a programme's domains and exclusions from a file.
- `-o` also writes the HTML report and a Markdown checklist for your notes. `-format` chooses.
- `-stdout urls` prints the addresses alone, for other tools.
- HTML report: mark assets as checked, filter by that or by new findings, and copy all shown
  addresses. Marks stay in your browser and carry over to later reports.
- CSV has two more columns at the end, `change` and `new`.
- Fixed: `-o` could overwrite the scan it was reading when the report had the same name.

## 0.4.0

- `-oT report.html` writes a self-contained HTML report: summary, charts and statistics on
  findings, responses, targets and technologies, and tables to search, sort and filter.
- The JSON and text reports mask secrets in groups of identical responses too.

## 0.3.0

- `-fingerprint` fingerprints httpx output files on their own: it prints the technology
  report, writes only the inventory with `-o`, or prints JSON or CSV with `-stdout`.
- `httpxray help COMMAND`, help for every command, and flags grouped by purpose.
- Documentation: a reference for every flag, and guides to features, fingerprinting and
  workflows. Tests run every example in the reference.
- Logo, banner and colours.

## 0.2.0

- Technology inventory: six fingerprint modules, a catalogue of more than 1,000
  technologies and 90 ports, one file per technology and port, and a report with
  statistics, vulnerability indicators and data exposure indicators.
- `fingerprints list` and `fingerprints validate` commands.
- Secrets stay masked in URLs and titles when a filter hides the finding about them.

## 0.1.0

First version.

- Input: httpx JSONL, JSON, CSV and text, URL lists, gzip and UTF-16.
- Signature engine with built-in packs, custom files and correlations.
- Response classification, deduplication, outlier and exposed-origin analysis.
- JSON, JSONL, CSV and text reports with severity, confidence and score.
