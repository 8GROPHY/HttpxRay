# Changelog

## 1.1.0

- New interface for the HTML report. A menu opens one view at a time: overview, issues, assets,
  domains, changes, technology and scan details.
- Issues are listed once each, with meaning, next step and examples, and lead to their assets.
- Details open beside the list, with previous and next. Severity buttons show counts and combine
  with search and other filters. Views and filters can be bookmarked.
- Compact rows, rows per page and the theme are remembered. Better on phones, in print, with a
  keyboard and with a screen reader.
- On large scans the list of assets includes examples of every issue, not only the best scores.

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
