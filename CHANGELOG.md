# Changelog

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
