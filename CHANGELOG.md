# Changelog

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
