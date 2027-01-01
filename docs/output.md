# Report formats

All formats hold the same findings after filters. The text report shortens long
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
`cdn`, `tech`, `field`, `evidence`, `next_steps`. Cells that a spreadsheet would
run as a formula start with a quote, because page titles are controlled by the
scanned site.

## Text

A summary, the 25 assets to look at first (at most three per domain), findings
grouped by rule and domain, the largest clusters, and hints for the next scan.
Control characters and terminal escape sequences from scanned pages are removed.
