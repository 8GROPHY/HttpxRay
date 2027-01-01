# Workflows

Recipes for common jobs. Only the lines that start with `httpx` contact hosts; run
those within your programme's rules. Everything that starts with `httpxray` works
offline.

## From scan to first lead

```sh
httpx -l hosts.txt -json -irh -favicon -tls-grab -o scan.jsonl
httpxray inspect scan.jsonl
httpxray -o report scan.jsonl
```

1. `inspect` confirms that the file is complete and shows which fields are empty.
2. Open `report/httpxray.html` in a browser. The overview names the URLs to start with, each
   for a different reason. `report/httpxray.txt` has a similar list.
3. Follow each finding's "Next" line by hand.
4. Open `report/fingerprints/report.txt` for the overall picture.

## Work on one programme

```sh
httpxray -domain example.com -min-severity medium -min-confidence firm -o report-example scan.jsonl
```

If the programme has many domains or exclusions, list them in a file and use
[`-scope`](cli.md#-scope). Scope flags keep other programmes out of both reports and inventory.

## "Who runs this product?"

When a new vulnerability is published, look it up in the scan you already have:

```sh
httpxray -fingerprint -o report scan.jsonl
cat report/fingerprints/technologies/devops-monitoring/jenkins.txt
```

For the plain URLs, without status and title:

```sh
httpxray -results results scan.jsonl
cat results/jenkins-urls.txt
```

`report/fingerprints/assets.csv` answers combined questions in a spreadsheet.

## Takeover candidates

```sh
httpxray -q -stdout urls -category takeover scan.jsonl
httpxray -q -stdout jsonl -category takeover scan.jsonl | jq -r '[.score, .url, .findings[0].name] | @tsv'
```

Check the DNS record and the provider's claim process before reporting. Most takeover
fingerprints need bodies, so scan with `-irr` when this is your focus.

## Cut the noise

```sh
httpxray -exclude-class waf-challenge,blocked,placeholder,parked -exclude-status 429 -exclude-category technology,hostname scan.jsonl
```

Put permanent choices in a configuration file, and use `suppress` for known results:

```sh
httpxray config init programme.yaml
httpxray -config programme.yaml scan.jsonl
```

## Combine scans

```sh
httpxray -o report new.jsonl old.txt subdomains.txt
```

## Watch a programme

Keep each scan and compare the next one with it:

```sh
httpx -l hosts.txt -json -irh -favicon -tls-grab -o today.jsonl
httpxray -baseline yesterday.jsonl -only-new -scope scope.txt -o report today.jsonl
```

In a scheduled job, exit code 3 means there is news worth reading:

```sh
httpxray -q -baseline yesterday.jsonl -only-new -fail-on medium -o report today.jsonl
```

"Changes" in the HTML report also lists new and changed assets without findings. Use the
same httpx flags for both scans; [the comparison](features.md#comparing-two-scans) explains
why.

## Work through a long list

Open `report/httpxray.html`, select URLs in the menu and tick "Checked" as you go. Set "Show" to "Not
checked yet" to see what is left. The marks stay in your browser, also for the next report,
until an asset's findings change. If you keep notes in Obsidian, Notion or GitHub, paste
`report/httpxray.md`, a checklist of the 50 best assets.

## Use it in a pipeline

```sh
httpxray -q -o report -fail-on high scan.jsonl
```

Exit code 3 means that something of high or critical severity was found, 1 and 2 mean
that the run itself failed.

## Add a product of your own

Copy [the signature example](../examples/signatures/custom.yaml) for findings, or
[the catalogue example](../examples/fingerprints/custom.yaml) for the inventory, then:

```sh
httpxray rules validate my-rules.yaml
httpxray -signatures my-rules.yaml -category custom scan.jsonl
```

## Share a report

Secrets are masked by default, but hostnames, titles and addresses are not. Treat
reports like the scan they came from, and keep both out of public repositories.
