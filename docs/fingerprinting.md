# Fingerprinting

Fingerprinting answers "what is running here?" from files httpx already wrote. It
sends nothing.

```sh
# Print the report
httpxray -fingerprint testdata/sample.jsonl

# Write one file per technology and port
httpxray -fingerprint -o report testdata/sample.jsonl
```

A normal run with `-o` includes the same inventory next to the findings.

## Modules

Each module reads different evidence. All run unless `-fingerprint-modules` names some.

| Module | Reads | Example |
| --- | --- | --- |
| `tech` | The technologies httpx detected (`-td`, or JSON output) | `PHP:8.2.1` becomes PHP, version 8.2.1, in `languages` |
| `server` | The `Server` header, taken apart into products | `Apache/2.4.58 (Win64) PHP/8.2.1` gives Apache HTTP Server, PHP and Windows Server |
| `rules` | Headers, cookies, titles, CNAMEs and redirects, matched against the catalogue, plus product signatures | An `x-jenkins` header gives Jenkins and its version |
| `network` | The CDN, WAF or cloud httpx named | `cloudflare` |
| `wordpress` | WordPress plugins and themes | One file per plugin |
| `cpe` | httpx's CPE guesses | Kept apart as unconfirmed |

When modules agree, the technology is listed once, with the best confidence and the
most useful version.

**Confirmed or not.** httpx derives CPEs from page titles and favicons, and many are
wrong. A product that only the `cpe` module names is *unconfirmed*: it is left out of
all counts and listed in `technologies/unconfirmed`.

## Categories

Technologies are sorted into directories such as `web-servers`,
`application-servers`, `operating-systems`, `cdn-waf`, `load-balancers`,
`cloud-hosting`, `languages`, `web-frameworks`, `javascript-frameworks`, `cms`,
`authentication`, `remote-access`, `devops-monitoring`, `infrastructure` and
`protocols-security`. Two more hold what the catalogue does not know: `custom-servers`
for unknown server headers, often in-house software and worth reading, and
`unclassified` for other names.

`httpxray fingerprints list` prints the whole catalogue.

## Ports

Each port gets a file such as `ports/9090-http.txt`. In the report, `!` marks ports
that often carry admin consoles, databases or development servers. The service named is
what the port is usually used for, not an identification.

httpx only records the ports it was told to probe, 80 and 443 unless you say otherwise.
To see more, scan more, where the programme allows it:

```sh
httpx -l hosts.txt -ports 80,443,3000,5601,8000,8080,8443,9000,9090,9200 -json -o scan.jsonl
```

That command contacts the hosts. HTTPXRay itself never does.

## Indicators

- `indicators/vulnerabilities.csv`: versions with known vulnerabilities, software
  without updates, dangling names, exposed origins and open installers.
- `indicators/data-exposure.csv`: secrets, debug pages, directory listings, error
  details, storage buckets and internal names.

They come from the same signatures as the findings, with severity, evidence and the
next step. An old version number is an indication only, because distributions often fix
flaws without changing it.

## Your own technologies

Add products, versions and ports in YAML, starting from
[the example](../examples/fingerprints/custom.yaml). The format is described in
[technology catalogue](signatures.md#technology-catalogue).

```sh
httpxray fingerprints validate examples/fingerprints/custom.yaml
httpxray -fingerprint -fingerprint-files examples/fingerprints/custom.yaml testdata/sample.jsonl
```

Every file is described in [report formats](output.md#technology-inventory).
