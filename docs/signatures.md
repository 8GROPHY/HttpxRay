# Writing signatures

Signatures are YAML files. Load them with `-signatures PATH` (a file or a
directory) or `signatures.paths` in the configuration, and check them with
`httpxray rules validate PATH`. The built-in packs in
[signatures/](../signatures) use the same format, and
[examples/signatures/custom.yaml](../examples/signatures/custom.yaml) is a
starting point.

```yaml
version: 1
name: my-rules
defaults:                 # optional; used by rules that do not set their own
  category: custom
  severity: medium
  tags: [mine]            # tags, when and unless are added to each rule's own
rules:
  - id: my-console
    name: My console
    description: Why this matters.
    next_steps: What to check by hand.
    references: ["https://example.com/advisory"]
    confidence: firm
    match:
      - field: title
        contains: [My Console]
```

Keys that do not exist are errors, so a typo cannot quietly disable a rule.

## Rule keys

| Key | Meaning |
| --- | --- |
| `id` | Unique name. Reusing a built-in ID replaces that rule. |
| `name`, `description`, `next_steps`, `references` | Shown in reports. |
| `category` | Any word; used for grouping and filters. |
| `severity` | `info`, `low`, `medium`, `high`, `critical`. |
| `confidence` | `tentative`, `firm` (default), `certain`. |
| `tags` | Free labels for filters and correlations. |
| `match` | Matchers that identify the thing. |
| `condition` | `any` (default) or `all` of `match`. |
| `when` | Matchers that must all hold as well. |
| `unless` | Matchers of which any one suppresses the rule. |
| `redact` | `true` masks the matched text in reports. |
| `class` | Sets the response class instead of reporting; see below. |
| `disabled` | `true` turns the rule off. |

## Matchers

A matcher names one or more fields and at least one operator. Several fields,
operators or values are alternatives. Text is compared without regard to case.

| Operator | Holds when a value |
| --- | --- |
| `contains` | contains the text |
| `word` | contains it between non-alphanumeric characters: `dev` in `app-dev.eu`, not in `devices` |
| `equals`, `prefix`, `suffix` | is, starts with or ends with the text |
| `regex` | matches the expression ([RE2 syntax](https://github.com/google/re2/wiki/Syntax), no look-around) |
| `exists` | is present (`true`) or absent (`false`) |
| `min`, `max` | lies in the range; only `content_length`, `words`, `lines` |

Three matchers need no field:

```yaml
- status: ["200", "300-399", "4xx"]
- class: [live, auth]
- version: {product: [nginx], range: ">=1.18 <1.20.1 || 1.21.0"}
```

`version` reads `Name:1.2.3` in `tech` and `Name/1.2.3` in `webserver`. A version
that is too vague for the range, such as `8` for `<8.3`, does not match.

In YAML, put regular expressions in single quotes so backslashes survive, and
quote any text that contains a comma, colon or `#`.

## Fields

| Field | Content |
| --- | --- |
| `url`, `scheme`, `port`, `method`, `input` | As requested |
| `host`, `root`, `subdomain` | Full host, registrable domain, and the labels before it |
| `path` | Path and query of the URL |
| `location`, `location_path` | Redirect target, and only its path and query |
| `title`, `webserver`, `content_type`, `generator`, `error` | From the response |
| `tech`, `cpe`, `wp_plugin`, `wp_theme` | Detected software; lists |
| `cname`, `ip`, `cdn`, `cdn_type`, `asn` | DNS and network |
| `header` | One `name: value` per header, names in lower case with dashes |
| `body`, `extract`, `body_domain` | Body, `-er` matches, and domains found in the body |
| `favicon`, `jarm`, `tls_name`, `tls_flag` | Hashes and certificate data; flags are `expired`, `self-signed`, `mismatched`, `revoked`, `untrusted` |
| `content_length`, `words`, `lines` | Numbers |

Use `[path, location_path]` for path rules. Plain `location` would also match
`/admin` in `https://admin.example.com`.

## Response classes

A rule with `class` labels the response and reports nothing. These rules run
first, in file order, and the first match wins. Other rules can then use
`class` in a matcher, scoring takes it into account, and users can filter on it.

```yaml
- id: class-my-error-page
  class: placeholder
  match:
    - {field: title, equals: [Nothing to see here]}
```

## Correlations

A correlation reports a combination of findings.

```yaml
correlations:
  - id: my-combination
    name: Console on a test host
    severity: high
    scope: asset            # or host, to combine all URLs of one host
    all: ["rule:my-*", "tag:non-production", "class:live|class:auth"]
    none: ["category:default-page"]
```

Selectors are `rule:` (globs allowed), `tag:`, `category:` and `class:`. `|`
means "or". Correlations look at signature findings, not at other correlations.

## Speed

Most rules cost nothing on most records. HTTPXRay collects the literal text every
rule needs and finds all of it in one pass, then runs only the rules whose text
occurs. Rules made only of `status`, `class`, `exists`, numbers, or expressions
without a fixed part of at least two characters run on every record, so give a
rule some literal text when you can.

## Technology catalogue

The technology inventory has its own files in [fingerprints](../fingerprints), one per
category. Add yours with `-fingerprint-files` or `fingerprint.paths` in the
configuration; they win over the built-in ones. See
[the example](../examples/fingerprints/custom.yaml), and check a file with
`httpxray fingerprints validate PATH`.

| Key | Meaning |
| --- | --- |
| `version` | `1` |
| `category`, `description` | The directory for its technologies, in lower-case-words |
| `names` | Known names, as `Name\|alias\|alias`. This is all a technology needs if httpx or a server header already names it. |
| `patterns` | Regular expressions that put other names into this category |
| `unless` | Matchers that suppress every technology matched in the file |
| `technologies` | Entries with `name`, `aliases`, `confidence`, `version`, and either `match` (with `condition`, `when` and `unless`, as in rules) or `rules`, a list of signature IDs that identify it |
| `ports` | Port to `service`, `note` and `important` |

`version` is a regular expression with one group. It is tried on the server header,
generator, title and headers.
