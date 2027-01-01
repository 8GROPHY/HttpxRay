# Architecture

```text
files ─> input.Reader ─> batches ─> workers ─────────────> aggregator ─> report
         detect format   raw        decode, normalise,     deduplicate,   json jsonl
         gzip, UTF-16    records    match signatures       correlate,     csv txt html
                                                           score, group   md
```

| Package | Job |
| --- | --- |
| `cmd/httpxray` | Entry point |
| `internal/cli` | Commands, flags, exit codes |
| `internal/config` | Configuration file |
| `internal/input` | Format detection, streaming, decoding, URL normalisation |
| `internal/signature` | Signature format, compiler, matching engine |
| `internal/analyze` | Pipeline, deduplication, outlier and origin analysis, scoring |
| `internal/fingerprint` | Technology catalogue and detection modules |
| `internal/report` | Output formats, technology inventory files |
| `internal/model` | Shared types |
| `internal/textutil` | Cleaning and masking untrusted text |
| `internal/publicsuffix` | Go's public suffix list without its `net/http` import |
| `signatures` | Built-in packs, embedded in the binary |
| `fingerprints` | Built-in technology catalogue, embedded in the binary |

## Decisions

**No networking code.** `passive_test.go` lists everything linked into the
Linux, Windows and macOS programs and fails on `net`, `net/http`, `crypto/tls`,
`os/exec` and similar. A second test stops our own code from importing
`syscall` or `unsafe`. That is why the public suffix package is vendored: the
original imports `net/http`.

**Streaming with bounded memory.** One goroutine splits input into batches of
about 512 KB. Workers decode and match them. The aggregator takes batches in
input order, so results do not depend on the number of workers. A batch holds a
token from reading to merging, which limits how many exist at once. Each unique
URL costs one small map entry; full assets are kept only if they have findings or
are live pages that later analysis needs.

**One pass over the text, not one per rule.** The compiler extracts literals that
must occur for a rule to match, from word lists and from parsed regular
expressions. An Aho-Corasick automaton per field finds them all at once, and only
the rules they belong to are evaluated. `TestPrefilterIsTransparent` checks that
this never changes a result.

**Response classes come first.** Classification rules run before detection rules
so that "Grafana Status" on a hosted status page is not reported as Grafana.

**Duplicates merge by detail.** Each source format has a rank, and a better record
replaces a poorer one for the same URL.

**Fingerprints ignore body length.** A cluster is a domain, status, title without
digits and hostname, server name, and word count. Error pages that repeat the
hostname vary in length but not in word count.

**Scanned text is hostile.** Titles and headers are chosen by the remote site.
They are stripped of control characters for the terminal and escaped for
spreadsheets, and regular expressions run in linear time (RE2).

**A baseline is a run like any other.** The earlier scan goes through the same pipeline and is
then reduced to hashes of its addresses and findings, with status and title. Comparing after
all analysis and before filtering means that filters cannot make an old finding look new.

**The HTML report is one inert file.** `html/template` escapes the page, and the script adds
data only as text nodes. The policy in the page allows that one script by its hash. Charts
are plain HTML and need no library. Every asset is in the page, stored by column with
repeated text only once, as pieces of gzipped JSON that the script joins (`htmldata.go`). The
script filters numbers in typed arrays, so several hundred thousand rows take a few hundredths
of a second. The charts are computed in Go, and `TestHTMLHoldsEverything` checks that they
count what the data holds. Each view and its filters are a
location hash, so that links in the page, bookmarks and the Back button need no other state.

**Fingerprinting is a second engine, not a second matcher.** Catalogue entries are
compiled into rules for the same signature engine, so they share its matchers and
prefilter. The inventory never changes findings or scores (`TestInventory`). It does
keep every asset in memory, so it only runs when its files are written. The HTML report
needs every asset too (`Options.Everything`), with or without fingerprinting.

**Scans cannot choose file names freely.** Technology names can come from scanned
servers. They are reduced to letters, digits and dashes, and names outside the
catalogue get at most 1,000 files. Cleaning up an earlier run only touches files its
manifest lists, and never leaves the directory.

## Scoring

Each finding has a weight from its severity (info 2, low 12, medium 35, high 62,
critical 85) times its confidence (0.6, 0.85, 1). Repeats in a category count
half, a quarter, and so on. Weights combine as probabilities, `1 - Π(1 - w)`, so
many weak signals approach but do not pass a strong one. The result is multiplied
by a factor for the response class, for example 0.4 for a WAF challenge, and by
0.7 when 50 or more hosts on the domain gave the same answer. Takeover candidates
skip the class factor, since an error page is what makes them interesting.
