# Contributing

Run these before you open a pull request:

```sh
gofmt -l .        # prints nothing
go vet ./...
go test ./...
go run ./cmd/httpxray rules validate signatures examples/signatures
go run ./cmd/httpxray fingerprints validate fingerprints examples/fingerprints
```

## Ground rules

- HTTPXRay stays passive. Changes that add networking, or run other programs,
  are not accepted; `passive_test.go` enforces it.
- Never commit real scan data. Test data uses `example.com`, `example.net`,
  `example.org` and the documentation addresses `192.0.2.0/24`,
  `198.51.100.0/24` and `203.0.113.0/24`.
- Keep dependencies to the standard library and the YAML parser.

## Adding a flag

Put it in `flagGroups` (`internal/cli/help.go`), `docs/cli.md` with an example, and the
table in `README.md`. Tests fail until all three agree, and they run every example.

## Adding a signature

1. Put it in the pack it belongs to under `signatures/`.
2. Prefer `equals`, `prefix` or an anchored expression to a loose `contains`.
   Product names turn up in ordinary page titles.
3. Rate it by what the evidence shows. A hostname alone is `info` or `low` and
   `tentative`.
4. Add a record to `testdata/sample.jsonl`, and the expected rule to
   `TestSampleFindings`. The CSV and text samples must hold the same records.
