# Regression corpus

One input per correctness bug this library has shipped and then fixed, frozen
here so the exact bytes that once produced wrong behaviour keep being checked on
every pull request, after the test that was written beside the fix has been
refactored away or rewritten to cover something else.

This is not `testdata/frozen/` (that directory is about a release's own output
staying byte-identical across later versions of the code) and it is not
`testdata/differential/regressions/` (that one is specifically for a case where
the Go, JS and Python implementations disagreed; it is produced by
`cmd/difffuzz -freeze`, never by hand). An entry here is added whenever a bug
fix anywhere in this library needed one, whatever kind of bug it was.

## Format

One JSON file per entry, named `<issue>_<short-slug>.json`:

```json
{
  "name": "197_bound_decode_depth",
  "issue": "#197",
  "commit": "8224e1d",
  "description": "one sentence on what went wrong and for whom",
  "api": "DecodeAuthorizationEntry",
  "entry_b64": "<the exact input that triggered the bug>",
  "expect_sentinel": "ErrDecodeLimit",
  "expect_text": "a substring the error must contain"
}
```

- `name` must match the file name without `.json`.
- `issue` or `commit` (or both) names where the bug was reported or fixed, so a
  reader can go find the history. At least one is required.
- `api` is the exported function the regression corpus test calls; see
  `regression_corpus_test.go` for the registry of what it may name.
- `expect_sentinel` names one of this package's sentinel errors from
  `errors.go`; the test asserts `errors.Is(err, that sentinel)`.
- `expect_text` is optional and, when present, must be a substring of the
  error's `Error()` text — useful when more than one sentinel-matching outcome
  is possible and the fix was about choosing the right one.

## Append-only

`manifest.json` lists every entry that has ever been added, by name. A name
leaves the active corpus only by moving to manifest.json's `removed` list with a
`reason` naming why (the bug stopped being reachable because the code path was
deleted, the fixture turned out to be wrong, etc.) — never by silent deletion.
`TestRegressionManifestIsAppendOnly` enforces both directions: every file under
this directory must be listed as active in `manifest.json`, and every name
manifest.json lists as active must have a file.

## Adding an entry

When a correctness bug fix needs a regression entry (see the one line this adds
to `CONTRIBUTING.md`):

1. Add the JSON file here, built from the exact input that triggered the bug —
   not a hand-simplified version of it, which might stop exercising the bug at
   all.
2. Add its name to `manifest.json`'s `active` list.
3. `go test -run TestRegressionCorpus ./...` must fail without the fix and pass
   with it; include both runs' output in the pull request, the same way any
   other regression test does.
