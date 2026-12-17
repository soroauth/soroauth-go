# Repository conventions

Every convention listed here is enforced by a check. The table names the check so a
contributor knows which file to update when adding a package, a workflow, or a rule.

| Convention | Enforced by |
| ---------- | ----------- |
| Every workflow job and step must be classified for local CI or marked skipped with a reason. | `go test ./scripts/cilocal` reads [`scripts/cilocal/manifest.json`](../scripts/cilocal/manifest.json) and fails for any unclassified entry or stale entry that no longer matches a workflow. |
| Every operation must stay within its per-arm timing budget. | `go test -run Bench` reads [`testdata/ci/runtime-budget.json`](../testdata/ci/runtime-budget.json) and fails when any budget is exceeded. |
| Test coverage must not fall below the per-package floor. | `scripts/checkcov` reads [`testdata/coverage/floors.json`](../testdata/coverage/floors.json) and fails when coverage drops below any floor. |
| Every word added to the codebase must be in the spell-check dictionary or a known identifier. | The `spellcheck` CI job reads [`cspell.json`](../cspell.json) and fails on any unrecognised word. |
| Every document in `docs/` must be listed in `docs/README.md` with a one-line purpose. | `go run ./scripts/docsite` reads [`docs/README.md`](README.md) and fails for any unlisted file or any entry with an empty "Answers" column. |
| Golden vectors must never be edited by hand. | `go test -run Golden ./...` diffs the output of the library against [`testdata/vectors/`](../testdata/vectors/). The CI drift job regenerates them from the pinned JS SDK and fails when `git diff` is non-empty. Editing a vector by hand makes the drift check pass and the golden test fail, hiding the real discrepancy. |
| Generated files must not be modified directly. | Each generated file carries a header comment naming the generator. Modify the generator, not the output. The CI drift job regenerates them and fails when `git diff` is non-empty. |
| Any change to bytes the library emits must cite the CAP that requires it and ship a golden vector. | The golden test enforces byte equality; the CAP citation belongs in the commit message. See [`docs/caps.md`](caps.md) for the CAP list. |
