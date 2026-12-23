# Security and advisory checks on a pull request

This is the ledger for the security checks on a pull request: what runs and how
a finding is triaged. A scanner whose findings nobody reads is worse than none,
so the triage below is the deliverable, not the workflow file alone.

## What runs

Pull requests report two workflows: `ci.yml` and `security.yml`. The branch
ruleset requires exactly four jobs: `vet and test`,
`golden vectors are reproducible`, and `contracts build and test` in
[`.github/workflows/ci.yml`](../.github/workflows/ci.yml), plus
`supply chain scan` in
[`.github/workflows/security.yml`](../.github/workflows/security.yml). All jobs
in `security.yml` pin their actions by commit SHA, as every workflow here does.

| Job                       | Runs on                                                  | What it does                                                                                                                                                             |
| ------------------------- | -------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `supply-chain` (required) | `pull_request`, `push` to `main`, and dispatch           | Runs `scripts/supply-chain-scan.sh` over the pull request diff and uploads SARIF.                                                                                        |
| `codeql`                  | `pull_request`, `push` to `main`, and a weekly schedule  | CodeQL over the Go **security-and-quality** query suite. Uploads SARIF to GitHub code scanning, where findings are dismissed or resolved individually.                   |
| `dependency review`       | `pull_request`                                           | Fails a pull request that introduces a dependency with a known advisory at severity `high` or above, and posts the dependency diff as a pull-request comment on failure. |
| `advisory-scan`           | `pull_request`, `push` to `main`, schedule, and dispatch | Runs OSV Scanner across the repository's lockfiles and reports findings.                                                                                                 |
| `secret-scan`             | `pull_request`, `push` to `main`, schedule, and dispatch | Runs gitleaks over the full history with the deterministic-test-key allowlist and reports findings.                                                                      |
| `spellcheck`              | `pull_request`, `push` to `main`, schedule, and dispatch | Checks Markdown spelling against the committed dictionary.                                                                                                               |
| `links-internal`          | `pull_request`, `push` to `main`, schedule, and dispatch | Builds the documentation site and fails broken internal links.                                                                                                           |
| `links-external`          | weekly schedule and dispatch only                        | Reports broken external links without failing.                                                                                                                           |
| `main-health`             | `pull_request`, `push` to `main`, schedule, and dispatch | Warns about workflows already red on `main`; never fails a pull request.                                                                                                 |

The scheduled `codeql` run is what catches a newly-published query finding a
problem in code that has not changed since the last run.

## Required versus advisory

The four required jobs above gate merge through the branch ruleset. Every other
job listed here is advisory: it reports a visible row on the pull request but
does not hold the merge unless the ruleset is changed. This keeps the required
list small and stable while still surfacing spellcheck, link, scanning, and
static-analysis failures before merge. The path-filtered browser, deploy,
OpenAPI, and Terraform jobs in `ci.yml` are also advisory jobs; they run only
when the `changes` job reports a matching path so their checks still execute
when relevant.

## Triage policy

Every finding is either **fixed**, or **dismissed with a written reason**. There
is no third disposition. The per-finding dismissal and its reason live on GitHub
code scanning (or the dependency-review comment); this file records the
recurring reasons and the decisions that span more than one finding, so a
reviewer reading a dismissal can see whether it was already considered.

## Initial triage

At the time this workflow landed, CodeQL had not yet run against the tree, so
its first run populates code scanning from a clean slate. To exercise the policy
and to leave the ledger non-empty, the findings the repository's existing local
static analysis already reports are triaged here — `golangci-lint` against
[`.golangci.yml`](../.golangci.yml), which `CONTRIBUTING.md` documents as a
local gate rather than a CI job. CodeQL findings are added under the same
policy.

These findings are pre-existing on `main`. None is a security defect, and none
is in the signing or key-handling paths. Each is dismissed, in the groups
`golangci-lint` sorts them into:

| Group                                                                                        | Count | Disposition | Reason                                                                                                                                                                                             |
| -------------------------------------------------------------------------------------------- | ----- | ----------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `errcheck`: unchecked `Close()` on a listener or HTTP response body in `examples/` and tests | 8     | Dismissed   | Teardown and illustrative code. The error is not actionable at the call site and handling it would add noise without changing behaviour.                                                           |
| `errorlint`: `==` comparison of a wrapped error in an example test                           | 1     | Dismissed   | The line is an example of comparing a sentinel; the wrapped case is asserted with `errors.Is` elsewhere in the same test.                                                                          |
| `staticcheck` `SA1019`: deprecated `crypto/elliptic` use in `secp256r1.go` and tests         | 6     | Dismissed   | SEC-1 uncompressed point encoding is the wire format. `crypto/ecdh` exposes the same bytes through a different API; migrating is separate work, and the current code is not a security regression. |
| `staticcheck` style hints (`S1011`, `S1009`, `SA9003`, `QF1012`)                             | 5     | Dismissed   | Style only, no behavioural effect. Folding them in would widen a security change into unrelated cleanup.                                                                                           |
| `unused`: plain `runSign` / `runPayload` / `runDelegates` / `readAssertionInput` wrappers    | 4     | Dismissed   | Dead convenience wrappers in `cmd/soroauth`; the dispatcher calls the `…WithStdin` variants. Removing them is unrelated cleanup and belongs in its own change.                                     |

## Reproducing locally

```sh
golangci-lint run ./...        # the baseline above
```

CodeQL itself runs in the `security` workflow; its results are visible under the
repository's **Security → Code scanning** tab.
