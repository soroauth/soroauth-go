# The merge gate

Every pull request into `main`, from anyone, has to pass the same five required
checks. A contributor's own extra checks, and the many advisory jobs in this
repository's other workflows, are not part of this.

| Check                             | Workflow         | What it checks                                                                                                                                                                                                                                             |
| --------------------------------- | ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `supply chain scan`               | `security.yml`   | The malware scan: `scripts/supply-chain-scan.sh` reads the pull request's diff for obfuscation, credential harvesting, exfiltration channels, workflow attack patterns, new binaries and known campaign indicators. It reads the diff and runs none of it. |
| `vet and test`                    | `ci.yml`         | `gofmt`, `go vet`, tidy modules on the pinned toolchain, `go test -race ./...`, and the merge gate's own tests (`scripts/merge_gate_test.py`).                                                                                                             |
| `golden vectors are reproducible` | `ci.yml`         | Regenerating the golden and passkey vectors with the pinned JavaScript reference SDK changes no committed byte, so what soroauth signs still matches the reference implementation.                                                                         |
| `contracts build and test`        | `ci.yml`         | The Soroban test contracts in `e2e/contracts` build and pass `cargo test` on the pinned toolchain, so the live scenarios run against a contract that works.                                                                                                |
| `auto-merge`                      | `merge-gate.yml` | A maintainer approved the pull request's latest commit, and the four checks above are green on it.                                                                                                                                                         |

All five run on Linux, on every pull request, with no path filter, so none of
them can be left waiting for a job that never starts. The ruleset on `main` is
meant to require exactly these five, and `.github/branch-protection.json`
records that, so the branch protection drift job reports any difference.

The `auto-merge` check is a commit status set by
[`scripts/merge_gate.py`](../scripts/merge_gate.py), which
[`merge-gate.yml`](../.github/workflows/merge-gate.yml) runs from `main`. It
never checks out or runs a pull request's own code, so a pull request cannot
change how it is judged: a change to the gate takes effect only once it is on
`main`. Maintainers are listed in
[`.github/merge-gate.json`](../.github/merge-gate.json); a listed login also
needs the admin or maintain role on the repository.

## The gate adds to the ruleset; it replaces none of it

The ruleset on `main` ("protect main") still applies to every merge, including
the ones the gate makes, such as resolved review threads. GitHub refuses the
gate's merge until it holds, and `auto-merge` then reports the refusal.

## How a pull request gets merged

1. The contributor opens the pull request. When `ci` finishes on it,
   `auto-merge` shows as pending: "Waiting for @ciscokwiz to comment /approve on
   <commit>".
2. A maintainer approves **the latest commit**, in any of these ways:
   - On the pull request, open **Files changed**, press **Review changes**,
     choose **Approve** and press **Submit review**.
   - Or comment `/approve` on its own line. It approves the commit that was the
     latest one when you posted it, so it only counts if it was posted after
     that commit was pushed. This works on any pull request, including one
     opened from the maintainer's own account or by a bot.
   - `/approve <first 7 characters of the latest commit>`, for example
     `/approve 1a2b3c4`, still works too, if you want to name the commit.
3. Once the other four checks are green on that commit, the gate sets
   `auto-merge` to green and merges the pull request with a merge commit, pinned
   to that commit. An approval by comment is picked up at once; an Approve
   review within about 10 minutes (the schedule), or at once if a check finishes
   after it.
4. After a merge, the gate starts `ci` and `security` on `main`, because a merge
   made with the Actions token triggers no `push` workflow.

A push after the approval needs a new approval, because the approval names a
commit. That includes **Update branch**: when `main` moves and the ruleset asks
for an up-to-date branch, update it, wait for the checks, and approve the new
commit. A maintainer's "Request changes" review blocks the merge until they
approve.

The gate never merges a pull request that changes `.github/workflows/`: GitHub
does not let the Actions token change workflow files. When such a pull request
is approved and green, `auto-merge` says so, and a maintainer presses **Merge**
themselves. Read what it changes in CI before approving it, because a pull
request can edit the workflow that runs its own checks. The status also notes
any change under `.github/` or `scripts/`, where the checks and the gate itself
live.

## Why there is no pull-request trigger in merge-gate.yml

The trigger that runs a workflow from the base branch on a pull request event is
exactly what `supply chain scan` (check 8) blocks, and the gate does not need
it: `ci` runs on every pull request, and `merge-gate.yml` runs when `ci`
completes (`workflow_run`), on a maintainer's `/approve` comment
(`issue_comment`), every 10 minutes (`schedule`), and on demand
(`workflow_dispatch`, optionally with a pull request number). All four run
`main`'s copy of the workflow.

## Running the gate's tests

```sh
python3 -I -B scripts/merge_gate_test.py -v
```

They replace the script's one network function with a fake GitHub, so they make
no network call. `vet and test` runs them on every pull request.
