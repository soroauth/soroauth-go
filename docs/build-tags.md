# Build tags and test tags

Go build tags (also called build constraints) gate which files are compiled into
a given build or test run. This page documents every tag in the repository, what
it enables, and what it requires.

## Why tags matter for contributors

`go test ./...` with **no** tags compiles and runs the unit tests only. The
files behind `e2e`, `mutation`, `rpc_drift`, and `soak` are silently excluded.
Two past breakages reached `main` because a contributor did not know this: a
change to a tagged file appeared to pass CI when only the untagged tests ran.

Always check whether your change touches a tagged file:

```sh
grep -r '//go:build' --include='*.go' .
```

---

## `e2e` — end-to-end tests against a live Stellar network

**Files:** every `*.go` file under `e2e/` except `e2e/network.go` and
`e2e/network_test.go` (those are untagged so their helpers can be unit-tested
without a live network).

**What it enables:** the full scenario suite (A through E) that submits real
Soroban transactions to a live Stellar RPC endpoint, verifies signatures on the
wire, and writes results to `e2e/RESULTS.md`.

**What it requires:**

- A live Stellar RPC endpoint. Defaults to
  `https://soroban-testnet.stellar.org`; override with `SOROAUTH_RPC_URL`.
- A way to fund test accounts: either a network with a friendbot
  (`SOROAUTH_FRIENDBOT_URL`), or a pre-funded seed (`SOROAUTH_FUNDER_SEED`).
- The compiled Soroban fixture contracts under `e2e/contracts/` (run
  `stellar contract build` from that directory first).

**How to run:**

```sh
go test -tags e2e -v -timeout 10m ./e2e/...
```

**CI:** `e2e` tests run only on `workflow_dispatch`
(`.github/workflows/e2e.yml`). They are **not** part of the standard `ci.yml`
push/PR job, because they require a funded account and hit a live network.

---

## `mutation` — mutation-testing helpers

**File:** `mutation/mutation_test.go`

**What it enables:** a mutation-testing harness that injects deliberate faults
into the library and verifies that at least one test detects each fault. Used to
measure test-suite thoroughness; not part of the normal test run because it
re-compiles the package many times and is slow.

**What it requires:** nothing beyond a standard Go installation, but expect the
run to take several minutes.

**How to run:**

```sh
go test -tags mutation -v -timeout 30m ./mutation/...
```

---

## `rpc_drift` — RPC replay / drift detection

**File:** `rpcflow/replay_test.go`

**What it enables:** a test that replays recorded RPC responses against the
current library code to detect regressions in how the library parses or handles
RPC output. The recordings live in `testdata/rpcflow/`.

**What it requires:** nothing beyond the committed testdata; it does not hit a
live network.

**How to run:**

```sh
go test -tags rpc_drift -v ./rpcflow/...
```

---

## `soak` — extended soak / stability test

**File:** `soak_test.go`

**What it enables:** a long-running test that signs and verifies thousands of
entries in a tight loop to catch race conditions and memory issues. Use `-race`
together with this tag for the most useful signal.

**What it requires:** nothing beyond a standard Go installation, but it runs for
several minutes by design.

**How to run:**

```sh
go test -tags soak -race -v -timeout 20m -run Soak .
```

---

## `js && wasm` — WASM / JS binding

**File:** `cmd/soroauthwasm/main.go`

**What it enables:** a WASM target for the library that exposes `soroauth`
functions to JavaScript environments (browsers, Node.js). This is a build
constraint, not a test tag; the file is excluded from every native build.

**How to build:**

```sh
GOARCH=wasm GOOS=js go build -o soroauth.wasm ./cmd/soroauthwasm/
```

---

## `!js && !wasm` — TUI code excluded from WASM

**File:** `tui.go`

**What it enables:** the terminal UI helper used by the CLI's interactive mode.
This file imports a terminal library that does not compile to WASM, so it is
excluded from the `js && wasm` target.

No action required. This tag is a negative constraint that fires automatically
when neither `js` nor `wasm` is set — which covers every native build and normal
test run.

---

## Normal `go test ./...` run — what is included

When you run `go test ./...` with no `-tags` flag, only files with **no** build
tag (or the implicit `!js && !wasm` tag) are compiled. The following are
**excluded**:

| Tag          | Excluded files                                                                                            |
| ------------ | --------------------------------------------------------------------------------------------------------- |
| `e2e`        | `e2e/deploy_test.go`, `e2e/harness_test.go`, `e2e/runner_test.go`, and all `e2e/scenario_*.go` files      |
| `mutation`   | `mutation/mutation_test.go`                                                                               |
| `rpc_drift`  | `rpcflow/replay_test.go`                                                                                  |
| `soak`       | `soak_test.go`                                                                                            |
| `js && wasm` | `cmd/soroauthwasm/main.go`                                                                                |
| `ignore`     | `bindings/c/soroauth.go`, `bindings/jvm/native/main.go` (generator/helper files, never compiled as tests) |

This means a change to any `e2e/` file that is behind `//go:build e2e` **will
not cause a CI failure on the standard push/PR job**. If your change affects
those files, run the e2e suite locally or trigger the `e2e.yml` workflow on
GitHub.
