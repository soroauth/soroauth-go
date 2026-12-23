# Architecture

soroauth turns an unsigned `SorobanAuthorizationEntry` into a correctly signed
one. This document explains what that involves, how the pieces fit, and which
rules are protocol requirements rather than local choices.

If you are here to pick up an issue, read [CONTRIBUTING.md](CONTRIBUTING.md)
first for setup and the PR checklist. This file is the map.

If the vocabulary is new — credential arm, preimage, payload, nonce, delegate
ordering — [docs/glossary.md](docs/glossary.md) defines each term in a sentence
or two and cites the CAP that defines it. It is worth skimming before this file
rather than after.

Every Markdown file here is link-checked by the `links-internal` job and
spell-checked by the `spellcheck` job in
[`.github/workflows/security.yml`](.github/workflows/security.yml). They run on
pull requests, on push to `main`, on a weekly schedule, and on demand. Internal
links (between files in this repository) and spelling are failed; external links
are only reported, since a page moving elsewhere is not a regression in this
project. Pull requests report two workflows, `ci.yml` and `security.yml`; the
branch ruleset requires four checks — `vet and test`,
`golden vectors are reproducible`, `contracts build and test`, and
`supply chain scan` — and all other jobs are advisory.

## The problem

When a Soroban contract calls `require_auth()` on an address that is **not** the
transaction's source account, the transaction must carry a signed authorization
entry for that address. The entry has two halves:

```
SorobanAuthorizationEntry
├── credentials      who approves, plus nonce, expiration, and signature
└── rootInvocation   the call tree being approved
```

The signer never signs the entry. It signs `SHA-256(XDR(HashIdPreimage))`, and
**which preimage variant applies is decided by the credentials arm**:

| Credentials arm                              | Value | Preimage variant                                            | Address in signed bytes |
| -------------------------------------------- | ----- | ----------------------------------------------------------- | ----------------------- |
| `SOROBAN_CREDENTIALS_SOURCE_ACCOUNT`         | 0     | none — the envelope signature covers it                     | n/a                     |
| `SOROBAN_CREDENTIALS_ADDRESS`                | 1     | `ENVELOPE_TYPE_SOROBAN_AUTHORIZATION` (9)                   | no                      |
| `SOROBAN_CREDENTIALS_ADDRESS_V2`             | 2     | `..._WITH_ADDRESS` (10)                                     | yes                     |
| `SOROBAN_CREDENTIALS_ADDRESS_WITH_DELEGATES` | 3     | `..._WITH_ADDRESS` (10), bound to the **top-level** address | yes                     |

Arms 1 is CAP-46-11. Arms 2 and 3 are CAP-71-01 and CAP-71-02.

## Signing flow

For the same flow as a one-page, function-by-function guide, see
[docs/signing-flow.md](docs/signing-flow.md).

![The signing flow: record-mode simulation, build the preimage, hash it to the payload, sign it, write the signature onto every matching credential node, then enforce-mode simulation, assembly and submission.](docs/diagrams/signing-flow.svg)

The source is
[`docs/diagrams/signing-flow.dot`](docs/diagrams/signing-flow.dot); regenerate
the SVG with `make diagrams` (see
[docs/diagrams/README.md](docs/diagrams/README.md)).

<details>
<summary>Text fallback of the same flow, for terminal readers</summary>

```text
  simulateTransaction (record mode)
            │
            ▼
   unsigned entries ──► Preimage(entry, validUntil, passphrase)
                              │
                              ▼
                        HashIdPreimage
                              │  MarshalBinary
                              ▼
                        Payload() = SHA-256
                              │
                              ▼
                     Signer.Sign(ctx, preimage, payload) ──► ScVal
                              │
                              ▼
              AuthorizeEntry writes the ScVal onto every
              credential node whose address == target
                              │
                              ▼
  simulateTransaction (enforce mode) ──► assemble ──► sign envelope ──► submit
```

</details>

Two properties hold throughout and are the reason most of the code exists:

1. **The expiration signed over and the expiration stored must be identical.**
   `AuthorizeEntry` sets both from its `validUntilLedger` argument. If they ever
   diverge the entry looks complete and fails on-chain after fees.
2. **Caller input is never mutated.** Every function returning a modified entry
   deep-copies first via `internal/xdrcopy`, because the go-stellar-sdk XDR
   types are trees of pointers and slices.

## Envelopes

Callers hold transaction envelopes, not loose entries, so every entry-shaped
function has an envelope-shaped counterpart that finds the entries for them:
`EnvelopeEntries` and `InspectEnvelope` (read), `AuthorizeEnvelope` (sign),
`EnvelopePayloads` (what a signer would be approving). Each `EnvelopeEntry`
carries the operation index and entry index it came from, which is what a caller
needs to line a signed entry back up with.

An envelope with no `invokeHostFunction` operation is refused with
`ErrNoInvokeOperation`, never reported as an empty result: "nothing to
authorize" and "nothing I looked for" must not read the same. A fee-bump
envelope is read through to its inner transaction, because a fee-bump
transaction has no operations of its own and it is the inner transaction's
entries the host checks (CAP-15).

Signing entries changes what the transaction costs to run, so the envelope
assembled from the record-mode simulation carries too small a resource fee and
is rejected on-chain after fees are paid. Once the entries are signed the caller
must simulate again in **enforce** mode and submit what that pass produced.
soroauth does not run that pass — it belongs to the caller's RPC client — and
nothing here pretends otherwise; `adapters/walletsdk` makes a wallet say so in
code before it can obtain a submittable envelope.

## Package map

The table below is generated from the repository's actual package list by
`scripts/gen-pkgmap`. Run `go run ./scripts/gen-pkgmap ARCHITECTURE.md` to
regenerate it. A drift check in CI
(`go run ./scripts/gen-pkgmap --check ARCHITECTURE.md`) fails when the file is
out of date, so a new package cannot be added without updating the map. Only the
generated section is managed this way; the narrative above and below the markers
is hand-written and unchanged.

<!-- BEGIN GENERATED PACKAGE MAP -->

| Package                           | Purpose                                                                                                                                              |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `.`                               | Package soroauth builds, signs, and inspects Soroban authorization entries for all four credential arms.                                             |
| `bindings/c/panicguard`           | Package panicguard provides a CGO-safe panic barrier for use in C binding layers.                                                                    |
| `cmd/difffuzz`                    | Command difffuzz is a fuzzing harness for DiffEntries, checking that two independently signed entries of the same kind produce a valid diff.         |
| `cmd/gencorpus`                   | Command gencorpus writes a seed fuzzing corpus from the committed golden vectors.                                                                    |
| `cmd/soroauth`                    | Command soroauth is the CLI for building, signing, and inspecting Soroban authorization entries.                                                     |
| `cmd/soroauthwasi`                | Command soroauthwasi is the WASI build of the soroauth CLI, for use in browser and edge environments.                                                |
| `conformance`                     | Package conformance runs the cross-implementation conformance suite against a soroauth signing stack.                                                |
| `conformance/cmd/conformance-run` | Command conformance-run executes the conformance suite and reports results as JSON.                                                                  |
| `e2e`                             | Package e2e contains end-to-end tests that run against the Stellar testnet.                                                                          |
| `examples/remote-signer`          | Package main demonstrates using a remote HTTP signer with soroauth.                                                                                  |
| `fireblocks`                      | Package fireblocks provides a soroauth.Signer backed by the Fireblocks MPC custody platform.                                                         |
| `frost`                           | Package frost provides a FROST (Flexible Round-Optimized Schnorr Threshold) signing adapter for soroauth.                                            |
| `integrations/action`             | Package action provides a GitHub Actions helper for soroauth-based signing workflows.                                                                |
| `internal/decodepolicy`           | Package decodepolicy enforces the depth and size limits applied when decoding untrusted XDR.                                                         |
| `internal/doccheck`               | Package doccheck verifies that every exported identifier in a package has a doc comment.                                                             |
| `internal/invariants`             | Package invariants provides assertion helpers used in tests and debug builds.                                                                        |
| `internal/readmesnippets`         | Package readmesnippets extracts and verifies the code snippets embedded in README.md.                                                                |
| `internal/wasmcore`               | Package wasmcore provides the low-level WASM section reader shared by the CLI and the WASI build.                                                    |
| `internal/xdrcopy`                | Package xdrcopy deep-copies XDR structs via marshal/unmarshal so callers never share memory with library internals.                                  |
| `policy`                          | Package policy provides a Signer decorator that enforces caller-supplied signing policies before delegating to an inner Signer.                      |
| `remote`                          | Package remote implements the HTTP signing protocol: a reference server and a client Signer that transmits the preimage rather than just the digest. |
| `rpcflow`                         | Package rpcflow provides the two-pass simulation and submission flow for Soroban transactions.                                                       |
| `rpcflow/rpcfixture`              | Package rpcfixture provides deterministic RPC stubs for testing rpcflow without a live network.                                                      |
| `scripts/changelog-check`         | Command changelog-check verifies that CHANGELOG.md contains an entry for the version named in go.mod.                                                |
| `scripts/checkbench`              | Command checkbench fails when a signing-path benchmark exceeds its committed alloc or byte budget.                                                   |
| `scripts/checkcov`                | Command checkcov fails when test coverage for a package falls below its committed floor.                                                             |
| `scripts/cibudget`                | Command cibudget reports and gates the total CI wall-clock budget across all workflows.                                                              |
| `scripts/cilocal`                 | Command cilocal runs the full CI suite locally in Docker, mirroring the GitHub Actions environment.                                                  |
| `scripts/docsite`                 | Command docsite builds the repository's Markdown documentation into a navigable, searchable static HTML site.                                        |
| `scripts/frozengen`               | Command frozengen regenerates the frozen golden vectors and fails if the output differs from what is committed.                                      |
| `scripts/gen-pkgmap`              | Command gen-pkgmap generates the package-map section of ARCHITECTURE.md from the repository's actual package list.                                   |

<!-- END GENERATED PACKAGE MAP -->

## Untrusted input

`Inspect` and the CLI are pointed at entries from elsewhere by design, so the
base64 decoder and every recursive walk over an entry are bounded on purpose.
`DecodeAuthorizationEntry` applies 64 levels of nesting and 1 MiB of decoded
input, and returns `ErrDecodeLimit` when either bites. `Inspect`,
`ValidateDelegateOrder`, the credential-node walk in `AuthorizeEntry`, and
`WithDelegates` refuse a tree nested past 64 levels for the same reason. The
values and their rationale live on the constants in `decode.go`. This does not
change any emitted bytes: the limits only bound what the library is willing to
read.

A delegate tree has one depth policy, `MaxDelegateDepth` (54), derived from that
decode bound: it is the deepest fully signed tree `DecodeAuthorizationEntry`
admits, so soroauth never signs a tree it cannot read back, and it is below the
host's own limit (96 levels with ed25519 signatures). `WithDelegates`,
`ValidateEntry`, `AuthorizeEntry` and `StreamingSign` all refuse a deeper tree
with `ErrDelegateDepthLimit`. [docs/host-rules.md](docs/host-rules.md) derives
both numbers from the host source and records the measurements.

## The delegate model

Under CAP-71-01 an account may authenticate through delegated signers instead of
signing itself. The tree can nest arbitrarily:

![The delegate tree: an account at the top level, with delegates A and B, and a nested delegate A1 under A. Every node signs one payload, bound to the top-level address.](docs/diagrams/delegate-tree.svg)

The source is
[`docs/diagrams/delegate-tree.dot`](docs/diagrams/delegate-tree.dot); regenerate
the SVG with `make diagrams`.

<details>
<summary>Text fallback of the same tree, for terminal readers</summary>

```text
account  (top-level, signature may be ScvVoid)
├── delegate A
│   └── delegate A1        ← nested, same payload
└── delegate B
```

</details>

**Every node signs the same payload**, bound to the _top-level_ address. Three
consequences the code enforces:

- One address appearing at two depths is filled by a **single** `AuthorizeEntry`
  call, and both nodes receive byte-identical signatures.
- Once any node is signed the expiration is fixed; signing another node at a
  different `validUntilLedger` is refused.
- Each delegates array is sorted by the **XDR encoding** of the address and
  checked for duplicates within that level. Across levels, repeats are legal.

An unsigned node only fails if the account's `__check_auth` calls
`delegate_account_auth` for it — the host then passes that node's signature to
the delegate (CAP-71-01, _Semantics → `delegate_account_auth`_). The recommended
contract pattern delegates to every listed signer, so treat unsigned nodes as
failing unless you know the account's policy.

## Correctness model

soroauth is evidence-driven. Two independent gates:

**Golden vectors** — `testdata/vectors/*.json`, generated by
`testdata/gen/gen.mjs` against a pinned `@stellar/stellar-sdk@17.1.0`. For each
case `golden_test.go` asserts the preimage bytes, the payload hash, and the
final signed entry are byte-identical to the reference. Delegate vectors also
reproduce `WithDelegates` from the recorded _unsorted_ input, so ordering is
proven rather than re-read. CI regenerates and fails on drift.

**Passkey shape vectors** — `testdata/vectors/passkey/*.json`, generated by
`testdata/gen/gen-passkey.mjs` against a pinned `smart-account-kit@0.10.0`. For
each case `passkey_golden_test.go` asserts `Secp256r1SignatureScVal` reproduces
the reference library's `{public_key, signature}` map byte for byte, including
the leading-zero and high-bit edge encodings, and that the library's complete
return value is that map wrapped in a one-element vector. This is the one shape
in the library with no CAP behind it: a custom account's `__check_auth` defines
its signature ScVal, so the evidence is a real wallet library's output. The two
generators share one directory and one drift check.

**Live testnet** — `e2e/` (build tag `e2e`) submits real transactions covering
all three arms, classic multisig, three contract fixtures (`modular-account`,
`session-keys`, `threshold-account`), and deliberate rejections that assert the
_specific_ error: the host's for a refused signature, and the contract's own
code for an expired session key or an M-1 threshold. Results in
[e2e/RESULTS.md](e2e/RESULTS.md).

The rejection scenarios matter as much as the acceptances: they are what stop
the accepting scenarios from passing by accident. Two of them originally passed
while proving nothing, which is why every new failure test must assert _which_
failure.

The passkey path — browser ceremony, assertion verification, the
challenge-binding check, and which wallet contract a signature ScVal targets —
has its own guide: [docs/passkeys.md](docs/passkeys.md). Teams replacing
hand-rolled signing code have [docs/migrating.md](docs/migrating.md): pattern
mappings, the four JS-SDK differences, and the byte-identical verification step.

## Non-goals

soroauth is not a transaction builder, an RPC client, a key manager, or a
human-readable "what am I signing" explainer. It consumes go-stellar-sdk's
`txnbuild` and `clients/rpcclient` rather than wrapping them, and `Inspect`
reports structure only. `adapters/walletsdk` is the one place a wallet SDK is
named, and it is a module of its own so that importing soroauth never drags one
along.

## Extending it

- **New signer**: implement `Signer`. The `ScVal` you return is written
  verbatim.
- **Anything touching the wire format**: cite the CAP and ship a golden vector.
- **New rejection test**: assert the specific host error, not just failure.
