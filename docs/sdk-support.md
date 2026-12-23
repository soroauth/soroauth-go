# Supported go-stellar-sdk versions

`soroauth` builds on the Go SDK's XDR types and nothing else from it: every
`SorobanAuthorizationEntry` this library signs is a `go-stellar-sdk` struct.
That makes the SDK version a correctness input, not just a build input, so which
versions are supported — and how the pin moves — is stated here rather than left
to `go.mod` alone.

## Current pin and minimum

`go.mod` requires `github.com/stellar/go-stellar-sdk` v0.9.0, and the README's
install floor is "v0.7.3 or later". v0.7.3 is also the minimum supported
version: the authorization-entry wire types come from the SDK's `go-xdr`
dependency (`v0.0.0-20260806060815-dc590f17552a`), and an older SDK may carry
older shapes of those types. `adapters/walletsdk` names the same v0.9.0 in its
own `go.mod`, with a `replace` back to the repository root so it is tested
against this checkout.

## Upgrade cadence

Upgrades are deliberate and manual. No automation moves the pin: a bump is
always a reviewed commit, because which version is supported is a correctness
input rather than a dependency to keep current. Automation only watches the
GitHub Actions pins (see `.github/dependabot.yml`, which covers the
`github-actions` ecosystem).

What automation does do is notice the SDK moving first.
`.github/workflows/ci-sdk-main.yml` runs nightly against `go-stellar-sdk@main`,
in a workflow of its own so a break there can never turn the pinned build red.
It builds, runs the suite, and runs the golden vectors — the wire format is what
a bump is most likely to move, and a vector that stops matching is the finding
worth having. A failure updates one rolling tracking issue rather than filing a
new one each night, and a run that passes is visible as a green badge in the
README, so a job that has stopped running is distinguishable from a job that
keeps succeeding.

A break under `main` is not a reason to bump the pin. It is the answer to "is
there anything to bump for yet?"; the pin moves by the process below, when
someone decides the SDK's change is one this library wants.

There is no fixed schedule, and not every SDK release triggers an upgrade. The
pin moves when the SDK ships something this library needs:

- protocol helpers a supported network requires (see the CAP-85 section below
  for the Protocol 28 assessment; the helpers landed in v0.7.0),
- a security fix in the SDK or in the XDR types it carries,
- an XDR change that affects the authorization-entry wire format.

## What an upgrade must prove

An SDK bump is a commit like any other, and it carries the same evidence:

- `make` (fmt, vet, test) is green.
- `make vectors-check` passes: the preimage, payload and signed entry are still
  byte-identical to `@stellar/stellar-sdk@17.1.0`. A vector that disagrees means
  the Go code is wrong until proven otherwise — vectors are never edited by
  hand.
- A bump that touches protocol behaviour also gets a live run (`make e2e`)
  before it lands.
- The change is recorded in `CHANGELOG.md`, and the README floor, the CAP-85
  section, the Bindings table and this page move together in the same commit. A
  breaking SDK change moves soroauth's own version accordingly, since this
  project adheres to Semantic Versioning (see `CHANGELOG.md`).

## The Go floor

`go.mod` requires **Go 1.26.3**. There is deliberately no `toolchain` line: Go
removes one that merely repeats the `go` directive, so it can only say something
once a patch release above the floor exists. The previous pairing was
`go 1.25.0` with `toolchain go1.25.4` — a patch above the floor — and the
equivalent should be added again when 1.26.x ships.

The floor moves only when a dependency forces it, never for taste. It last moved
on 2026-10-20, when `github.com/prometheus/client_golang` v1.25.0 — pulled in by
the metrics hooks — declared `go 1.26.0` in its own `go.mod`. A module cannot
require less than its dependencies, so the floor moved with it:

    $ grep '^go ' $(go env GOMODCACHE)/github.com/prometheus/client_golang@v1.25.0/go.mod
    go 1.26.0

That bump arrived as a Dependabot pull request, which is how the floor moved
without any document saying so, and `ci-adapters`, `ci-go`, `ci-image` and
`ci-node` went red on main. All three adapter modules, the README and
CONTRIBUTING now name the same version.

It moved twice in two days: to 1.26.0 for `client_golang`, then to 1.26.3 when
the FROST threshold-signer dependencies landed in 22197c4. Both times the
adapters were left behind and `ci / adapters` went red, because the version
lives in five files and nothing coupled them.
`TestAdapterModulesMatchTheRootGoFloor` and `TestDocumentedGoFloorMatchesGoMod`
in `internal/doccheck` now do that coupling: an adapter or a README that
disagrees with `go.mod` fails the build rather than CI on main.

When the floor moves again, move it everywhere in one commit: `go.mod`, every
`adapters/*/go.mod`, the README's install line, CONTRIBUTING's setup section,
this page, and `CHANGELOG.md`. A floor that is only true in `go.mod` is a floor
nobody can act on.

## What conformance means

An implementation conforms to this repository's wire format when it passes every
case in `testdata/conformance/cases.json` through the conformance runner, with
`pass: true` in the report: the same preimage, payload and signed-entry bytes as
the golden vectors, and a refusal wherever a case expects one. It covers those
cases only, for the suite's schema version, and says nothing about an
implementation's key handling or about operations the suite does not list.

A project conforms once it has actually run the suite and passed; no third-party
implementation is claimed to here. The interface is documented in
[testdata/conformance/README.md](../testdata/conformance/README.md#testing-an-external-implementation).

## Binding conformance

The five language bindings (C, JVM, Node, Python and Rust) are all driven by the
single committed corpus in `testdata/conformance/cases.json`. Each case is
derived from a file under `testdata/vectors/`, and every binding emits the same
NDJSON-shaped result for signing and inspection operations. Binding CI jobs
compare those results against the Go oracle and fail on a disagreement, naming
the binding and corpus case.

This proves byte agreement at the level of the committed corpus. It does not
prove a live network result or replace the host's ledger-side authorization
checks. It deliberately cannot hide a bug shared by every offline
implementation, and a failing deliberately-corrupted binding result must remain
visible rather than being normalized or skipped.

## CAP-85 and Protocol 28

CAP-85 introduces externally managed contract executables. It does **not** add a
Soroban credential arm or a signing-preimage variant, so soroauth's
authorization preimage construction requires no CAP-85-specific change.

The current SDK pin, `go-stellar-sdk` v0.9.0, already includes Protocol 28 XDR
support: the SDK's own changelog records CAP-85 and CAP-83 support in v0.7.0.
The earlier text on this page described Protocol 28 helpers as a "pending case";
that is no longer accurate — the helpers landed in v0.7.0 and the pin has since
moved to v0.9.0.

The full assessment, with evidence (live RPC output, XDR lines checked), lives
in the README's [CAP-85 / Protocol 28](../README.md#cap-85--protocol-28)
section. That section and this page move together whenever the SDK pin changes:
a bump that touches protocol behaviour gets a new golden vector and, when
observable behaviour changes, a live e2e run before it lands.

Re-check this assessment when the Go SDK pin changes or a later CAP changes
authorization-entry XDR or the signing preimage.

## Bindings

Five language bindings live in the `bindings/` directory. The table below states
the publish status, registry, and coordinates for each.

| Binding          | Directory          | Published | Registry                   | Package name                                                                                                | Version |
| ---------------- | ------------------ | --------- | -------------------------- | ----------------------------------------------------------------------------------------------------------- | ------- |
| Node.js (Wasm)   | `bindings/node/`   | Yes       | npm (`registry.npmjs.org`) | `@soroauth/node`                                                                                            | 0.1.0   |
| Python (CFFI)    | `bindings/python/` | No        | —                          | `soroauth` (name reserved; not yet uploaded to PyPI)                                                        | 0.1.0   |
| Rust crate       | `bindings/rust/`   | No        | —                          | `soroauth` (not published to crates.io; `publish = false`)                                                  | 0.1.0   |
| JVM (FFM)        | `bindings/jvm/`    | No        | —                          | `org.soroauth:soroauth-jvm` (name and coordinates defined in `pom.xml`; not yet published to Maven Central) | 0.1.0   |
| C shared library | `bindings/c/`      | No        | —                          | `libsoroauth` (C ABI; distributed as a release artifact, not through a package registry)                    | —       |

**Notes:**

- The Node.js binding (`@soroauth/node`) is the only one currently installable
  from a registry. Install it with `npm install @soroauth/node`.
- All other bindings are built from source. Each `README.md` inside its
  `bindings/<lang>/` directory describes how to build and use it.
- Unpublished bindings carry version numbers in their manifests
  (`pyproject.toml`, `Cargo.toml`, `pom.xml`), but those numbers do not
  correspond to published releases.
- The C binding has no package manifest; it is distributed as a compiled
  `.so`/`.dylib` alongside `libsoroauth.h` via GitHub release assets.

## For consumers

`go get` resolves the SDK to at least v0.7.3 through Go's version selection,
because this module requires it. This repository's suite proves the pinned
version only; if your module requires a newer SDK, that combination is outside
what CI checks — pin back to the tested version, or run the suite against yours
before signing anything valuable with it.
