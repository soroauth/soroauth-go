# Compatibility and deprecation policy

This page describes what a release promises. The project is currently `v0.1.0`:
the pre-1.0 status is real, so consumers should pin a version and run the
frozen-vector and integration tests before upgrading.

## Compatibility surfaces

| Surface       | Promise                                                                                                        | How to detect a change                               |
| ------------- | -------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------- |
| Go API        | Exported Go names and their documented semantics remain source-compatible within a minor release.              | `go test`, `go vet`, and the package docs.           |
| Wire output   | Signed preimages, authorization-entry XDR, and assembled transaction bytes must not change accidentally.       | Frozen vectors, parity tests, and the release notes. |
| CLI flags     | Existing commands and flags keep their meaning; a renamed or removed flag is a breaking change.                | `soroauth man`, CLI tests, and the changelog.        |
| JSON          | Object names and documented fields are stable; new fields are additive unless the release notes say otherwise. | CLI JSON tests and the command reference.            |
| Vector schema | Vector files carry a schema version and loaders reject unknown versions.                                       | `make vectors-check` and the vector README.          |
| SDK support   | The supported `go-stellar-sdk` floor and pin are recorded in `docs/sdk-support.md`.                            | The compatibility table and `go.mod`.                |

An implementation detail is not a compatibility promise merely because it is
visible in a log. In contrast, anything a caller must parse, sign, store, or
reproduce is a public surface and must be reviewed as such.

## Versioning

Releases follow Semantic Versioning. The release version is the module tag and
the CLI's `version` output. Generated vectors and protocol references are
versioned separately where their schema is independent of the Go module. This
policy covers the root Go module and its CLI.

soroauth is at v0.x and unaudited. Pin an exact version, and do not read this
page as a claim that the library has been proven in production.

### What a minor and a patch release may change

This is the promise for releases before 1.0. A minor release is `v0.Y.0`; a
patch release is `v0.Y.Z`.

| Change                                                            | Minor release                                                | Patch release                                              |
| ----------------------------------------------------------------- | ------------------------------------------------------------ | ---------------------------------------------------------- |
| Add an exported name, CLI flag or JSON field                      | Yes                                                          | No                                                         |
| Remove or rename one, or change its documented meaning            | Yes, called out prominently in `CHANGELOG.md`, with guidance | No                                                         |
| Change the signed preimage, entry XDR or assembled transaction    | Only with the CAP that requires it and a golden vector       | Only to correct a wire-format bug, treated as security fix |
| Refuse an input that was accepted before                          | Yes, listed in `CHANGELOG.md`                                | Only as part of a bug or security fix, listed there        |
| Fix a bug while keeping the documented API and wire behaviour     | Yes                                                          | Yes                                                        |
| Raise the Go floor or the `go-stellar-sdk` pin (`sdk-support.md`) | Yes                                                          | Not promised either way                                    |

A wire-format correction is security-sensitive even when no Go signature
changes. Migration guidance comes with any change that makes a caller edit code
or stored data.

## Protocol versions per release

| Release | Date       | `go-stellar-sdk` | Source-account and legacy arms | V2 and delegates arms | Testnet protocol in its recorded run |
| ------- | ---------- | ---------------- | ------------------------------ | --------------------- | ------------------------------------ |
| v0.1.0  | 2026-09-16 | v0.7.3           | Protocol 20 or later           | Protocol 27 or later  | 28                                   |

The arm minimums are the ones `ArmProtocolVersion` in
[`protocolmatrix.go`](../protocolmatrix.go) records from each CAP, and the
[README's table](../README.md#protocol-version-support) cites. That variable is
newer than v0.1.0, which implements the same four arms. The testnet column is
what was observed on the day, from
[`e2e/RESULTS.md`](https://github.com/soroauth/soroauth-go/blob/v0.1.0/e2e/RESULTS.md)
at the tag; it is not a promise about later protocols. A release adds its row
here.

## Deprecation and support

Deprecate an exported name or CLI flag before removing it. The deprecation must
say what replaces it, appear in Go documentation or `soroauth man`, and be
listed in the changelog. Keep the deprecated path working for at least the next
minor release when practical; security fixes may shorten that window, but the
reason must be documented.

### How long a release is maintained

The project supports the current release line and the immediately previous minor
line for fixes that affect security or make the documented workflow unusable. A
line is therefore maintained until the second minor release after it. There is
no calendar window: no number of months is promised. Older lines are best-effort
only, and a release is not supported merely because its tag remains
downloadable.

Today the only release is v0.1.0, so v0.1 is the only supported line. Report
security problems as [SECURITY.md](../SECURITY.md) describes, and everything
else as [SUPPORT.md](../SUPPORT.md) describes. Never include secret seeds in a
compatibility report.

## Generated compatibility matrix

The byte-stable [compatibility matrix](../testdata/compatibility-matrix.json) is
generated from the repository's package manifests and protocol metadata. It must
match `bash scripts/gen-matrix.sh`; CI runs `make matrix-check` so a stale
matrix cannot merge.

## Upgrade checklist

1. Read the release's `CHANGELOG.md` and `docs/sdk-support.md`.
2. Run the frozen-vector, parity, CLI, and integration tests.
3. Compare JSON output and transaction bytes if your application stores either.
4. Re-check the signer and RPC operational assumptions after any adapter or
   verification-service change.
