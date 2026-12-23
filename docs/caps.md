# CAP reference

This page lists every Stellar Core Advancement Proposal (CAP) the library
implements or depends on, what it governs, and where in the source it is
enforced.

Links point to the CAP text in the stellar/stellar-protocol repository. Do not
rely on summaries here for normative content; read the CAP itself.

## Core credential CAPs

| CAP                                                                                      | Governs                                                                                                                                                                                                                                                                                                                                                                                                           | Enforced in                                                                   |
| ---------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| [CAP-46-11](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0046-11.md) | Defines `SOROBAN_CREDENTIALS_ADDRESS` (the legacy arm) and the `ENVELOPE_TYPE_SOROBAN_AUTHORIZATION` (9) preimage. Protocol version 20.                                                                                                                                                                                                                                                                           | `preimage.go`, `arm.go`, `address.go`, `doc.go`, `compat.go`                  |
| [CAP-71-01](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0071-01.md) | Defines `SOROBAN_CREDENTIALS_ADDRESS_V2` and `SOROBAN_CREDENTIALS_ADDRESS_WITH_DELEGATES`. Introduces `ENVELOPE_TYPE_SOROBAN_AUTHORIZATION_WITH_ADDRESS` (10), which binds the signer's address into the payload. Specifies the delegate-signing algorithm: every node in the tree signs the same top-level payload. Requires delegates to be sorted ascending by XDR-encoded address bytes. Protocol version 27. | `preimage.go`, `arm.go`, `authorize.go`, `delegates.go`, `batch.go`, `doc.go` |
| [CAP-71-02](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0071-02.md) | Explicitly preserves `SOROBAN_CREDENTIALS_ADDRESS`; states that deprecation may be considered in a later protocol but is not enacted here. Defines `SOROBAN_CREDENTIALS_ADDRESS_WITH_DELEGATES` as a new type rather than a modification of the legacy type, so the legacy wire format remains stable. Protocol version 27.                                                                                       | `compat.go`, `protocolmatrix.go`, `doc.go`, `cmd/soroauth/explain_error.go`   |

## Supporting CAPs

| CAP                                                                                | Governs                                                                                                                                                                                                                                             | Enforced in                                                 |
| ---------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------- |
| [CAP-15](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0015.md) | Defines fee-bump transactions. A fee-bump envelope wraps an inner transaction; the inner transaction carries the `SorobanAuthorizationEntry` values. The library extracts entries from the inner transaction, not from the outer fee-bump envelope. | `envelope.go`, `rpcflow/simulate.go`, `adapters/walletsdk/` |

## CAPs cited in documentation but not directly enforced by library code

| CAP                                                                                | Topic                                                                                                                                                                                                       |
| ---------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [CAP-27](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0027.md) | Multi-signature and weighted threshold semantics for classic accounts. Relevant to `AccountMultiSigner` and the host's `check_account_authentication` rule (max 20 signatures, strict ascending key order). |
| [CAP-83](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0083.md) | Referenced in documentation as context for future passkey / secp256r1 signer work. No library code targets it today.                                                                                        |
| [CAP-85](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0085.md) | Referenced in `docs/ISSUE_BACKLOG.md` as a future documentation note once `go-stellar-sdk` has Protocol 28 helpers. No library code targets it today.                                                       |
