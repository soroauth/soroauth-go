# Protocol Compatibility Matrix

This document is generated from `compatmatrix.go` by `go generate ./...`.
Do not edit it by hand; run `go generate` to regenerate.

Each cell shows what `CheckProtocolCompatibility` returns for that
credential arm at that protocol version:

- **accepted** — the arm exists at that protocol and behaves as defined.
- **rejected** — the protocol predates the arm; the transaction cannot be decoded.
- **accepted\*** — accepted, but with semantics that differ from an earlier protocol.
- **unknown** — not decided by any cited rule.

| Credential arm | Protocol 19 | Protocol 20 | Protocol 21 | Protocol 26 | Protocol 27 | Protocol 28 |
| --- | --- | --- | --- | --- | --- | --- |
| `source_account` | rejected | accepted | accepted | accepted | accepted | accepted |
| `address` | rejected | accepted | accepted | accepted | accepted\* | accepted\* |
| `address_v2` | rejected | rejected | rejected | rejected | accepted | accepted |
| `address_with_delegates` | rejected | rejected | rejected | rejected | accepted | accepted |

## Sources

- [CAP-46-11](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0046-11.md) — Soroban Authorization Framework (Protocol 20)
- [CAP-71-01](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0071-01.md) — Delegated Signers (Protocol 27)
- [CAP-71-02](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0071-02.md) — Address-Bound V2 Credentials (Protocol 27)

The `accepted*` verdict (DifferentSemantics) means `SOROBAN_CREDENTIALS_ADDRESS`
entries are accepted from Protocol 27 on, but the host additionally exposes an
empty delegate list to `__check_auth` (CAP-71-01). The authorization bytes and
the signature are unchanged.
