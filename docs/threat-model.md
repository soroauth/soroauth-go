# Threat model

This page describes the trust boundaries around soroauth and points to the
per-signer custody table instead of repeating it.

## Assets

- Private signing keys or shares used to authorize a Soroban entry.
- The exact bytes a signer approves: the `HashIdPreimage` and its 32-byte
  `SHA-256` payload.
- The signed `SorobanAuthorizationEntry` and the transaction that carries it.

## Components and trust boundaries

- **The calling process** assembles or receives an entry, asks a `Signer` to
  sign the payload, and writes the returned `ScVal` into the credential nodes. A
  compromised process can change the entry, the payload presented to the signer,
  or the signed result before submission.
- **The signer** produces the signature `ScVal`. Some shipped signers hold key
  material in this process; others delegate custody to a hardware device, KMS,
  Vault, authenticator, or remote service. The exact custody, what the library
  and backend see, and what an attacker gains for every shipped signer are in
  [the trust-boundaries table in signers.md](signers.md#trust-boundaries).
- **The Stellar network and RPC** validate the entry and consume its nonce. The
  library does not contact RPC itself; the caller chooses the RPC endpoint and
  the two-pass simulation flow.
- **Custom account contracts** define their own `__check_auth` and signature
  shape. A signature shape that the library cannot verify offline is not a
  verified signature.

## What the library can and cannot enforce

`soroauth` enforces deterministic encoding, entry immutability, address
targeting, expiration matching, delegate ordering, and local verification for
the signers that know their shape. It cannot verify a custom account's
signature, cannot see a remote backend's key custody, cannot check account
signer weights or thresholds, and cannot guarantee that a signer's operator has
protected its credentials. Those checks belong to the caller, the contract, and
the signer operator.

The per-signer table is the single source of truth for which signer holds what,
and `signer_boundaries_test.go` fails CI when a new `Signer` implementation is
added without a row in that table.

## Status

The library is `v0.1.0` and unaudited. These boundaries describe how the code is
intended to work; they are not a security audit.
