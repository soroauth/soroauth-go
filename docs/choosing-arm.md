# Choosing a credential arm

> **If the vocabulary (arm, payload, delegates) is new, skim
> [docs/glossary.md](glossary.md) first.** This guide assumes you know what a
> `SorobanAuthorizationEntry` is and why you need to sign one.

soroauth supports all four credential arms. This page takes you from your
situation to the right arm, states the trade-off of each, and covers when the
delegates arm is worth its added complexity.

---

## Quick-decision table

| I need to …                                                            | Use arm                    | Go call                                              |
| ---------------------------------------------------------------------- | -------------------------- | ---------------------------------------------------- |
| Authorize a classic-account address, minimum code, any protocol        | **Legacy address** (arm 1) | `AuthorizeEntry` with an `Ed25519Signer`             |
| Same but want the signer address bound into the signed bytes           | **V2** (arm 2)             | `UpgradeToV2` then `AuthorizeEntry`, or record as V2 |
| Authorize a smart-contract account that delegates to external signers  | **Delegates** (arm 3)      | `WithDelegates` then `AuthorizeEntry` per delegate   |
| The entry comes from `simulateTransaction` and the source is the payer | **Source-account** (arm 0) | `AuthorizeEntry` passes it through unchanged         |

---

## Arm 0 — source account (`SOROBAN_CREDENTIALS_SOURCE_ACCOUNT`)

The transaction's source account authorizes implicitly through the transaction's
own envelope signature. No credential signing is needed. `AuthorizeEntry` passes
source-account entries through unchanged, so you can call it without branching.

**Use when:** the authorizing address is the same account that submits the
transaction.

**Do not use when:** the authorizing address differs from the submitter.

---

## Arm 1 — legacy address (`SOROBAN_CREDENTIALS_ADDRESS`)

The classic address arm, available from protocol 20 (CAP-46-11). The signed
bytes cover the network ID, nonce, expiration ledger, and the invocation tree.
The signer's own address is **not** included in the signed bytes.

**Use when:**

- You are authorizing a classic G-account address.
- You need compatibility with protocol versions below 27 (before CAP-71).
- Simplicity is more important than the narrow replay protection V2 adds.

**Trade-off:** Because the signer's address is absent from the signed bytes, a
key shared across two accounts could in principle produce a valid signature for
either account's entry, given the same nonce and expiration (the "shared-key
replay" case). In practice this case requires the caller to deliberately share a
signing key across accounts. It is not a risk in the common single-signer
pattern.

**CAP-71-02 notes:** this arm is **not deprecated, removed, or unsafe**. CAP-71-02
has a section explicitly titled "No deprecation of `SOROBAN_CREDENTIALS_ADDRESS`"
and states only that deprecation *may* be considered in protocol 28 or later.
The Protocol 28 upgrade guide lists no removal. `rs-soroban-env` main still
handles this arm.

---

## Arm 2 — address V2 (`SOROBAN_CREDENTIALS_ADDRESS_V2`)

Defined in CAP-71-01 and CAP-71-02 (protocol 27+). Identical to arm 1 except
the signed preimage is `ENVELOPE_TYPE_SOROBAN_AUTHORIZATION_WITH_ADDRESS` (10)
and includes the signer's address.

**Use when:**

- You are on protocol 27+.
- You want to close the shared-key replay case (see arm 1 trade-off above).
- You are building new code and have no protocol-version constraint.
- `simulateTransaction` returned a V2 entry (via `UseUpgradedAuth`).

**Trade-off:** V2 entries require protocol 27 on-chain. If you need to support
earlier protocol versions, use arm 1. The upgrade path is `UpgradeToV2`, which
only works on unsigned entries — once an entry is signed as V1, it cannot be
upgraded without resigning.

**How to get V2:** either call `UpgradeToV2` on a simulation-returned entry, or
set `SimulateTransactionRequest.UseUpgradedAuth = true` in the RPC call. The
latter asks for V2 on a best-effort basis; check the returned arm before signing.

---

## Arm 3 — address with delegates (`SOROBAN_CREDENTIALS_ADDRESS_WITH_DELEGATES`)

Defined in CAP-71-01 (protocol 27+). An address-bound credential tree where the
top-level account authenticates by listing delegates rather than (or in addition
to) signing itself.

**Use when:**

- The authorizing account is a **custom smart-contract account** whose
  `__check_auth` calls `delegate_account_auth` for external G-account signers.
- Multiple G-account signers must collectively authorize a single account without
  a multisig threshold on a classic account.
- You want to avoid putting the signer set on-chain on the classic-account
  threshold (it may be a contract concern, not a Stellar account concern).

**Trade-off:** Complexity. You must:

1. Call `WithDelegates` to build the tree with the right address ordering.
2. Call `AuthorizeEntry` once per signer address (using `ForAddress`).
3. Ensure every registered delegate is signed before submission, or the
   contract's `__check_auth` will return an error.
4. Run two simulation passes: record (unsigned), then enforce (signed). The
   enforce pass fills in the resources for the final transaction.

The signing payload is address-bound (same as arm 2), so the shared-key replay
case does not apply. All delegates sign the **same** payload bound to the
**top-level** address.

**When is the complexity worth it?**

- The account is a contract. Classic multisig lives on the account; contract
  account multisig lives in the contract. If your signer set must rotate
  independently of the Stellar account weight table, delegates is the right
  model.
- You need more than 20 signatures (classic multisig cap). The delegates tree
  supports deeper structures.
- You need nested delegation (a signer that itself delegates to sub-signers).

**When is it not worth it?**

- If you just need M-of-N classic-account multisig: use `NewAccountMultiSigner`
  (arm 1 or 2) and set the account's signing weights normally. No contract, no
  tree, no two-pass simulation.
- If you are integrating an existing contract that you did not write and you
  don't know whether it uses delegates: check with `soroauth inspect` and read
  the contract's `__check_auth` logic.

---

## Protocol version requirements

| Arm | Introduced      | Minimum on-chain protocol |
| --- | --------------- | ------------------------- |
| 0   | CAP-46-11, P20  | 20                        |
| 1   | CAP-46-11, P20  | 20                        |
| 2   | CAP-71-01, P27  | 27                        |
| 3   | CAP-71-01, P27  | 27                        |

Mainnet and testnet are on protocol 29 as of the date of this document. Protocol
version requirements are only a constraint if you operate a private network that
has not yet voted on P27.

---

## V2 address binding: what it closes and what it doesn't

V2 binds the signer's address into the payload:

```
preimage = ENVELOPE_TYPE_SOROBAN_AUTHORIZATION_WITH_ADDRESS {
    networkId,
    nonce,
    signatureExpirationLedger,
    address,       ← this is what V2 adds
    invocation,
}
```

**What this closes:** a scenario where a signing key is shared across two
accounts A and B, and a valid arm-1 signature for A can be replayed as a
signature for B on the same invocation tree and nonce.

**What this does not change:**

- The nonce is still per-entry, not globally unique across the account.
- The expiration ledger is not tied to any external time reference.
- The invocation tree is exactly the same as arm 1.

The practical exposure of the shared-key replay is narrow: it requires the
caller to deliberately share a signing keypair across two accounts and present
those accounts as equivalent authorization principals. It is not a vulnerability
in the common single-signer pattern.

---

## See also

- [docs/glossary.md](glossary.md) — terms used here, with CAP citations.
- [ARCHITECTURE.md](../ARCHITECTURE.md) — the preimage table and signing flow.
- [docs/host-rules.md](host-rules.md) — the host constraints on delegate ordering.
- [docs/multi-party-signing.md](multi-party-signing.md) — patterns for M-of-N
  signing across all arms.
- [docs/wrong-signature-runbook.md](wrong-signature-runbook.md) — what to do
  when the signed entry is rejected on-chain.
