# Runbook — Wrong Signature Suspected

**For when this library is suspected of producing an incorrect signature.**
Write this when you are under time pressure: short steps, specific commands.

This runbook is distinct from [incident_runbook.md](incident_runbook.md), which
covers failed or suspicious signatures during normal operations. This runbook is
for the specific case where you believe soroauth itself computed the wrong
preimage, payload, or signature — a potential library fault.

---

## ⏱ What to capture immediately — before anything else

Evidence is lost fastest in this scenario. Capture everything in this list
**before** retrying, amending, or resubmitting.

| Item                                   | How to capture                                            | Why it matters                                                         |
| -------------------------------------- | --------------------------------------------------------- | ---------------------------------------------------------------------- |
| The entry as it was **before** signing | Your code's pre-sign entry base64, or the simulate output | The preimage depends on the unsigned entry's nonce and invocation tree |
| The entry as it was **after** signing  | Your code's post-sign entry base64                        | The signed entry is the evidence; don't discard it                     |
| The `validUntilLedger` value used      | The value passed to `AuthorizeEntry`                      | The preimage encodes this, not the entry's stored expiration           |
| The network passphrase                 | `testnet` / `public` / custom                             | The preimage encodes the network ID                                    |
| The signer address                     | The `G…` address passed or returned by `signer.Address()` | Needed to identify which credential node was targeted                  |
| The transaction hash (if submitted)    | From the submission response or `stellar.expert`          | Needed to retrieve the submitted envelope                              |
| The raw error from the host (if any)   | The `soroban_sdk` error or RPC error string               | Distinguishes library fault, caller fault, and host change             |
| The soroauth version                   | `go list -m github.com/soroauth/soroauth-go`              | Needed to identify if this is a known issue                            |

**Nonces and payloads are not secrets. Seeds are. Never include a signing seed
in a public issue, bug report, or Slack message.**

---

## Step 1 — Reproduce the payload from the submitted envelope

If you have the submitted envelope, extract the entry and recompute the payload:

```sh
# 1. Inspect the signed entry to see what the library stored.
soroauth inspect --entry <signed-entry-base64>
# Shows credential type, address, validUntilLedger, nonce, signed status.

# 2. Recompute the payload from the signed entry.
#    Use the validUntilLedger that was passed to AuthorizeEntry, not necessarily
#    what `inspect` shows (they should match; a mismatch is itself a finding).
soroauth payload --entry <signed-entry-base64> \
    --valid-until <validUntilLedger> \
    --network testnet   # or public or the passphrase string
# Prints: preimage (base64) and payload (hex).

# 3. Verify the signature matches the payload.
soroauth verify --entry <signed-entry-base64> --network testnet
# Reports per-node: verified / unsigned / invalid / cannot_check
```

Record all three outputs verbatim. A `verified` verdict from step 3 means the
library's signature is internally consistent; the problem is likely a caller
fault or a host change. An `invalid` verdict means the signature does not match
the payload, which is a library fault candidate.

---

## Step 2 — Distinguish library fault, caller fault, and host change

Work through the cases in order. Stop when you find the cause.

### Case A — Caller fault: wrong `validUntilLedger`

The preimage encodes `validUntilLedger` from the **function argument**, not from
the entry's stored `signatureExpirationLedger`. If your code computes them
separately, they can diverge.

**Check:** does the `validUntilLedger` you passed to `AuthorizeEntry` match what
`soroauth inspect` shows in the entry?

If not: the mismatch is the fault. The signer signed one expiration; the entry
carries another. Fix: pass the same value to both.

### Case B — Caller fault: wrong network passphrase

The preimage encodes `SHA-256(network_passphrase)` as `networkId`. Signing on
testnet and submitting to mainnet (or vice versa) produces a valid-looking
signature that the host will reject.

**Check:** run `soroauth payload` with both `--network testnet` and
`--network public`. The payloads will differ. Which one did the signer receive?

### Case C — Caller fault: wrong signer address / mis-targeted node

`AuthorizeEntry` writes the signature only onto credential nodes whose address
equals the target. If the target was wrong (e.g., `--for` pointed at the wrong
address, or `signer.Address()` returned the wrong key's address), the correct
node was left unsigned and the wrong node may have been signed.

**Check:** `soroauth inspect` lists every node and its address. Does the signed
node match the account the host expected to authorize?

### Case D — Caller fault: pre-signing mutation

If your code modified the entry **after** simulation but **before** signing
(added arguments, changed the invocation tree, modified the nonce), the payload
the signer saw does not match the entry that was submitted.

**Check:** are your pre-sign and post-sign entry base64 strings from the same
in-memory state? Run `soroauth inspect` on both; compare nonce and
`rootContract`/`rootFunction`.

### Case E — Host change: protocol upgrade or rule change

If this is a newly deployed network or a fresh protocol upgrade, the host's
preimage format may differ from what the library implements.

**Check:** what protocol version is the network? (`soroauth inspect --entry ...`
does not show this; check with `getLatestLedger` RPC or the network's explorer.)
Compare against the CAPs the library implements (CAP-46-11, CAP-71-01,
CAP-71-02).

If a protocol upgrade broke signing, this is a library update issue, not a
library fault.

### Case F — Library fault: preimage or payload computed incorrectly

If none of the above cases apply and `soroauth verify` reports `invalid`, this
is a library fault candidate.

**What to report (see below — do not post publicly yet):**

- The unsigned entry base64 (pre-sign).
- The signed entry base64 (post-sign).
- The `validUntilLedger` value.
- The network passphrase.
- The signer address.
- The `soroauth` version.
- The output of `soroauth payload` and `soroauth verify` on the signed entry.
- The error the host returned (if submitted).

---

## Step 3 — What must not go in a public issue

Before filing a GitHub issue:

- **Do not include signing seeds, private keys, or KMS credentials.** The entry
  base64, nonce, and payload hash are not secrets; the seed is.
- **Do not include production account addresses** if they could be linked to
  funds at risk.
- **Do not include internal infrastructure details** (RPC URLs, internal
  hostnames) if they are not public.

If you believe this is a library fault, report it privately first:

> **Private reporting:** use GitHub Security Advisories for this repository. See
> [SECURITY.md](../SECURITY.md) for instructions. A wrong-signature bug in a
> library that moves funds is a security-relevant report even if no funds were
> lost.

---

## Step 4 — Collect the submitted envelope (if on-chain)

If the transaction was submitted, the signed envelope is on-chain and
retrievable:

```sh
# Using stellar-cli (requires the transaction hash):
stellar tx fetch <txhash> --network testnet

# The envelope XDR can then be decoded with the CLI's decode subcommand
# or inspected with soroauth:
soroauth inspect --entry <entry-base64-extracted-from-envelope>
```

The on-chain entry is exactly what the host verified. Comparing it against your
pre-submit entry confirms whether the envelope was mutated after signing.

---

## Linked references

- [incident_runbook.md](incident_runbook.md) — broader incident handling for
  failed or suspicious signatures.
- [key_compromise.md](key_compromise.md) — what to do if a signing key is
  compromised.
- [SECURITY.md](../SECURITY.md) — private vulnerability reporting.
- [ARCHITECTURE.md](../ARCHITECTURE.md) — the preimage table and signing flow.
- [docs/choosing-arm.md](choosing-arm.md) — choosing the right credential arm.
