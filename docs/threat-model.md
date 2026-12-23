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

- Whether the caller's invocation tree is semantically valid for the target
  contract — the library only structurally walks the XDR
- Whether the caller's nonce has already been consumed on-chain — the host
  consumes nonces during application; offline code cannot know
- Whether the caller's fee configuration is sufficient for the enforcing pass
- Whether the caller's expiration is still valid at the time of submission — the
  host rejects when `current_ledger > signatureExpirationLedger`, but the
  library only stores the value the caller provided

**Code citations:**

- `authorize.go:78` — `ErrInvalidExpiration` check
- `authorize.go:92` — target-address matching
- `authorize.go:104` — already-signed node guard
- `batch.go:42` — `ErrMissingSigner` check
- `batch.go:55` — all-or-nothing error policy

### 2. Signer

**What the library assumes:**

- The signer's `Address()` returns the correct account or contract address
- The signer's `Sign()` method returns a valid `ScVal` map with the expected
  shape (public_key + signature for ed25519, or a custom map for `SignerFunc`)
- The signer will not mutate the preimage or payload arguments

**What the library checks:**

- `NewEd25519Signer` self-verifies its own signature and returns
  `ErrSignatureMismatch` on failure — `signer.go:61`
- `NewAccountMultiSigner` enforces keys sorted strictly ascending by 32-byte
  pubkey, rejects duplicate keys, zero keys, and more than 20 keys
  (`ErrTooManySignatures`) — `signer.go:92`
- Every `Signer.Sign()` call passes the context through (`ctx.Err()` checked
  before work) — so a cancelled context fails closed even on a path that never
  reaches a signer — `signer.go:38`
- `SignerFunc` is an adapter with no verification possible — the caller owns the
  signature shape — `signer.go:116`

**What it cannot check:**

- Whether the signer's key actually controls the address it claims — a
  misconfigured KMS key alias or wrong account address produces a service that
  starts cleanly and fails every submission on-chain, after fees. The library
  has no offline way to verify key-address ownership for custom accounts
- Whether the signer's output is deterministic across process boundaries — the
  library assumes ed25519 is deterministic but cannot enforce this for custom
  signers
- Whether a remote signer is honest or compromised — the library transmits the
  preimage and payload as-is; it does not validate the signer's correctness

**Code citations:**

- `signer.go:38` — context cancellation check
- `signer.go:61` — self-verification and `ErrSignatureMismatch`
- `signer.go:92` — multisig key validation (sorting, cap, duplicates)
- `signer.go:116` — `SignerFunc` advisory: "No verification is possible here"

### 3. RPC endpoint

**What the library assumes:**

- The RPC endpoint returns honest simulation results that match what the host
  would produce at execution time
- The network passphrase passed to preimage building matches the network the RPC
  serves (testnet vs public mainnet)
- The RPC response includes the correct credential arm per entry

**What the library checks:**

- The `e2e` test harness verifies RPC connectivity with a live call before
  relying on it — `e2e_test.go:28`
- Simulation responses are validated for the presence of authorization entries
  and resource footprints — `rpcflow` (if used) reports missing fields

**What it cannot check:**

- Whether the RPC endpoint is compromised or returning fabricated results — the
  library trusts the simulation output as-is. A hostile RPC can lie about the
  entries to sign, and `--network` from an endpoint makes that sharper
- Whether the RPC's protocol version matches the library's expectations — the
  library depends on the pinned `go-stellar-sdk` version for protocol details
- Whether the simulation was run in recording mode vs enforcing mode — the
  library does not re-run the enforcing pass; it only signs what was returned

**Code citations:**

- `e2e_test.go:28` — RPC liveness check: "Read the RPC URL from
  `SOROAUTH_RPC_URL` (default `https://soroban-testnet.stellar.org`) and verify
  with a live call before relying on it."
- `protocols/rpc/simulate_transaction.go` (pinned SDK) — the response shape and
  credential arm determination

### 4. Entry source

**What the library assumes:**

- The authorization entry XDR is well-formed and decodable
- The entry's `RootInvocation`, `Credentials`, `Nonce`, and
  `SignatureExpirationLedger` fields are consistent with each other
- The entry's credential arm is one of the four supported arms

**What the library checks:**

- `ParseAddress` rejects `M…` muxed addresses for address credentials —
  `address.go:43`
- `Preimage` returns `ErrUnsupportedCredentials` for unsupported credential arms
  — `preimage.go:53`
- `ValidateDelegateOrder` checks delegate ordering and duplicate rules
  recursively — `delegates.go:38`
- `Inspect` reports structural errors (not panics) on arbitrary entry bytes —
  `inspect.go:38`
- `AuthorizeEntry` deep-copies the entry first with `internal/xdrcopy` — so the
  caller's input is never mutated — `authorize.go:41`

**What it cannot check:**

- Whether the entry's signature was produced by the claimed signer — the library
  verifies the signature shape but not the key ownership
- Whether the entry's invocation tree is complete or well-formed from the
  contract's perspective — the library structurally walks the XDR but does not
  interpret the contract's runtime logic
- Whether the entry's nonce has been consumed or will be consumed on-chain —
  offline code cannot know the ledger's nonce state
- Whether the entry's expiration is still valid at submission time — the host
  enforces `current_ledger > signatureExpirationLedger`, but the library only
  stores the value provided

**Code citations:**

- `address.go:43` — muxed address rejection
- `preimage.go:53` — `ErrUnsupportedCredentials`
- `delegates.go:38` — `ValidateDelegateOrder` sorting/duplicate validation
- `inspect.go:38` — structural inspection that never panics
- `authorize.go:41` — deep-copy via `internal/xdrcopy` before modification

### 5. Network

**What the library assumes:**

- The network passphrase is one of the well-known Stellar passphrases (testnet:
  "Public Global Stellar Network ; September 2015", public: "Friendbot Test
  Network ; September 2015")
- The protocol version active on the network supports the credential arms being
  used (CAP-46-11, CAP-71-01, CAP-71-02)

**What the library checks:**

- `UpgradeToV2` is a best-effort conversion; the caller must check or upgrade
  themselves — `upgrade.go:21`
- The `e2e` suite reads the RPC URL from `SOROAUTH_RPC_URL` and verifies it with
  a live call — `e2e_test.go:28`

**What it cannot check:**

- Whether the network's `max_live_until_ledger` ("signature expiration is too
  late") rejects the entry — this is a network setting the library cannot know
  offline. The host also rejects values above this cap
- Whether the current ledger sequence will cause the host to reject the
  signature — the library stores `validUntilLedger` as provided; the host
  rejects when `current_ledger > signatureExpirationLedger`
- Whether protocol upgrades (e.g., CAP-85 / Protocol 28) change the wire format
  or credential arm rules — the library pins `go-stellar-sdk` v0.7.3 and
  documents the pin in `docs/sdk-support.md`

**Code citations:**

- `upgrade.go:21` — "callers who need V2 must check or upgrade"
- `e2e_test.go:28` — RPC URL verification
- `docs/sdk-support.md` — pinned Go toolchain and SDK version policy
- `expiration.go` — doc comment: host rejects when
  `current_ledger > signatureExpirationLedger`; values above
  `max_live_until_ledger` are also rejected by the network; the library does not
  cap

## Browser extension permissions

The [reference extension](../integrations/browser-extension/) can complete a
passkey signature, so what its manifest grants is the reach of anyone who
compromises it.

| Grant                                        | Scope                | What a compromise gets                                              |
| -------------------------------------------- | -------------------- | ------------------------------------------------------------------- |
| API permissions (`permissions`)              | none                 | No tabs, storage, cookies, scripting or network-interception APIs.  |
| Host permissions (`host_permissions`)        | none                 | No cross-origin requests with extension privileges.                 |
| `content_scripts`, one script                | `http://localhost/*` | Script in pages on that origin only, at `document_start`.           |
| `web_accessible_resources`, the gate's files | `http://localhost/*` | Those pages can load the files, and so can detect that it is there. |

The reasons are in
[`permissions.json`](../integrations/browser-extension/permissions.json), and a
test fails on a grant without one.

What this does not protect against: the gate runs in the page's own world, so a
malicious or compromised page on a matched origin can replace
`globalThis.soroauthExplain` or call WebAuthn without it. The narrow match
limits where the extension acts; it does not make the page trustworthy.

## Non-goals

These are attacks and failures this library does not protect against. Each says
why it is out of scope and what you have to do instead.

### A compromised or coerced signer

**Why out of scope:** a signature made with a stolen key, by a malicious
`Signer` implementation, or by a user tricked into approving, is a valid
signature. The library signs the payload it is given and cannot tell intent from
theft. `SignerFunc` output is not checked at all.

**What mitigates it instead:** keep keys in a KMS, HSM or hardware wallet, use
multisig or an account contract with a threshold and spending limits, use short
expirations, and follow [key_compromise.md](key_compromise.md). Show the user
what they are signing (`Inspect`, the risk analyzer) before asking.

### Verifying a contract signature offline

**Why out of scope:** for a `C…` address, what counts as a valid signature is
whatever that contract's `__check_auth` accepts, evaluated by the host against
ledger state. There is no key or format to check offline, so `VerifyEntry`
reports such a node as `cannot_check`. See
[verification-limits.md](verification-limits.md).

**What mitigates it instead:** run an enforcing simulation, which executes
`__check_auth`, and treat only an accepted transaction as proof. Never treat
`cannot_check` as `verified`.

### Knowing the network's expiration cap

**Why out of scope:** the host rejects a `signatureExpirationLedger` above
`max_live_until_ledger`, which follows from the network's maximum entry TTL
setting and the current ledger. Both live on the network and validators can
change the setting; offline code cannot know either. The library stores the
`validUntilLedger` you give it and does not cap it.

**What mitigates it instead:** read the latest ledger from your RPC, choose a
short window with `ExpirationAfter`, and run the enforcing simulation before
submitting. If you need the limit itself, read the state archival config setting
from the network.

### Nonce replay and consumption state

**Why out of scope:** the host records consumed nonces in ledger entries. The
library cannot know whether a nonce has been used, and signing the same entry
twice is not detected across processes.

**What mitigates it instead:** the host refuses a reused nonce. Take a fresh
entry from simulation for every new transaction and keep expirations short.

### What the invocation does

**Why out of scope:** a signature covers the invocation tree exactly, but the
library does not interpret contract code. It cannot tell a transfer you meant
from one an attacker built. The risk analyzer is heuristic; see
[analyzer-heuristics.md](analyzer-heuristics.md).

**What mitigates it instead:** build the invocation yourself or compare the
recorded tree with what you intended (contract, function, arguments and every
sub-invocation) before signing.

### A dishonest RPC endpoint or a wrong network passphrase

**Why out of scope:** the library performs no network trust decision. It signs
the entry and passphrase you pass in.

**What mitigates it instead:** use an RPC endpoint you trust, set the passphrase
from your own configuration rather than from the endpoint's reply, and check the
entry as described above.

### Whether an account's policy is satisfied

**Why out of scope:** delegate thresholds, session windows and spending limits
are contract logic. A fully signed tree can still be refused, and a partly
signed one accepted.

**What mitigates it instead:** know the account contract you sign for and
confirm with an enforcing simulation.

### Secrets held in process memory

**Why out of scope:** Go's runtime can copy memory, and the library cannot
guarantee that key material is erased. See [memory-audit.md](memory-audit.md).

**What mitigates it instead:** use a remote or hardware signer so the key never
enters your process.

## Summary

| Boundary     | Library assumes                                         | Library checks                                                                                               | Library cannot check                                                           |
| ------------ | ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------ |
| Caller       | Valid credentials, no input mutation                    | `ErrInvalidExpiration`, target-address match, already-signed guard, all-or-nothing batch, `ErrMissingSigner` | nonce consumption, fee sufficiency, expiration validity at submission          |
| Signer       | Correct address, valid ScVal shape, no mutation of args | Self-verification, key sorting/capping, context cancellation, `SignerFunc` advisory                          | key-address ownership, output determinism, signer honesty                      |
| RPC endpoint | Honest simulation results, correct passphrase           | RPC liveness check, response validation                                                                      | fabricated results, protocol version mismatch, recording vs enforcing mode     |
| Entry source | Well-formed XDR, consistent fields, supported arms      | Address muxed rejection, unsupported credentials, delegate ordering, structural inspection, deep-copy        | key ownership, contract runtime logic, nonce consumption, expiration validity  |
| Network      | Well-known passphrase, supporting protocol version      | RPC URL verification, SDK pinning                                                                            | `max_live_until_ledger` cap, current ledger sequence, protocol upgrade effects |

**Bottom line:** The library is unaudited. Signature-correctness bugs are
critical (see (see SECURITY.md). What the library does guarantee — byte-for-byte
agreement with the pinned SDK reference implementation for the preimage and
payload hash — is strong evidence but not an audit. Neither golden vectors nor
e2e testnet acceptance rules out a class of bug shared by both implementations
or a host configuration that diverges from the library's expectations. Judge
accordingly before signing anything valuable.

The library is `v0.1.0` and unaudited. These boundaries describe how the code is
intended to work; they are not a security audit.
