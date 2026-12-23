# Signers

`soroauth` defines a single interface for producing signatures:

This repository ships several signer modes. It currently includes the root
signing API plus three adapter modules (`adapters/awskms`, `adapters/gcpkms`,
and `adapters/walletsdk`), and they are all built on the same signing API, but
they do not carry the same threat model or the same level of evidence.

## Choosing a signer

| Signer                        | Threat model it addresses                           | Evidence and caveats                                                                                                                                                         | Recommendation                                                            |
| ----------------------------- | --------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------- |
| `NewEd25519Signer`            | Local private key signing for classic accounts      | Golden vectors and live testnet scenarios prove wire format and signature validity                                                                                           | Standard local signer for development and secure environments             |
| `NewAccountMultiSigner`       | Multi-signature classic accounts                    | Unit-tested and live testnet scenario C proves a 2-of-2 threshold works                                                                                                      | Use for multi-party classic accounts                                      |
| `NewPasskeySigner`            | Passkey / WebAuthn contract authentication          | Unit tests and passkey vector checks prove the built-in shape                                                                                                                | Use for passkey wallet contracts                                          |
| `NewLedgerSigner`             | Hardware-backed ed25519 signing via Ledger          | Unit tests cover the APDU protocol; **no live transaction proof in this repo**                                                                                               | Use for hardware wallet integration                                       |
| `NewPayloadReplayGuard`       | Process-local refusal of repeated payloads          | Unit-tested, concurrency-safe FIFO history; **not shared across processes**                                                                                                  | Use only when legitimate re-signing of an identical payload is not needed |
| `adapters/pkcs11` `NewSigner` | On-premise HSMs, YubiKey PIV, and any PKCS#11 token | Unit tests with fake P11Ctx; tested against SoftHSM2 v2.6.1; **no YubiKey or hardware HSM proof in this repo**; PIN never stored or logged                                   | Use when a cloud KMS is unavailable and the operator owns the token       |
| `adapters/trezor` `NewSigner` | Trezor hardware wallet (Model One/T)                | Unit tests with fake transport cover all three device error types; **no real Trezor proof in this repo; record firmware version and on-screen confirmation in your runbook** | Use when the user holds a Trezor device                                   |

## Short answer

For standard local usage, `NewEd25519Signer` wrapping a `keypair.Full` is the
primary entry point. Note that `remote.NewSigner`'s shipped example is
intentionally a local reference, not production network security.

## Payload replay guard

`NewPayloadReplayGuard` wraps a signer and refuses a payload already being
signed or present in its bounded history. The history stores only payload
digests, is process-local, and retains the most recent successful payloads in
FIFO order. A record is evicted only after a newer payload signs successfully;
failed and cancelled signing do not evict prior records. If every capacity slot
is occupied by an in-flight call and no completed record can be evicted, the
guard returns `ErrPayloadReplayGuardFull`.

Use the guard to stop an accidental retry or rebuild loop from signing the same
payload again. Do not use it when the application legitimately re-signs an
identical payload. Its bounded local history is not a nonce tracker and does not
replace the host's replay protection.

## Memory Hygiene & Key Material

Key material (seeds, private keys, secret environment variables) held in memory
presents exposure risks via memory dumps, swapping, and garbage collection.

## Trust boundaries

Every shipped signer sits on a different trust boundary. The table states, for
each one, where the private key lives, what this library can see, what a backend
or remote service can see, and what an attacker gets from each component.
`docs/threat-model.md` links here rather than copying this table.

| Shipped signer                    | Where the private key lives                                                                                                                                                                                                                             | What the library sees                                                                                                                       | What the backend or remote service sees                                                                                              | What an attacker gets from each component                                                                                                                                                  |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `NewEd25519Signer`                | **In process memory**: the `*keypair.Full` private seed is held by the caller's Go process and is passed into this signer.                                                                                                                              | The address, the preimage, the payload, and its own produced signature (verified before return).                                            | No separate backend; the calling process owns the key.                                                                               | Process memory or a disk/core dump containing the seed, plus the ability to sign any payload the process will accept.                                                                      |
| `NewAccountMultiSigner`           | **In process memory**: every `*keypair.Full` seed is held by the process, one per signing key.                                                                                                                                                          | The account address, each key address, the preimage, the payload, and each verified signature.                                              | No separate backend.                                                                                                                 | Compromise of the process exposes all configured keys (up to the protocol cap of 20), not just one.                                                                                        |
| `NewPasskeySigner`                | Caller-defined: the callback owns the credential/key custody; this constructor holds none itself.                                                                                                                                                       | The address, preimage, payload, and whatever the callback returns; it checks UP/UV flags only when options request them, not the signature. | Whatever the callback contacts.                                                                                                      | Whatever the callback's implementation exposes; a weak callback can return an unverified value.                                                                                            |
| `NewPasskeySignerFromAssertion`   | The credential private key stays in the authenticator; the library holds only the P-256 public key and the supplied assertion.                                                                                                                          | The public key, assertion bytes, preimage, payload, and verified signature ScVal.                                                           | No backend call; the assertion arrived through the caller and the relying-party origin/type checks are the caller's.                 | A captured assertion is single-use only if the host nonce and caller's replay controls hold; the long-term P-256 private key is not in the process.                                        |
| `SignerFunc` (`*FuncSigner`)      | Caller-defined: the callback owns the key custody.                                                                                                                                                                                                      | The address, preimage, payload, and the callback's returned ScVal; **no verification is possible**.                                         | Whatever the callback contacts.                                                                                                      | A malformed or wrong signature is accepted by the library and discovered only on-chain; callback compromise controls the result.                                                           |
| `NewThresholdSigner`              | **In process memory**: the reference additive-share scheme stores contributed shares and the assembled signature in `session`; no single complete key is reconstructed, but the shares are secret material in memory.                                   | The account, registered party addresses, round, shares, payload, and assembled signature bytes.                                             | No separate backend.                                                                                                                 | Process memory exposes the contributed shares; the reference implementation is a demonstration and not a production MPC construction.                                                      |
| `NewThresholdPartySigner`         | Delegated to the wrapped `Signer`; this wrapper stores no key material.                                                                                                                                                                                 | The party address, preimage, payload, and the inner signer's ScVal.                                                                         | Same as the wrapped signer.                                                                                                          | Same as the wrapped signer; the wrapper adds no separate secret.                                                                                                                           |
| `WithRetry`                       | Delegated to the wrapped `Signer`; no key material is stored by the retry wrapper.                                                                                                                                                                      | The address, preimage, payload, and each inner result or error.                                                                             | Same as the wrapped signer.                                                                                                          | Same as the wrapped signer; timing/retry metadata is visible in process memory.                                                                                                            |
| `NewLedgerSigner`                 | The private key is derived on the Ledger device and does not enter this process; the process holds the device's public key.                                                                                                                             | The device-derived public key, preimage, payload, and device signature (verified before return).                                            | No remote backend; the USB/transport link and the device review screen see the preimage.                                             | Host compromise can request signatures and read the preimage, but not the device seed; physical device access, malicious firmware, or approving the wrong review screen remain attacks.    |
| `NewVaultSigner`                  | Key material stays in Vault's transit engine for this signer's GET-public-key and POST-sign calls; `vault.go` performs no key export request. Exportability depends on Vault key configuration and policy, which the library does not inspect or claim. | The configured address, public key read from Vault, preimage, payload, and verified signature.                                              | Vault receives the payload and the Vault token; it does not receive the preimage from this signer.                                   | A stolen token or misconfigured Vault policy can request signatures; network access between process and Vault exposes the payload and token unless TLS/controls protect it.                |
| `adapters/awskms.NewSigner`       | Key material stays inside AWS KMS for this adapter's calls; `SignerClient` exposes only `Sign`, so the adapter has no export method. Whether a key is exportable is a KMS key policy setting outside this code.                                         | The account address, raw public key, preimage, payload, and verified signature.                                                             | AWS KMS receives the key ID, exact payload, and signing algorithm through the caller's KMS client; it does not receive the preimage. | Compromised AWS credentials or IAM/KMS policy misconfiguration can request signatures; host compromise can alter the payload before the KMS call.                                          |
| `adapters/gcpkms.NewSigner`       | Key material stays inside Google Cloud KMS for this adapter's calls; `AsymmetricSigner` exposes only `AsymmetricSign`, so the adapter has no export method. Exportability is a Cloud KMS key setting outside this code.                                 | The account address, raw public key, key version, preimage, payload, and verified signature.                                                | Cloud KMS receives the key version and exact payload through the caller's client; it does not receive the preimage.                  | Compromised GCP credentials or IAM/KMS policy misconfiguration can request signatures; host compromise can alter the payload before the KMS call.                                          |
| `adapters/walletsdk.NewSigner`    | Wherever the supplied `Keypair` implementation keeps it; an in-memory wallet-SDK keypair means **key material is in this process**.                                                                                                                     | The address, raw public key, preimage, payload, and verified signature.                                                                     | Whatever backend the supplied `Keypair` implementation contacts (none for an in-memory keypair).                                     | Same as the supplied `Keypair`: process memory compromise exposes an in-memory key, and a remote wallet implementation adds its own backend trust boundary.                                |
| `remote.NewSigner`                | The private key lives on the remote signing server process, not in the client; the client holds only an address and URL.                                                                                                                                | The client sends the preimage, its payload hash, and address; it receives the signature ScVal without local key verification.               | The server receives the full preimage, payload, and address, and its configured signer sees the same.                                | An unauthenticated network attacker can submit signing requests and observe the preimage; the shipped server has no authentication, authorization, rate limiting, or TLS.                  |
| `NewPayloadReplayGuard`           | Delegated to the wrapped `Signer`; the guard stores no key material.                                                                                                                                                                                    | The address, preimage and payload, a bounded in-memory history of payload hashes it has signed, and the inner signer's result.              | Same as the wrapped signer.                                                                                                          | Same as the wrapped signer. Its history is process-local, so another process or a restart can still sign a payload this guard refused; it is not nonce tracking or host replay protection. |
| `readmesnippets.NewExampleSigner` | **In process memory**: the `*keypair.Full` seed is held by the caller's Go process, exactly as for `NewEd25519Signer`. It is the worked example in `docs/adding-a-signer.md`, not a signer to ship.                                                     | The address, the payload, and its own produced signature (verified before return); it ignores the preimage.                                 | No separate backend; the calling process owns the key.                                                                               | Process memory or a dump containing the seed, plus the ability to sign any payload the process will accept.                                                                                |

## Evidence and the production bar

This repository does not claim that any signer is audited. The library as a
whole remains `unaudited`. The ones with real live proof in this repo are the
ones used in the live testnet scenarios and golden vectors:

- `NewEd25519Signer`
- `NewAccountMultiSigner`
- passkey signer path
- delegated-signer path

Those paths have direct live transaction evidence in `e2e/RESULTS.md` and
corresponding golden-vector checks.

The hardware, remote, Vault, and cloud KMS signers are all well-tested in their
own ways, but they are not all proven by the same live e2e path. In particular,
do not recommend a signer for production use when the repository has no live e2e
evidence for it; the right choice is to require your own operational review and
a contract-specific verification path.

## Threat model by signer type

### 1. Single-key in-memory signing

`NewEd25519Signer` keeps the key in the process. This is the simplest model and
the easiest to reason about, but it is also the easiest to compromise if the
host is compromised or the application is misconfigured.

Use it when:

- the application already owns the signing secret;
- the process is trusted;
- the runtime is short-lived or tightly controlled.

Do not use it when:

- the secret must survive beyond the process boundary;
- you need operator approval or device-level custody;
- the key is not allowed to be extracted by a compromised host.

### 2. Multi-key classic accounts

`NewAccountMultiSigner` solves a different problem: a single compromised key
should not grant access. A classic Stellar account can require several
signatures and enforce ordering and caps exactly as the host expects.

Use it when:

- the account is a classic account with separate signing keys;
- your policy is threshold-based or separates operator roles;
- you need the host's ordering rules enforced in code.

The most important rule is that the host rejects unordered or duplicate vectors,
and this library enforces that before the entry is submitted.

### 3. Passkeys and custom account contracts

A passkey signer is not a classic-account signer. A custom account decides what
`ScVal` shape it accepts and what bytes it verifies. The passkey shape is
therefore contract-specific, not protocol-defined.

Use it when:

- the account's `__check_auth` is a wallet contract that expects a
  WebAuthn/P-256 signature shape;
- the browser or authenticator is the trusted source of the challenge and
  signature;
- you have verified the contract's exact `ScVal` layout and challenge-binding
  rules.

This repository's passkey path has evidence for the wallet signature shape and
for the challenge-binding logic, but it is still not a general-purpose approval
layer for every custom wallet contract.

### 4. Hardware signing

`NewLedgerSigner` removes the seed from the host and asks the device to review
and sign the payload. That materially reduces the risk of host compromise, but
it shifts the trust model to the device, the user, and the wallet app's review
flow.

Use it when:

- the operator is physically present or the device review is part of the control
  plane;
- you need the private key out of the application process from the start;
- your workflow accepts the extra operational steps and the device-specific
  failure modes.

### 5. Vault, KMS, and remote signers

Vault, AWS KMS, and GCP KMS all aim to keep the key material under somebody
else's custody. That is valuable, but the trust boundary changes:

- Vault requires correct policy, token rotation, and key naming.
- AWS and GCP require IAM, key versioning, and key usage policies.
- A remote signer requires authenticated transport and a clear authorization
  model.

These signers are useful when company policy requires secrets to be outside the
application runtime, but they are not magic. They still need operational reviews
and contract-specific validation before production use.

### 6. CLI exec-based external signer (`--signer-cmd`)

From the command line, `soroauth sign --signer-cmd <executable>` delegates
signing to an external program over `stdin` and `stdout` using the same JSON
message shapes as `remote/protocol.go`:

```json
{"version":1,"address":"G...","preimage":"<base64 HashIdPreimage>","payload":"<64-char hex sha256>"}
```

The helper writes `{"signature":"<base64 XDR ScVal>"}` (or `{"error":"..."}`) to
`stdout`. Because the full `HashIdPreimage` is passed alongside the 32-byte
digest, the helper can recompute the SHA-256 payload and show the operator which
contract function, arguments, nonce, and expiration ledger they are approving.
The CLI validates the returned `ScVal` before writing it into the authorization
entry, distinguishes non-zero exit, timeout (`--signer-timeout`), and malformed
output as separate errors, and strips secret-bearing variables from the helper's
environment.

## Do not use these as blanket recommendations

The following patterns are useful in local tests or in expert-controlled
deployments, but they are not safe blanket recommendations for production
without additional review:

- bare in-memory ed25519 keys in long-lived services;
- remote signers without authenticated TLS and explicit authorization;
- custom `SignerFunc` implementations whose format was never reviewed against
  the contract;
- any signer for which the repository has no live e2e proof and you cannot
  explain the operational control plane.

## Practical guidance

1. For a single app-owned account key, start with `NewEd25519Signer`.
2. For a classic account that uses multiple keys, use `NewAccountMultiSigner`.
3. For user-owned credentials, use a passkey signer bound to the wallet contract
   you actually deploy.
4. For operator-controlled custody, choose `NewLedgerSigner` or a KMS/Vault
   signer and keep the rest of the runtime minimal.
5. For service separation, use `remote.NewSigner` only behind authenticated
   transport and with a clear trust model for the remote signer.

## Status

The library as a whole is v0.1.0 and **unaudited**. That is not a recommendation
to avoid them; it is a reminder that the difference between a signer type and a
safe production deployment is the operating model around the key, not just the
Go implementation.

## Memory hygiene and key material

An audit of where key material lives in this library, and what can honestly be
done about it. The short answer is that Go gives less here than it first
appears, and for the most exposed path it gives nothing at all.

### Where key material is held

1. **`NewEd25519Signer` and `keypair.Full`.** The seed and private key live
   inside the SDK's `keypair.Full`. This library does not own those internals
   and cannot zero them.

2. **`AccountMultiSigner`.** Holds a slice of keypairs. Same position as above
   for each element, and the slice header itself carries no key bytes.

3. **The CLI's `--secret-env` read path.** This is the one worth stating
   precisely, because it is the most exposed and the easiest to describe
   wrongly:

   ```go
   seed := getenv(secretEnv)      // cmd/soroauth/sign.go
   parsed, err := keypair.Parse(seed)
   ```

   `os.Getenv` returns a **Go string**, which is immutable. There is no
   library-owned mutable buffer on this path to overwrite, so zeroing it is not
   something this library declines to do — it is not expressible without
   `unsafe`, and would not help if it were: the same bytes remain in the process
   environment block for the lifetime of the process, where any code in the
   process and anything that can read `/proc/<pid>/environ` can still see them.

4. **The adapter modules.** AWS KMS, GCP KMS and the wallet SDK never hold a
   private key in this process at all. That is the real mitigation, and it is a
   property of where the key lives rather than of anything this library does
   with memory.

### What Go can and cannot guarantee

- **Nothing is zeroed today.** No code path in this library overwrites key
  material after use, and the sections above say why for each one.
- **The garbage collector may copy a value before any zeroing runs**, so even
  where a mutable buffer exists, zeroing removes one copy rather than all of
  them.
- **Swap and core dumps** capture whatever is resident, which zeroing does not
  reach.

### What this means in practice

Treat process memory as readable by anything that can read the process. If that
is not acceptable for your threat model, the answer is not memory hygiene inside
this library — it is keeping the key outside the process, which is what the KMS,
Vault, Ledger and passkey signers are for. `docs/signers.md`'s table above says
which of those have live proof in this repository.

## Key rotation and versioned signers

A KMS key alias always points at exactly one key version. When an operator
rotates the alias mid-batch — after one entry has been signed but before the
rest — two key versions appear in the same batch. The account may only be able
to verify one of them, and there is no safe way to tell which entries were
signed by the now-active key and which by the previous one.

### What soroauth does

A signer whose underlying key can change while its address stays the same may
implement the `VersionedSigner` interface:

```go
type VersionedSigner interface {
    Signer
    KeyVersion() string
}
```

`AuthorizeAll` calls `KeyVersion()` after each `Sign` and tracks the version per
address. If a second entry for the same address arrives with a different
version, the whole batch is refused with `ErrSignerRotation` and no entries are
written. The `SignerRotationError` struct carries the address, both entry
indices, and both versions so an operator can pinpoint exactly when the rotation
occurred.

### What rotation means for already-signed entries

An entry that was signed before a rotation carries a valid signature under the
old key. If the account's authorized signers still include the old key (Stellar
classic accounts track signers by public key; some KMS adapters expose the
public key as the version), the entry is still valid and can be submitted
separately. If the old key was removed from the account as part of the rotation,
the entry is no longer valid, and any in-flight batch that contains it will fail
on-chain.

**A rotation does not silently make an already-signed entry invalid.** The
entry's signature is computed from the account's state at sign time, and the
host checks the signature against the account's current signers at apply time.
Whether the entry is still valid after a rotation depends entirely on whether
the old key is still a signer on the account at ledger close.

The practical rule: **simulate, sign, and submit atomically**. A batch that
spans a rotation is a concurrent modification problem, not a soroauth problem.
If you need to sign a large batch over a long window, either hold the KMS alias
stable during the signing pass or implement `VersionedSigner` so a rotation is
detected and the batch is rebuilt rather than submitted with mixed signatures.

### For classic Stellar accounts

A classic account's signing keys are part of the account itself. Rotating a key
means adding the new public key as an authorized signer and removing the old one
— or adjusting its weight. Any entry already signed with the old key carries the
old key's public key in the signature vector, which the host verifies against
the current account state. If the old key's weight is now zero or the key is
gone, the entry fails.

**Key rotation on a classic account changes who can authorize it.** State that
consequence clearly in any operator documentation for your deployment: an entry
signed by the outgoing key before the rotation is submitted as invalid after the
account update is confirmed, with no recovery path short of re-signing.

### Implementing VersionedSigner for a KMS adapter

An AWS KMS signer can return the key ARN including the version suffix as the
`KeyVersion` string. A GCP KMS signer can return the full resource name
including the version component. `KeyVersion` must return the version that
produced the most recent signature, not the version the alias currently points
at: the version may change between the time `Sign` returns and the time
`KeyVersion` is called if the caller races a rotation, but the return value must
reflect what was used, not what would be used next.

Adapters that do not know their key version at construction time should return a
stable identifier (such as the key ARN without version) and not implement
`VersionedSigner` at all; `AuthorizeAll` only checks for rotation when the
interface is present.
