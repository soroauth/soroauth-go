# Glossary

The vocabulary this repository assumes. Terms are grouped by what they belong to
rather than alphabetised, because most of them only make sense next to the ones
they sit beside.

Each entry is one or two sentences, and cites a CAP where one defines the term.
`scripts/docsite` fails the build if a term on its list is used in the
documentation without an entry here; add new protocol terms to both.

## The entry

**Authorization entry** (`SorobanAuthorizationEntry`) — what a transaction
carries so `require_auth()` can succeed for an address that is not the
transaction's source account: an invocation tree and the credentials approving
it. Defined in CAP-46-11.

**Invocation tree** (`rootInvocation`) — the call being authorized, with its
arguments and, recursively, its sub-invocations; approving the root approves the
whole tree. Defined in CAP-46-11.

**Credentials** — the half of an entry that says who authorizes it and how.
Defined in CAP-46-11.

**Nonce** — a signed 64-bit integer in the credentials that the host consumes so
a signed entry cannot be replayed. It may be negative and has no ordering
requirement (CAP-46-11).

**Signature expiration ledger** — the last ledger at which the signature is
accepted, itself included (CAP-46-11). The host also refuses a value above the
network's `max_live_until_ledger`, which this library cannot know offline.

**Host** — the Soroban environment (`rs-soroban-env`) that checks an entry when
the transaction runs. The checks this library can repeat offline are listed in
[host-rules.md](host-rules.md).

**Envelope** — the transaction wrapper around the operations and the source
account's signatures. Authorization entries travel inside it, on the
`InvokeHostFunction` operation.

## The three authorized function types

Names from the Stellar SDK's `xdr` package.

**ContractFn** (`SorobanAuthorizedFunctionTypeContractFn`) — authorizes calling
one function on a contract with given arguments (CAP-46-11).

**CreateContractHostFn** (`SorobanAuthorizedFunctionTypeCreateContractHostFn`) —
authorizes creating a contract, without constructor arguments (CAP-46-11).

**CreateContractV2HostFn**
(`SorobanAuthorizedFunctionTypeCreateContractV2HostFn`) — authorizes creating a
contract with constructor arguments (CAP-58).

## The four credential arms

**Credential arm** — which variant of the credentials an entry uses, and
therefore which preimage is signed. The arms come from CAP-46-11 and CAP-71.

**Source account** (`SOROBAN_CREDENTIALS_SOURCE_ACCOUNT`) — carries no
signature, address, nonce or expiration, because the envelope signature
authorizes it (CAP-46-11).

**Address, or "legacy"** (`SOROBAN_CREDENTIALS_ADDRESS`) — an explicit address
signs a preimage that does not include that address (CAP-46-11). CAP-71-02 does
not deprecate it.

**Address V2** (`SOROBAN_CREDENTIALS_ADDRESS_V2`) — like the legacy arm, but the
signed preimage includes the signer's address (CAP-71-02). That closes a replay
case where one key is shared across accounts and the contract does not bind the
address itself.

**Address with delegates** (`SOROBAN_CREDENTIALS_ADDRESS_WITH_DELEGATES`) — an
address plus a tree of delegates, all signing the same address-bound preimage
(CAP-71-01).

**Address-bound** — this project's shorthand for a signed preimage that includes
the signer's address, true of V2 and the delegates arm.

## Signing

**Preimage** (`HashIdPreimage`) — the structure that is hashed and signed in
place of the entry itself. The variant depends on the arm (CAP-46-11, CAP-71).

**Payload** — the 32-byte SHA-256 hash of the preimage's XDR, which is what a
signature is over (CAP-46-11). A signer shown only the payload is signing blind,
so this library passes the preimage alongside it.

**Signature** — an `ScVal` whose shape is whatever the address's account logic
expects (CAP-46-11). A classic account expects a vector of `public_key` and
`signature` maps.

**Signer** — this project's interface for whatever produces a signature for one
address. See [signers.md](signers.md).

**ScVal** — the XDR union Soroban uses for values, including arguments and
signatures.

**Multisig** — several independent signatures in one classic account's vector,
to meet its signing threshold. The host checks every key.

**Passkey** (WebAuthn) — a device-held secp256r1 credential that signs a
challenge derived from the payload, used by custom account contracts. See
[passkeys.md](passkeys.md).

**Attestation** — in passkey guides, the authenticator's statement about a new
credential at enrolment; in release docs, a signed statement about a released
file. Neither is a transaction signature.

## Addresses

**Strkey** — the text form, with a checksum, of a Stellar key or address, such
as a `G…` account or `C…` contract (SEP-23).

**Muxed account** (`M…` address) — an account address carrying a 64-bit ID,
defined in CAP-27. It may appear in invocation arguments but is refused as a
credential address.

## Delegates

**Delegate** — an address that signs on an account's behalf, over the same
payload as the top-level address at every depth (CAP-71-01).

**Nested delegate** — a delegate with delegates of its own (CAP-71-01).

**Delegate ordering** — delegates at one level are in strictly ascending order
of their address's XDR encoding, so duplicates are refused (CAP-71-01). The same
address may appear at different levels.

**Void top-level signature** — CAP-71-01 lets an account leave its own signature
slot `Void` when it authenticates only through delegates. `AuthorizeAll`
therefore accepts an unsigned top-level node.

## Threshold and multi-party signing

These words have textbook meanings; the entries give the meaning in this
repository. Where one has several meanings, the multi-party guide lists
[all of them](multi-party-signing.md#words-with-more-than-one-meaning). None
comes from a CAP: the host sees only the finished signature.

**Threshold signature** — a signature that needs contributions from _t_ of _n_
parties and verifies like an ordinary one. In this repository only the `frost`
package is one in the cryptographic sense.

**FROST** — the two-round threshold Schnorr scheme of RFC 9591, implemented here
by the unaudited [`frost`](../frost/frost.go) package.

**Share** — in `frost`, a participant's secret share of the group key, its
public counterpart, or its round-two signature share; the type name says which.
In `threshold.go` it is opaque contributed bytes.

**DKG** — distributed key generation: the ceremony that gives each participant a
secret share without anyone ever holding the whole key.

**Quorum** — in [`chain.go`](../chain.go), _N_ of _M_ signers holding the same
complete key must return identical signatures. It is not a threshold signature:
any one member could sign alone.

**Coordinator** — whoever collects other parties' signatures or shares without
holding a signing key: `soroauth.Coordinator`, `frost.FROSTCoordinator`, or the
person passing an entry round.

**Participant** — a holder of one FROST share, or an address signing its own
node in a session transcript.

**Session transcript** — a coordinator-signed record of a multi-party signing
session ([`transcript.go`](../transcript.go)).

## This project's own terms

Not protocol vocabulary. Nothing below appears in a CAP.

**Credential node** — any one place in an entry that can hold a signature: the
top-level credentials, or a delegate at any depth.

**Target address** — the address whose node a signature is written to: the
signer's own unless `ForAddress` names another. This library never writes to a
node with a different address.

**Node path** — a string locating a place inside an entry by XDR field names,
such as `credentials.nonce`, used by `DiffEntries`. Delegates are keyed by
address rather than index.

**Payload change** — any difference between two entries inside the signed
preimage, which invalidates every signature made over the first. `DiffEntries`
reports it as `payload_changed`.

**Stale signature** — signature bytes that are unchanged between two entries
although the payload changed, so the host would reject them. `DiffEntries`
reports these as `stale_signatures`.

**Verdict** — the one-line judgement a report leads with, such as an
`EntryDiff`'s `summary`.

**Cannot-check** (`cannot_check`) — the verification result for a node this
library cannot judge offline, such as a custom account contract's signature. It
is not a pass; see [verification-limits.md](verification-limits.md).

**Deterministic test key** — an ed25519 key whose seed is the SHA-256 of a fixed
label, so vectors regenerate identically everywhere. **These are public keys:
never fund one on mainnet.**

**Golden vector** — a committed JSON case generated by the pinned
`@stellar/stellar-sdk` that this library must match byte for byte. It is never
edited by hand.

**Record pass and enforcing pass** — the two simulations a transaction needs:
the first returns unsigned entries, the second prices them once signed. Skipping
the second yields a transaction that fails after fees.

**Confidence** — not used here; it belongs to
[soroauth-explain](https://github.com/soroauth/soroauth-explain), which
describes what an entry authorizes.
