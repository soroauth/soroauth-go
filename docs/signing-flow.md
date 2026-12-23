# Signing Flow

This is the path from an unsigned authorization entry to a submitted
transaction. The [signing-flow diagram](diagrams/signing-flow.svg) shows the
same sequence visually; [ARCHITECTURE.md](../ARCHITECTURE.md) explains the
credential arms and protocol rules, and [e2e/README.md](../e2e/README.md) covers
the live two-pass flow.

1. **Record the invocation.** Build the transaction with `txnbuild`, then run
   record-mode simulation. `rpcflow.SimulateRecord` exposes this pass by itself;
   `rpcflow.SignAndSubmit` also runs it and obtains the unsigned entries the
   host recorded.
2. **Confirm the credential arm.** Inspect the returned entry with `Inspect`.
   The arm determines the signing preimage. `UseUpgradedAuth` is a best-effort
   request during recording; use `UpgradeToV2` when an unsigned legacy entry
   must be converted explicitly.
3. **Build the bytes to approve.** `Preimage` selects the protocol-defined
   `HashIdPreimage` from the credential arm, network, nonce, invocation and
   chosen expiration. `Payload` marshals that preimage and computes its SHA-256
   hash.
4. **Sign and write the credential.** `AuthorizeEntry` builds the preimage,
   calls `Signer.Sign` with both the preimage and payload, and writes the
   returned `ScVal` only to the matching credential node. `AuthorizeAll` applies
   the matching signers to a batch; `rpcflow.SignAndSubmit` uses it for the
   entries from record mode.
5. **Enforce, assemble and submit.** `rpcflow.Submit` simulates again in enforce
   mode with the signed entries, applies the returned resources, builds and
   signs the transaction envelope with `txnbuild`, then sends it and polls for a
   terminal result. `rpcflow.SignAndSubmit` orchestrates the complete flow.

The enforce pass is required because the signatures change the transaction's
resource requirements. For an externally signed entry, pass it to
`rpcflow.Submit`; do not submit the earlier record-mode envelope.

## Network mismatch guard

The network passphrase is bound into every signing payload (step 3 above), so
signing an entry with the wrong passphrase produces a signature that the target
network silently rejects — after fees are paid.

Two guards exist, and they compose:

**At the signer level.** `PinSignerToNetwork(signer, passphrase)` wraps any
`Signer` and refuses in `Sign` when the preimage's embedded network ID does not
match the pinned passphrase. It is the guard to reach for when a signer is
configured for one network and must never sign for another.

**At the call site.** `WithNetworkCheck(expectedPassphrase)` passed to
`AuthorizeEntry` checks the network passphrase the caller supplies against
`expectedPassphrase` before the preimage is built. Use it when the expectation
comes from a configuration value that should agree with every `AuthorizeEntry`
call. The check runs before the signer is called; `PinSignerToNetwork` catches
the same mismatch in `Sign` if the check is bypassed.

Both guards return `ErrWrongNetwork`. The default path — no option, no pinned
signer — is unchanged: the passphrase is used as given.
