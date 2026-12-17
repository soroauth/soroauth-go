# Signing simulated entries

The [README's Quickstart](../README.md#quickstart) builds an entry from scratch.
In a real transaction, simulation tells you which addresses must authorize the
call: hand those entries to soroauth, and put the signed ones back on the
operation.

```go
sim, err := client.SimulateTransaction(ctx, rpc.SimulateTransactionRequest{
    Transaction: encodedTx,
    AuthMode:    rpc.AuthModeRecord,
})
if err != nil {
    return err
}

entries := make([]xdr.SorobanAuthorizationEntry, 0, len(*sim.Results[0].AuthXDR))
for _, encoded := range *sim.Results[0].AuthXDR {
    // Simulated entries are untrusted input, so decode them through the
    // library's bounded decoder rather than the SDK's default.
    entry, err := soroauth.DecodeAuthorizationEntry(encoded)
    if err != nil {
        return err
    }
    entries = append(entries, entry)
}

ledger, err := client.GetLatestLedger(ctx)
if err != nil {
    return err
}
validUntil, err := soroauth.ExpirationAfter(ledger.Sequence, 1000)
if err != nil {
    return err
}

signed, err := soroauth.AuthorizeAll(ctx, entries,
    []soroauth.Signer{soroauth.NewEd25519Signer(sender)},
    validUntil, network.TestNetworkPassphrase)
if err != nil {
    return err // nothing partial is ever returned
}

op.Auth = signed // then re-simulate in enforce mode, assemble, sign, submit
```

This example is compiled by CI as `internal/readmesnippets/simulated.go` — see
[Verifying README snippets](../CONTRIBUTING.md#verifying-readme-snippets-compile).

Source-account entries pass straight through untouched, so you can hand over
everything simulation returned without sorting by arm first.

## What comes next

- Simulate a second time, in enforce mode, before assembling the transaction.
  See
  [the two-pass simulation requirement](../README.md#the-two-pass-simulation-requirement);
  [signing-flow](signing-flow.md) shows every step in order.
- Which signature gets signed over depends on the entry's
  [credential type](../README.md#credential-types), and the newer types need a
  [protocol version](../README.md#protocol-version-support) that supports them.
- A contract account or a passkey wallet needs a different signer: see
  [signers](signers.md) and [passkeys](passkeys.md).
- An account that signs through delegates: see
  [Delegates](../README.md#delegates).
