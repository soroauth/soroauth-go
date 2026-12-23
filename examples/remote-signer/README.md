# Remote signer example

Run the server and its client together on loopback:

```sh
go run ./examples/remote-signer
```

It shows four requests: one that is signed and verified, then three refusals (no
token, a call outside the signing policy, and a digest that does not match the
preimage). The wire protocol and the digest check live in
[`remote/`](../../remote/); the example only adds what goes around them, in
[`guard.go`](guard.go).

## Security properties

| Property       | What the example does                                                                                                                     |
| -------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| Authentication | Requires `Authorization: Bearer <token>`, compared in constant time. An empty configured token authorizes nobody.                         |
| Size bound     | Request bodies over 64 KiB get `413`; headers are capped at 8 KiB and reads and writes have timeouts.                                     |
| Rate bound     | One token bucket, 5 requests a second with a burst of 10, shared by all authenticated callers. Excess gets `429`.                         |
| Digest refusal | `remote.Server` recomputes SHA-256 of the preimage and refuses a request whose payload differs.                                           |
| Signing policy | Signs only `approve` on one contract on testnet, with no sub-invocations.                                                                 |
| Logging        | One JSON line per request (method, path, peer, status) and one per policy refusal. Tokens, keys and request bodies are not written to it. |

## What it is suitable for

Reading, local experiments, and as a starting point for your own service.

## What it is not suitable for

It is **not production-ready**. Do not expose it or give it a key that controls
real funds. A deployer still has to add:

- **TLS.** It serves plain HTTP, so on a network the token can be read and
  replayed. Terminate TLS or mTLS in front of it, or serve it directly.
- **Key custody.** The key is random and held in process memory. Use a KMS or
  HSM signer.
- **Caller identity.** One shared token cannot tell callers apart, scope them,
  or be rotated without a restart.
- **A real policy.** The demo checks contract, function, network and the absence
  of sub-invocations. It does not check arguments, amounts, expiration or nonce.
- **Per-caller limits and abuse handling.** The rate bound is global, so one
  authenticated caller can use all of it, and unauthenticated floods are not
  throttled here.
- **Durable audit records, monitoring and alerting.**
