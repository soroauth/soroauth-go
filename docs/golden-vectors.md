# Reading a golden vector

Golden vectors are the correctness gate for `soroauth`. They are JSON files
committed under `testdata/vectors/` that were produced by the reference
implementation (`@stellar/stellar-sdk@17.1.0`) and must never be edited by hand.
The rule is simple: if a change in the Go code causes any vector to disagree,
the Go code is wrong.

## Why vectors matter

Ed25519 signatures are deterministic: the same key, same message, same algorithm
always produce the same 64-byte output. That means every field in every vector
can be reproduced from scratch and compared byte for byte. Any deviation — even
a single flipped bit — means the library would produce a signature that the
Soroban host (and the JS SDK) would reject.

## Field-by-field reference

```json
{
  "schema_version": 1,
  "name":            "v2_single_testnet",
  "sdk":             "@stellar/stellar-sdk@17.1.0",
  "network_passphrase": "Test SDF Network ; September 2015",
  "valid_until_ledger": 1234567,

  "pre_wrap_entry_xdr": "…",
  "unsigned_entry_xdr": "…",

  "delegates": [ { "label": "…", "address": "G…", "nested": [] } ],
  "steps":     [ { "signer_label": "…",            "for_address": "G… | null" } ],

  "preimage_xdr":    "…",
  "payload_hex":     "…",
  "signed_entry_xdr":"…"
}
```

| Field                | Type              | Meaning                                                                                                                                                                                                                                                                            |
| -------------------- | ----------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `schema_version`     | integer           | Bump when the schema shape changes incompatibly. `golden_test.go` rejects an unknown version immediately.                                                                                                                                                                          |
| `name`               | string            | Human-readable identifier. Used as the `t.Run` label in `golden_test.go`.                                                                                                                                                                                                          |
| `sdk`                | string            | The exact npm package and version that generated this file. The generator refuses to run when the installed version does not match.                                                                                                                                                |
| `network_passphrase` | string            | The Stellar network passphrase baked into the payload. Two otherwise identical vectors on different networks produce different payloads.                                                                                                                                           |
| `valid_until_ledger` | uint32            | The `signatureExpirationLedger` written into the credential and into the preimage. Fixed at `1 234 567` in all current vectors so the value is reproducible offline.                                                                                                               |
| `pre_wrap_entry_xdr` | base64, omitempty | Present only on delegate vectors that start from a plain address entry. The entry before `WithDelegates` is called. Absent on vectors that begin as delegates already.                                                                                                             |
| `unsigned_entry_xdr` | base64            | The fully-structured entry **before** any signature is written. For delegates vectors, this is the already-wrapped entry with every signature `Void`.                                                                                                                              |
| `delegates`          | array, omitempty  | Present only on delegate vectors. Each element carries the signer `label` (used to derive the keypair), the `address`, and a recursive `nested` list of the same shape. The generator uses the same labels to derive the signing keys for `steps`.                                 |
| `steps`              | array             | The ordered signing operations the Go test must replay. Each step names the signer (`signer_label`) whose keypair is derived as `keypair.FromRawSeed(sha256(label))` and the target address (`for_address`, or `null` to use the signer's own address as the `ForAddress` option). |
| `preimage_xdr`       | base64            | XDR encoding of the `HashIdPreimage` variant that the library must pass to `sha256`. The Go test calls `Preimage(…).MarshalBinary()` and asserts byte equality.                                                                                                                    |
| `payload_hex`        | hex string        | `sha256(preimage_xdr bytes)`. The 32-byte value the signer receives.                                                                                                                                                                                                               |
| `signed_entry_xdr`   | base64            | The final, fully-signed `SorobanAuthorizationEntry`. The Go test asserts `entry.MarshalBinary()` equals this.                                                                                                                                                                      |

## How the keypairs are derived

Every signing key in a vector is derived from a human-readable label:

```
raw_seed = sha256([]byte(label))
keypair  = keypair.FromRawSeed(raw_seed)   // Go
Keypair.fromRawEd25519Seed(sha256(label))  // JS
```

Both sides produce the same 32-byte seed and therefore the same keypair. The
label is recorded in `delegates[*].label` and `steps[*].signer_label`, so the
test can derive each key without any secrets stored in the file.

These are **public test keys**. Never fund them on mainnet.

## Checking a vector by hand

The CLI can reproduce the three assertions the test makes:

**1. Confirm the preimage:**

```
soroauth payload \
  --entry  <unsigned_entry_xdr> \
  --valid-until 1234567 \
  --network "Test SDF Network ; September 2015"
```

Compare the `preimage:` line (base64) with `preimage_xdr`, and the `payload:`
line (hex) with `payload_hex`.

**2. Sign the entry and confirm the final bytes:**

For a single-step vector (no delegates):

```
SOROAUTH_SEED=<secret seed> soroauth sign \
  --entry     <unsigned_entry_xdr> \
  --valid-until 1234567 \
  --network   "Test SDF Network ; September 2015" \
  --secret-env SOROAUTH_SEED
```

The printed base64 must equal `signed_entry_xdr`.

For a multi-step delegates vector, repeat `soroauth sign … --for <address>` for
each step in `steps` order, feeding the previous step's output as `--entry` for
the next step.

**3. Inspect the signed entry:**

```
soroauth inspect --entry <signed_entry_xdr>
```

This shows the credential type, address, nonce, expiration, and which nodes are
signed — a quick sanity check before comparing bytes.

## The golden drift CI check

`ci.yml` has a job that re-runs the generator:

```
npm ci
node gen.mjs
git diff --exit-code testdata/vectors/
```

If the generator produces any byte that differs from what is committed, the job
fails. This catches accidental generator edits, JS SDK upgrades (they would
change the pinned version check and the generator would refuse to run), and any
drift between the committed vectors and the reference implementation.

**The rule:** a vector is a fact, not code. When a test fails because a vector
disagrees with the Go output, fix the Go code, not the vector.

## Adding a new vector

1. Add a new case to `testdata/gen/gen.mjs`.
2. Run `cd testdata/gen && npm ci && node gen.mjs`.
3. Commit the new JSON file from `testdata/vectors/`.
4. Add the corresponding assertion to `golden_test.go` (or extend the
   table-driven loop if the new vector fits the existing pattern).
5. Run `go test -run Golden -v ./...` and confirm it passes.

Never edit a vector JSON file by hand. The generator is the authority.
