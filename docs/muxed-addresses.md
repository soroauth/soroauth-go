# Muxed Account Handling Audit Across Soroauth

## 1. Executive Summary

This audit enumerates every site in the repository where a Stellar address is
parsed, formatted, or reported, documenting its exact behavior with respect to
muxed accounts (`M…`, SEP-23 / CAP-27).

**Core Principle:**

- **Credentials position** ("who is authorizing"): An address credential
  satisfies `require_auth()` under CAP-46-11. Muxed accounts (`M…`) are
  **strictly refused** by `ParseAddress` and `FormatAddress` rather than
  silently truncated or unwrapped to their underlying `G…` public key. Signing
  must name the exact authorized entity.
- **Arguments position** ("what is being authorized"): Invocations can
  legitimately pass muxed accounts as arguments (e.g. transfer destination). In
  arguments, muxed accounts are **reported in full (`M…`) and never truncated**
  to their underlying `G…` account, because dropping or truncating a muxed
  recipient hides routing information and introduces critical security risks.

---

## 2. Address Handling Sites Enumeration

| File              | Function / Site            | Role                                      | Muxed (`M…`) Behavior                                                | Rationale & Host Rule Citation                                                                        |
| ----------------- | -------------------------- | ----------------------------------------- | -------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| `address.go`      | `ParseAddress`             | Parses strkey string to `xdr.ScAddress`   | **Refused** (returns error)                                          | Credentials rule: only `G…` and `C…` can authorize Soroban credentials (CAP-46-11, CAP-71-01).        |
| `address.go`      | `FormatAddress`            | Formats `xdr.ScAddress` to strkey string  | **Refused** for `ScAddressTypeScAddressTypeMuxedAccount`             | Ensures credentials formatting never emits an `M…` address.                                           |
| `address.go`      | `FormatMuxedAccount`       | Formats `xdr.MuxedEd25519Account`         | **Formatted in full** as 69-char `M…` strkey                         | SEP-23 / CAP-27: 32 bytes Ed25519 public key + 8 bytes uint64 big-endian ID.                          |
| `address.go`      | `FormatArgumentAddress`    | Formats `xdr.ScAddress` in arguments      | **Formatted in full**: `G…`, `C…`, or `M…`                           | Argument values must preserve full destination/recipient identity without loss.                       |
| `address.go`      | `FormatScVal`              | Formats `xdr.ScVal` for reports and diffs | **Formatted in full** via `FormatArgumentAddress`                    | Any address argument is displayed in full, preserving `M…` strkeys.                                   |
| `diff.go`         | `diffContractFn`           | Compares invocation arguments             | **Diffed and reported in full**                                      | Any argument difference involving a muxed address renders both `From` and `To` with full `M…` strkey. |
| `canonical.go`    | `encodeCanonicalAddress`   | Canonical JSON serialization              | **Emits `muxed_account` with full `M…`**                             | Arguments encoded canonically preserve muxed account strkeys.                                         |
| `inspect.go`      | `Inspect`                  | Inspects authorization entry              | Credentials refuse `M…`; argument addresses keep full representation | Structural inspection of credential signer addresses vs. invocation payload.                          |
| `treerender.go`   | `RenderInvocationWithArgs` | Renders invocation tree with arguments    | **Renders arguments with full `M…`**                                 | Terminal / text tree views show full muxed recipient addresses in arguments.                          |
| `policy/rules.go` | `ContractAllowlistRule`    | Validates target contract addresses       | Refuses `M…` for contracts                                           | Contracts can only be `C…` addresses.                                                                 |
| `arm.go`          | Credential setters         | Assigns signer address to credential arms | Refuses `M…`                                                         | Credential signers cannot be muxed accounts.                                                          |
| `verify.go`       | `VerifyEntry`              | Verifies cryptographic signatures         | Refuses `M…` for credential signers                                  | Signers must be Ed25519 public keys or contracts.                                                     |

## 3. What callers should do with a muxed address

If the calling code holds an `M…` address (for example, from a path payment or a
muxed-account transfer) and needs to authorize a Soroban call on behalf of that
account:

1. Extract the underlying `G…` address from the `M…` using the Go SDK's `strkey`
   package (`strkey.DecodeMuxedAccount` → take `.ID` field, re-encode with
   `strkey.Encode(strkey.VersionByteAccountID, …)`).
2. Use the `G…` address in the credential: pass it to `ParseAddress` or use it
   as the `Address` field on the entry.
3. Keep the `M…` address in the **argument** position if the contract function
   accepts it (for example, as the `to` argument of a SAC transfer). The host
   allows muxed addresses inside argument `ScVal`s and translates them to their
   base account for most contract purposes.

This is a protocol constraint, not a library limitation. The host's
`check_account_authentication` path operates on a `SorobanCredentials.Address`
value, which the XDR type only allows to be a `MuxedAccount` without a memo
field, i.e. a plain G account.

## 4. Enforcement

`ParseAddress` refuses any string that starts with `M` before checking length or
checksum, and returns a descriptive error naming the caller's address so
debugging is straightforward. All credential-setting paths in the library go
through `ParseAddress`, so the refusal is total.

The test file `muxed_audit_test.go` is the machine-checked record of this
policy: it enumerates every exported function that could plausibly accept an
address and asserts that each one refuses an `M…` input. If the policy changes,
that file must change first.
