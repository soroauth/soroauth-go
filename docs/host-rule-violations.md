# Host responses to rule violations

For each rule `soroauth` enforces offline, this document records what the real
Soroban host does with an entry that violates it. The tests in
`testdata/host-probe/src/lib.rs` are the runnable form of these records; this
document is the human-readable summary.

All observations were made against **soroban-env-host = "=30.0.1"**. The host
version is pinned in `testdata/host-probe/Cargo.toml`; the weekly CI schedule
(`.github/workflows/ci-rust.yml`) re-runs the probe on each update and would
fail here if the host changes its behaviour.

The probe submits entries through `Host::set_authorization_entries`, which is
what the real transaction executor calls before running a contract
(e2e_invoke.rs:522-527).

## Rules checked offline by soroauth

| Rule                   | Host response                                    | Notes                                                                                                       |
| ---------------------- | ------------------------------------------------ | ----------------------------------------------------------------------------------------------------------- |
| `delegate-order`       | `Error(Auth, InvalidInput)`                      | delegates_must_be_sorted_and_unique in lib.rs                                                               |
| `delegate-unique`      | `Error(Auth, InvalidInput)`                      | delegates_must_be_sorted_and_unique in lib.rs                                                               |
| `delegate-depth`       | `Error(Context, ExceededLimit)`                  | delegate_depth_boundary_void / _ed25519 in lib.rs                                                           |
| `value-depth`          | `Error(Context, ExceededLimit)`                  | value_depth_exceeds_limit_is_refused in lib.rs                                                              |
| `map-key-order`        | `Error(Object, InvalidInput)`                    | map_keys_use_the_host_order_not_xdr_byte_order in lib.rs                                                    |
| `value-form`           | varies by type                                   | value_form_rules in lib.rs; a Vec(None) is refused                                                          |
| `symbol-form`          | `Error(Value, InvalidInput)`                     | value_form_rules in lib.rs                                                                                  |
| `address-type`         | cannot be tested at pre-registration             | The host's address type check runs at execution time, not at set_authorization_entries                      |
| `account-signature`    | cannot be tested at pre-registration             | The host's account signature checks run during __check_auth, not at set_authorization_entries               |
| `create-contract-auth` | cannot be tested at pre-registration             | The host's create-contract auth check runs at execution time                                                |
| `invocation-depth`     | **not enforced by the host at pre-registration** | invocation_depth_100_is_accepted_at_preregistration in lib.rs; this is a soroauth library safety bound only |

## Rules soroauth cannot check offline

These rules depend on ledger state, network configuration, or contract behaviour
and are therefore not checked by `ValidateEntry`. The host enforces them at
execution time.

| Rule                      | Host behaviour                                                                             |
| ------------------------- | ------------------------------------------------------------------------------------------ |
| `nonce-unused`            | Rejects if the (address, nonce) pair was already consumed; recorded in auth.rs:3058-3063   |
| `expiration-not-passed`   | Rejects if `current_ledger > signature_expiration_ledger`; auth.rs:2663-2673               |
| `expiration-not-too-late` | Rejects if expiration exceeds max_live_until_ledger; auth.rs:2675-2686                     |
| `account-weight`          | Rejects if signers do not meet the account's medium threshold; account_contract.rs:224-263 |
| `delegate-use`            | Rejects if a delegate was not consumed by a delegate_auth call; auth.rs:1070-1080          |
| `call-depth`              | Rejects if the call stack during authentication exceeds the host depth limit; frame.rs:476 |
| `resource-limits`         | Transaction rejected if it exceeds network size/instruction/memory limits                  |

## Notes on invocation-depth

The `invocation-depth` rule is soroauth's own decode-safety bound
(`MaxDecodeDepth = 64`), stricter than the host. The host's
`DEFAULT_HOST_DEPTH_LIMIT = 100` applies to the total XDR value depth across the
whole entry, including values and delegate nesting, not just invocation tree
depth. An entry with 100 levels of sub-invocations is accepted by the host at
pre-registration (confirmed by the probe); the depth limit kicks in at execution
time when the host's call stack grows.

soroauth refuses trees deeper than 64 levels as a fail-closed decode-safety
measure: an invocation tree at that depth is unusually deep for real usage and
could stress the library's own XDR decoder.

## Notes on nonce wire representation

The nonce field is XDR `Int64` (a signed 64-bit integer). The host accepts both
negative values and `i64::MAX` at pre-registration (confirmed by
nonce_negative_is_structurally_accepted and
nonce_max_i64_is_structurally_accepted in lib.rs). This is expected: the nonce
is just a uniqueness token, not a semantic value. The library generates nonces
from `crypto/rand` read as a big-endian signed int64, so negative values occur
in normal operation (roughly half the time).
