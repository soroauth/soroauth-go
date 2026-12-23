# Environment variables

This page lists every environment variable that the `soroauth` CLI, the e2e test
harness, and the documentation site generator read. No variable is read by the
library itself — the library takes all configuration as function parameters.

Variables that may hold secrets are marked **secret**. Keep them out of shell
history by setting them in a file (e.g. `.env`) or through a secrets manager,
and never log or print them.

---

## CLI (`cmd/soroauth`)

These variables are read by the `soroauth` binary. Each one has a corresponding
flag that takes precedence when both are set.

| Variable              | Flag equivalent       | Default                          | Secret              | Used by                                                                                                                                                                 |
| --------------------- | --------------------- | -------------------------------- | ------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SOROAUTH_CONFIG`     | `--config`            | `~/.config/soroauth/config.json` | No                  | All subcommands that load config. Path to the JSON configuration file.                                                                                                  |
| `SOROAUTH_NETWORK`    | `--network`           | None                             | No                  | Subcommands that need a network passphrase. Accepts `testnet`, `futurenet`, `public`, `rpc`, or a literal passphrase string.                                            |
| `SOROAUTH_RPC_URL`    | `--rpc-url`           | None                             | No                  | `delegates`, `sign`, `expiration`, `submit`. The Stellar RPC endpoint. Used to look up the current ledger when `--valid-for` is set, and to submit signed transactions. |
| `SOROAUTH_SECRET_ENV` | `--secret-env`        | None                             | No (names a secret) | `sign`. **Names** the variable that holds the secret seed — it is not the seed itself. For example, `SOROAUTH_SECRET_ENV=MY_SEED` tells the CLI to read `$MY_SEED`.     |
| `SOROAUTH_FORMAT`     | `--json` / `--format` | `text`                           | No                  | All subcommands. Output format: `text` or `json`.                                                                                                                       |

The variable named by `SOROAUTH_SECRET_ENV` is **secret** — it holds an Ed25519
secret seed in Stellar's `S…` strkey encoding. The example below is a
placeholder on purpose: a seed-shaped string in documentation trips secret
scanners and invites a reader to treat it as a working value. Example:

```sh
export SOROAUTH_SEED="S...your 56-character seed..."   # never paste a real seed into a shell
soroauth sign \
  --entry <base64> \
  --valid-until 1234567 \
  --network testnet \
  --secret-env SOROAUTH_SEED
```

The secret seed never appears as a flag value and is never echoed back by the
CLI. The `--secret-env` flag only accepts the **name** of the variable; this
keeps the seed out of `ps` output and shell history.

---

## e2e test harness (`e2e/`)

These variables are read only when the `e2e` build tag is active (see
[build-tags.md](build-tags.md)). They are never read during a normal
`go test ./...` run.

| Variable                 | Default                               | Secret  | Description                                                                                                                                                                                                                                                                                                                                    |
| ------------------------ | ------------------------------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SOROAUTH_RPC_URL`       | `https://soroban-testnet.stellar.org` | No      | RPC endpoint for the live testnet suite. The harness verifies the endpoint with a live call before running any scenario. A blank or whitespace-only value falls back to the default.                                                                                                                                                           |
| `SOROAUTH_FRIENDBOT_URL` | Network-advertised friendbot          | No      | Override for the friendbot endpoint used to fund test accounts. When set, the harness uses this URL instead of the one the network reports. Useful for running against a local quickstart node that serves friendbot on a different port.                                                                                                      |
| `SOROAUTH_FUNDER_SEED`   | None                                  | **Yes** | Secret seed (`S…` strkey) for a pre-funded account. When set, the harness funds test accounts by transferring XLM from this account rather than calling friendbot. Use this when running against a network that has no friendbot (e.g. mainnet or a permissioned test network). The seed is used at runtime only and is never written to disk. |

---

## Documentation site generator (`scripts/docsite/`)

| Variable           | Default                     | Description                                                                                                                        |
| ------------------ | --------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `SOROAUTH_VERSION` | Derived from `git describe` | Version string embedded in the generated site. Set this in CI to override the git-derived value (e.g. for a tagged release build). |

---

## Helper environment sanitizer

The CLI's `exec_signer` subcommand spawns an external signer binary as a
subprocess. Before spawning, it sanitizes the environment to prevent
`SOROAUTH_*` variables from leaking into the subprocess — in particular the seed
variable. The subprocess inherits only the variables the sanitizer explicitly
allows. See `cmd/soroauth/exec_signer.go` for the exact allowlist.

---

## Summary: which variables hold secrets

| Variable                                      | Notes                                                     |
| --------------------------------------------- | --------------------------------------------------------- |
| _The variable named by `SOROAUTH_SECRET_ENV`_ | Holds the Ed25519 secret seed for `soroauth sign`.        |
| `SOROAUTH_FUNDER_SEED`                        | Holds the Ed25519 secret seed for the e2e funder account. |

No other variable read by this repository holds secret material.
