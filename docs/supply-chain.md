# Supply-chain scan

`scripts/supply-chain-scan.sh` runs on every pull request as a required CI
check. It scans the diff between the PR's head and `origin/main` and exits
non-zero when any BLOCK finding is present. WARN findings are printed but do not
fail the build.

**A clean run is a floor, not a guarantee.** It means none of the known shapes
is present in the diff. Read the diff.

## The twelve checks

| ID     | Name                                             | Severity | What it looks for                                                                                                                                                                                                                                                                                                        |
| ------ | ------------------------------------------------ | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| SCS001 | Payload appended after a JS config file's export | BLOCK    | JavaScript or TypeScript config files (`*.js`, `*.mjs`, `*.cjs`, `*.ts`) that contain executable code after the final `module.exports` or `export default` — the PolinRider supply-chain attack pattern.                                                                                                                 |
| SCS002 | Obfuscation and dynamic code execution           | BLOCK    | `eval`, `Function(`, `atob(`, hex/base64-encoded strings executed at runtime, and similar patterns used to hide payload intent from static analysis.                                                                                                                                                                     |
| SCS003 | npm lifecycle hooks                              | BLOCK    | `preinstall`, `postinstall`, `prepare`, and similar hooks in `package.json` files. Legitimate packages in this repository have no need for lifecycle hooks; their presence is a strong signal of a compromised dependency.                                                                                               |
| SCS004 | Credential and wallet harvesting                 | BLOCK    | Patterns that read environment variables containing secrets (API keys, seed phrases, private keys), access `~/.ssh`, `~/.gnupg`, or wallet storage paths, or write those values to network-reachable locations. Describes malware _behaviour_ rather than specific indicators, so it catches variants not yet published. |
| SCS005 | Exfiltration channels and dead-drop C2           | BLOCK    | DNS lookups, HTTP/S requests, WebSocket connections, and DNS TXT record reads that carry data out of the build environment, or fetch instructions from a remote location at install or build time.                                                                                                                       |
| SCS006 | Reverse shells and pipe-to-interpreter           | BLOCK    | `bash -i`, `nc -e`, `/dev/tcp`, `curl … \| bash`, `wget … \| sh`, and similar patterns that open an interactive shell or pipe remote content to an interpreter.                                                                                                                                                          |
| SCS007 | Persistence and auto-run mechanisms              | BLOCK    | Writes to cron tables, `systemd` unit files, login scripts (`~/.bashrc`, `~/.profile`), launchd plists, and Windows registry run keys.                                                                                                                                                                                   |
| SCS008 | Workflow attack surface                          | WARN     | Pull requests that add or modify files under `.github/workflows/`. Workflow changes can escalate to repository write access; a human reviewer must check them.                                                                                                                                                           |
| SCS009 | Dependency changes and known-malicious packages  | WARN     | Changes to `go.mod`, `go.sum`, `package.json`, `package-lock.json`, `Cargo.toml`, `Cargo.lock`, `pom.xml`, or `requirements.txt`. Reports the name and version of any added or changed dependency so a reviewer can check it.                                                                                            |
| SCS010 | New binary and executable files                  | WARN     | Files that are not Markdown, Go source, JSON, YAML, TOML, shell, Rust source, TypeScript, JavaScript, or plain text, and files whose executable bit is set. Pre-compiled binaries in a source repository are unusual; a reviewer must check them.                                                                        |
| SCS011 | Go-specific risks in library code                | WARN     | `unsafe.Pointer`, `//go:linkname`, calls to `os/exec`, `net/http` or `net` in non-test, non-example, non-command Go files. The library itself must not make network calls or use unsafe memory access; those belong in examples and the CLI only.                                                                        |
| SCS012 | Known campaign indicator strings                 | BLOCK    | Exact strings associated with named supply-chain campaigns. Fast and exact, but stale the moment a campaign rotates its indicators. Used alongside the behaviour-based checks (SCS001–SCS007), not instead of them.                                                                                                      |

## Advisory policy

The `security / advisory scan` job walks every lockfile in the repository. The
policy file [`.github/advisory-policy.json`](../.github/advisory-policy.json)
controls which findings fail the build.

### Rule 1 — gating sources

A finding fails the build only when it comes from one of the lockfiles listed in
`rule_1_gating_sources.sources`. These are the lockfiles whose contents reach a
consumer of this library:

- `go.mod`
- `bindings/node/package-lock.json`
- `bindings/rust/Cargo.lock`
- `bindings/jvm/pom.xml`
- `wasm/ts/package-lock.json`

A finding in any other lockfile (e2e Rust test contract, Node dev tooling,
examples) is printed in the job summary and does not fail the build. Those are
test fixtures and dev tooling that do not ship. Adding a lockfile to the gating
sources is always safe; removing one requires a reason in the commit body.

### Rule 2 — acknowledgements

An advisory in a gating source still fails the build unless it is listed in
`rule_2_acknowledged.advisories`. An acknowledgement is a statement that the
**vulnerable code is not reachable** from anything this library builds — not
that the advisory is unimportant. The entry must include the command that
establishes unreachability and the date it was verified. Re-check every entry
when the dependency moves.
