#!/usr/bin/env bash
# Build every fixture contract to wasm, byte-identically on any host.
#
# The committed RPC sessions (e2e/testdata/rpc-sessions) replay with strict
# request matching, and the requests that upload a contract carry its wasm.
# So the wasm CI builds must be the exact bytes the sessions were recorded
# with.
#
# soroban-sdk 30 builds a contract only through `stellar contract build`: its
# build script refuses a wasm build unless STELLAR_CLI_VERSION names stellar-cli
# 30 or later, and only the CLI sets it. The CLI also remaps the cargo registry
# path out of panic locations (which would otherwise embed /Users/<name>/... on
# one machine and /home/runner/... on CI) and writes its own version into the
# contract meta. So build with the stellar-cli pinned in stellar-cli.version
# (scripts/install-stellar-cli.sh installs it); another CLI version changes the
# bytes. Leave RUSTFLAGS unset: the CLI skips its path remapping when it is set.
#
# CI's contracts job and the recording instructions in e2e/README.md both run
# this script; build with it before recording a new set of sessions.
set -euo pipefail
cd "$(dirname "$0")"
want="$(tr -d '[:space:]' < stellar-cli.version)"
have="$(stellar --version | awk 'NR == 1 { print $2 }')"
if [ "$have" != "$want" ]; then
  echo "build-wasm.sh: stellar-cli $want is pinned but $have is installed;" >&2
  echo "run scripts/install-stellar-cli.sh from the repository root" >&2
  exit 1
fi
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
stellar contract build --locked
