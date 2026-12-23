#!/usr/bin/env bash
# Build every fixture contract to wasm, byte-identically on any host.
#
# The committed RPC sessions (e2e/testdata/rpc-sessions) replay with strict
# request matching, and the requests that upload a contract carry its wasm.
# So the wasm CI builds must be the exact bytes the sessions were recorded
# with. A panic location inside soroban-sdk embeds the builder's cargo
# registry path (/Users/<name>/.cargo/... on one machine,
# /home/runner/.cargo/... on CI), so the path is remapped to a fixed prefix.
#
# CI's contracts job and the recording instructions in e2e/README.md both run
# this script; build with it before recording a new set of sessions.
set -euo pipefail
cd "$(dirname "$0")"
registry="${CARGO_HOME:-$HOME/.cargo}/registry/src"
RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=${registry}=/cargo/registry/src" \
  cargo build --release --target wasm32v1-none --workspace --locked
