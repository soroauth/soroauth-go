#!/usr/bin/env bash
# Rust: a separate crate that depends on the binding and calls its public API.
set -euo pipefail

vector="$REPO/testdata/vectors/v2_single_testnet.json"
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$vector" "$1"; }

mkdir -p "$SCRATCH/consumer/src"
cd "$SCRATCH/consumer"
cat >Cargo.toml <<EOF
[package]
name = "soroauth-consumer"
version = "0.0.0"
edition = "2021"

[dependencies]
soroauth = { path = "$REPO/bindings/rust" }
stellar-xdr = { version = "=28.0.0", features = ["base64"] }
hex = "=0.4.3"
EOF
cat >src/main.rs <<'EOF'
use stellar_xdr::{Limits, ReadXdr, SorobanAuthorizationEntry};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let entry = SorobanAuthorizationEntry::from_xdr_base64(&args[1], Limits::none()).unwrap();
    let ledger: u32 = args[2].parse().unwrap();
    let preimage = soroauth::preimage(&entry, ledger, &args[3]).unwrap();
    let got = hex::encode(soroauth::payload(&preimage).unwrap());
    assert_eq!(got, args[4], "payload mismatch");
}
EOF
# Start from the binding's lockfile so the consumer resolves the same versions.
cp "$REPO/bindings/rust/Cargo.lock" .
cargo run --quiet -- "$(field unsigned_entry_xdr)" "$(field valid_until_ledger)" \
  "$(field network_passphrase)" "$(field payload_hex)"
echo "rust: payload matches the golden vector"
