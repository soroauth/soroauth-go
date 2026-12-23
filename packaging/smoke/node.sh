#!/usr/bin/env bash
# Node: pack @soroauth/node, install the tarball into an empty project and
# replay every golden vector through the installed package.
set -euo pipefail

cd "$REPO/bindings/node"
npm ci --no-audit --no-fund
npm run build
tarball="$(npm pack --silent --pack-destination "$SCRATCH" | tail -n 1)"

mkdir -p "$SCRATCH/consumer"
cd "$SCRATCH/consumer"
npm init -y >/dev/null
npm install "$SCRATCH/$tarball" --no-audit --no-fund
node "$REPO/bindings/node/scripts/smoke-installed.mjs" \
  --from "$SCRATCH/consumer" \
  --vectors "$REPO/testdata/vectors"
