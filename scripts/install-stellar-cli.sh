#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
version="$(tr -d '[:space:]' < "$root/e2e/contracts/stellar-cli.version")"
checksums="$root/e2e/contracts/stellar-cli.sha256"
arch="$(uname -m)"

case "$arch" in
  x86_64) target="x86_64-unknown-linux-gnu" ;;
  aarch64|arm64) target="aarch64-unknown-linux-gnu" ;;
  *)
    echo "unsupported stellar-cli architecture: $arch" >&2
    exit 1
    ;;
esac

asset="stellar-cli-${version}-${target}.tar.gz"
url="https://github.com/stellar/stellar-cli/releases/download/v${version}/${asset}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

curl --fail --location --proto '=https' --tlsv1.2 --retry 3 \
  --output "$tmp/$asset" "$url"

expected="$(awk -v asset="$asset" '$2 == asset { print $1 }' "$checksums")"
if [ -z "$expected" ]; then
  echo "no checksum published for $asset" >&2
  exit 1
fi
actual="$(sha256sum "$tmp/$asset" | awk '{print $1}')"
if [ "$actual" != "$expected" ]; then
  echo "stellar-cli checksum mismatch for $asset" >&2
  exit 1
fi

tar -xzf "$tmp/$asset" -C "$tmp"
test -x "$tmp/stellar"
if install -m 0755 "$tmp/stellar" /usr/local/bin/stellar 2>/dev/null; then
  :
else
  sudo install -m 0755 "$tmp/stellar" /usr/local/bin/stellar
fi
