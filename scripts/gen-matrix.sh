#!/usr/bin/env bash
# Writes the compatibility matrix to stdout.
#
# Every value is read from the repository rather than restated here. The
# protocol-per-arm numbers come from the package's own ArmProtocolVersion map
# (protocolmatrix.go) through a generated Go program, so this script cannot
# disagree with the library about which protocol an arm needs.
set -euo pipefail

workdir="$(cd "$(dirname "$0")/.." && pwd)"
cd "$workdir"

go_version="$(awk '$1 == "go" { print $2 }' go.mod)"
toolchain_version="$(awk '$1 == "toolchain" { sub(/^go/, "", $2); print $2; exit }' go.mod)"
[ -n "$toolchain_version" ] || toolchain_version="$go_version"
sdk_version="$(go list -m -f '{{.Version}}' github.com/stellar/go-stellar-sdk 2>/dev/null || echo "unknown")"

# ArmProtocolVersion, read from the package. The program is written into a
# fresh mktemp directory rather than a fixed /tmp path, which a local attacker
# or a stale file could otherwise have pre-created.
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/armversions"
cat > "$tmp/armversions/main.go" <<'GOEOF'
// Command armversions prints soroauth.ArmProtocolVersion as JSON, so the
// compatibility matrix reports what the library enforces.
package main

import (
	"encoding/json"
	"fmt"
	"os"

	soroauth "github.com/soroauth/soroauth-go"
)

func main() {
	out, err := json.MarshalIndent(soroauth.ArmProtocolVersion, "  ", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "armversions: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(out))
}
GOEOF
protocol="$(go run "$tmp/armversions/main.go")"

# Binding versions. Each is read by changing into the binding's directory, so
# the relative path inside the command resolves to that binding's manifest and
# not to the repository root's.
read_json_version() {
	local dir="$1"
	if [ -f "$dir/package.json" ]; then
		(cd "$dir" && node -e 'console.log(require("./package.json").version)' 2>/dev/null) || echo "unknown"
	else
		echo "unknown"
	fi
}

read_toml_version() {
	local file="$1"
	if [ -f "$file" ]; then
		grep '^version' "$file" | head -1 | sed 's/version = //' | tr -d '"' || echo "unknown"
	else
		echo "unknown"
	fi
}

node_binding_version="$(read_json_version bindings/node)"
wasm_ts_version="$(read_json_version wasm/ts)"
rust_binding_version="$(read_toml_version bindings/rust/Cargo.toml)"
python_binding_version="$(read_toml_version bindings/python/pyproject.toml)"

jvm_binding_version="unknown"
if [ -f bindings/jvm/pom.xml ]; then
	# Read the project version from the pom directly (the <version> right
	# after the project's own artifactId). Asking Maven for it printed a
	# plugin-resolution error to stdout on a runner without the help plugin
	# cached, and that error became the matrix value.
	jvm_binding_version="$(sed -n '/<artifactId>soroauth-jvm<\/artifactId>/{n;s/.*<version>\([^<]*\)<\/version>.*/\1/p;}' bindings/jvm/pom.xml | head -1)"
	case "$jvm_binding_version" in
	'' | *[!0-9A-Za-z.+-]*) jvm_binding_version="unknown" ;;
	esac
fi

# No generatedAt timestamp: the matrix records the current compatibility state,
# so a timestamp would make every run a diff.
cat <<JSONEOF
{
  "go": {
    "version": "$go_version",
    "toolchain": "$toolchain_version"
  },
  "go-stellar-sdk": {
    "resolved": "$sdk_version"
  },
  "protocol": $protocol,
  "bindings": {
    "node": "$node_binding_version",
    "rust": "$rust_binding_version",
    "python": "$python_binding_version",
    "jvm": "$jvm_binding_version",
    "wasm-ts": "$wasm_ts_version"
  },
  "supportLevels": {
    "go": "tested",
    "go-stellar-sdk": "tested",
    "protocol": "tested",
    "node-binding": "best-effort",
    "rust-binding": "best-effort",
    "python-binding": "best-effort",
    "jvm-binding": "best-effort",
    "wasm-ts": "best-effort"
  }
}
JSONEOF
