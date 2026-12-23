#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

root_go="$(awk '$1 == "go" { print $2; exit }' go.mod)"
root_toolchain="$(awk '$1 == "toolchain" { sub(/^go/, "", $2); print $2; exit }' go.mod)"
toolchain="${root_toolchain:-$root_go}"

version_le() {
  local left="$1"
  local right="$2"
  IFS=. read -r la lb lc <<< "$left"
  IFS=. read -r ra rb rc <<< "$right"
  lc="${lc:-0}"
  rc="${rc:-0}"
  if ((10#$la != 10#$ra)); then
    ((10#$la < 10#$ra))
  elif ((10#$lb != 10#$rb)); then
    ((10#$lb < 10#$rb))
  else
    ((10#$lc <= 10#$rc))
  fi
}

count=0
while IFS= read -r mod; do
  count=$((count + 1))
  dir="${mod%/go.mod}"
  module_go="$(awk '$1 == "go" { print $2; exit }' "$mod")"
  [ -n "$module_go" ] || {
    echo "::error::missing Go directive in $mod"
    exit 1
  }
  if ! version_le "$module_go" "$toolchain"; then
    echo "::error::$mod declares go $module_go, which exceeds pinned toolchain go$toolchain"
    exit 1
  fi

  tmp="$(mktemp -d)"
  cp "$mod" "$tmp/go.mod"
  sum="${mod%go.mod}go.sum"
  if [ -f "$sum" ]; then
    cp "$sum" "$tmp/go.sum"
  fi

  (
    cd "$dir"
    GOTOOLCHAIN=local go mod tidy
  )

  untidy=false
  if ! cmp -s "$mod" "$tmp/go.mod"; then
    untidy=true
  fi
  if [ -f "$tmp/go.sum" ]; then
    if [ ! -f "$sum" ] || ! cmp -s "$sum" "$tmp/go.sum"; then
      untidy=true
    fi
  elif [ -f "$sum" ]; then
    untidy=true
  fi

  cp "$tmp/go.mod" "$mod"
  if [ -f "$tmp/go.sum" ]; then
    cp "$tmp/go.sum" "$sum"
  else
    rm -f "$sum"
  fi
  rm -rf "$tmp"

  if [ "$untidy" = true ]; then
    echo "::error::$mod or $sum is untidy; run go mod tidy in $dir"
    exit 1
  fi
done < <(find . -type f -name go.mod -not -path './.git/*' -not -path './vendor/*' -not -path './node_modules/*' | sort)

echo "checked $count Go modules against toolchain go$toolchain; all directives and modules are tidy"
