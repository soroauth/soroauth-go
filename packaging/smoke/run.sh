#!/usr/bin/env bash
# Run every binding's consumer smoke test. Meant to run inside the image built
# from packaging/smoke/Dockerfile, with the checkout mounted at /src:
#
#   docker build -t soroauth-binding-smoke packaging/smoke
#   docker run --rm -v "$PWD:/src:ro" soroauth-binding-smoke
#
# A directory under bindings/ with no packaging/smoke/<name>.sh fails the run.
# The checkout is copied first, so no build writes into it.
set -euo pipefail

src="$(cd "${1:-/src}" && pwd)"
work="$(mktemp -d)"
trap 'chmod -R u+w "$work" 2>/dev/null || true; rm -rf "$work"' EXIT
cp -R "$src/." "$work/repo"

failed=""
for dir in "$work"/repo/bindings/*/; do
  name="$(basename "$dir")"
  script="$work/repo/packaging/smoke/$name.sh"
  if [ ! -f "$script" ]; then
    echo "binding $name has no smoke test (packaging/smoke/$name.sh)" >&2
    failed="$failed $name"
    continue
  fi
  echo "=== $name"
  mkdir -p "$work/$name"
  started=$(date +%s)
  if ! REPO="$work/repo" SCRATCH="$work/$name" bash "$script"; then
    failed="$failed $name"
  fi
  echo "=== $name took $(($(date +%s) - started))s"
done

if [ -n "$failed" ]; then
  echo "binding smoke tests failed:$failed" >&2
  exit 1
fi
echo "all binding smoke tests passed"
