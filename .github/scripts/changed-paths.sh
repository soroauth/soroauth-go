#!/usr/bin/env bash
# Prints job-need outputs for the path-gated checks that were consolidated
# into ci.yml. GitHub only supports paths: at the workflow trigger, so the
# consolidated workflow computes the same filters from the event's diff and
# each moved job checks its output. On a manual dispatch no diff is computed
# and the jobs run directly.
set -euo pipefail

event="${GITHUB_EVENT_NAME:-}"
base=""
head="${GITHUB_SHA:-HEAD}"

case "$event" in
  pull_request)
    base="${PR_BASE_SHA:-}"
    ;;
  push)
    base="${PUSH_BEFORE:-}"
    if [ -z "$base" ] || [ "$base" = "0000000000000000000000000000000000000000" ] || ! git cat-file -e "$base^{commit}" 2>/dev/null; then
      base="$(git rev-parse "${head}^" 2>/dev/null || true)"
    fi
    ;;
  *)
    base=""
    ;;
esac

browser=false
deploy=false
openapi=false
terraform=false

if [ -n "$base" ] && ! git cat-file -e "$base^{commit}" 2>/dev/null; then
  git fetch -q --no-tags origin main || true
  if [ "$event" = "pull_request" ]; then
    base="$(git merge-base origin/main "$head" 2>/dev/null || true)"
  fi
fi

if [ -n "$base" ] && git cat-file -e "$base^{commit}" 2>/dev/null; then
  files="$(git diff --name-only "$base...$head")"
  while IFS= read -r file; do
    [ -n "$file" ] || continue
    case "$file" in
      examples/browser-passkey/*|wasm/*|cmd/soroauthwasm/*|secp256r1.go|testdata/vectors/passkey/*|.github/workflows/ci.yml|.github/workflows/ci-browser-offline.yml)
        browser=true
        ;;
    esac
    case "$file" in
      deploy/*|Dockerfile|server/*|docs/verification-service*.md|testdata/vectors/v2_single_testnet.json|.github/workflows/ci.yml|.github/workflows/ci-deploy.yml)
        deploy=true
        ;;
    esac
    case "$file" in
      server/openapi.yaml|server/openapi/*|server/*|*.go|go.mod|go.sum|testdata/vectors/*|.github/workflows/ci.yml|.github/workflows/ci-openapi.yml)
        openapi=true
        ;;
    esac
    case "$file" in
      terraform/*|.github/workflows/ci.yml|.github/workflows/terraform.yml)
        terraform=true
        ;;
    esac
  done <<< "$files"
fi

echo "browser=$browser"
echo "deploy=$deploy"
echo "openapi=$openapi"
echo "terraform=$terraform"
