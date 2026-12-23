#!/usr/bin/env bash
# Python: build the wheel as the release does, install it into a clean venv and
# replay the golden vectors through the installed package.
set -euo pipefail

python3 -m venv "$SCRATCH/build-venv"
bash "$REPO/bindings/python/scripts/build_wheel.sh" "$SCRATCH/build-venv/bin/python"

python3 -m venv "$SCRATCH/consumer-venv"
# Run from the scratch directory so the checkout's package is not importable.
cd "$SCRATCH"
cp "$REPO/bindings/python/scripts/smoke_wheel.py" .
"$SCRATCH/consumer-venv/bin/python" smoke_wheel.py \
  --wheel "$(ls "$REPO"/bindings/python/dist/*.whl)" \
  --vectors "$REPO/testdata/vectors"
