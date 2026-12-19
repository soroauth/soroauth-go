#!/usr/bin/env bash
# C: build the library, then compile and run a program that sees only the
# header and the shared object, as a C consumer does.
set -euo pipefail

sh "$REPO/bindings/c/build.sh" "$SCRATCH/out"

vector="$REPO/testdata/vectors/v2_single_testnet.json"
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$vector" "$1"; }

cat >"$SCRATCH/consumer.c" <<'EOF'
#include <stdio.h>
#include <string.h>
#include "libsoroauth.h"

int main(int argc, char **argv) {
  if (argc != 3) return 2;
  char *got = SoroauthPayload(argv[1]);
  int ok = got != NULL && strstr(got, argv[2]) != NULL;
  if (!ok) fprintf(stderr, "payload mismatch: %s\n", got ? got : "(null)");
  SoroauthFree(got);
  return ok ? 0 : 1;
}
EOF

cc -Wall -Werror -I"$SCRATCH/out" "$SCRATCH/consumer.c" -L"$SCRATCH/out" -lsoroauth -o "$SCRATCH/consumer"
LD_LIBRARY_PATH="$SCRATCH/out" "$SCRATCH/consumer" "$(field preimage_xdr)" "$(field payload_hex)"
echo "c: payload matches the golden vector"
