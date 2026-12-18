#!/usr/bin/env bash
# Compile and execute the nonprivileged C HTTP MRS rule-provider regression test
# directly against target/engine/libmeow_core.a, target/engine/meow_core.h, and
# target/engine/link-flags.txt.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
ENGINE_DIR="$ROOT/target/engine"
LIB="$ENGINE_DIR/libmeow_core.a"
HDR="$ENGINE_DIR/meow_core.h"
FLAGS_FILE="$ENGINE_DIR/link-flags.txt"
BIN="$ENGINE_DIR/engine_mrs_test"

if [[ ! -f "$LIB" || ! -f "$HDR" || ! -f "$FLAGS_FILE" ]]; then
    echo "error: engine artifacts missing under $ENGINE_DIR; run ./scripts/build-engine.sh first" >&2
    exit 1
fi

unset IPHONEOS_DEPLOYMENT_TARGET TVOS_DEPLOYMENT_TARGET
unset CPATH LIBRARY_PATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH

# shellcheck disable=SC2207
LINK_FLAGS=($(cat "$FLAGS_FILE"))

echo "==> Compiling engine MRS rule-provider test against $LIB"
xcrun clang \
    -std=c11 \
    -Wall -Wextra -Werror \
    -I "$ENGINE_DIR" \
    "$SCRIPT_DIR/mrs_test.c" \
    "$LIB" \
    "${LINK_FLAGS[@]}" \
    -lpthread \
    -o "$BIN"

echo "==> Running $BIN"
"$BIN"
