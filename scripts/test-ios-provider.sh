#!/usr/bin/env bash
set -euo pipefail

# Compile and run iOS PacketTunnelProvider unit tests on host macOS against
# shared Apple tunnel code and the PRODUCTION Rust provider policy
# (dingo_provider_policy_* from crates/dingo-tunnel-control, linked from a
# `cargo build --locked` static library), plus strict -Werror Objective-C
# compile checks across both iphoneos and iphonesimulator SDKs.
#
# The test mocks dingo_tunnel_control_* and meow_* itself, so it links the
# policy-only staticlib crates/dingo-provider-policy-test-lib. That crate
# compiles the production provider_policy.rs / provider_policy_ffi.rs sources
# verbatim but exports no dingo_tunnel_control_* symbols (which would collide
# with the mocks).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

unset SDKROOT XCODE_XCCONFIG_FILE \
      IPHONEOS_DEPLOYMENT_TARGET TVOS_DEPLOYMENT_TARGET \
      LIBRARY_PATH CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH \
      DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH \
      NIX_LDFLAGS NIX_CFLAGS_COMPILE

REQUIRE_IOS_SDKS=0
HEADER_DIR="${DINGO_ENGINE_HEADER_DIR:-}"
POSITIONAL_HEADER_SET=0

usage() {
    cat <<'EOF'
Usage: scripts/test-ios-provider.sh [--require-ios-sdks] [engine-header-dir]

Options:
  --require-ios-sdks   Fail if either iphoneos or iphonesimulator SDK is
                       unavailable via xcrun (default: skip missing iOS SDKs).
  -h, --help           Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --require-ios-sdks) REQUIRE_IOS_SDKS=1; shift ;;
        -h|--help)          usage; exit 0 ;;
        -*)                 echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
        *)
            if [[ "$POSITIONAL_HEADER_SET" -eq 0 ]]; then
                HEADER_DIR="$1"
                POSITIONAL_HEADER_SET=1
                shift
            else
                echo "error: unexpected positional argument: $1" >&2
                usage >&2
                exit 2
            fi
            ;;
    esac
done

if [[ -z "$HEADER_DIR" ]]; then
    for candidate in \
        "$REPO_ROOT/target/ios/engine/iphoneos" \
        "$REPO_ROOT/target/ios/engine/iphonesimulator" \
        "$REPO_ROOT/target/engine"; do
        if [[ -f "$candidate/meow_core.h" ]]; then
            HEADER_DIR="$candidate"
            break
        fi
    done
fi

if [[ -z "$HEADER_DIR" || ! -f "$HEADER_DIR/meow_core.h" ]]; then
    echo "error: meow_core.h not found (checked '${HEADER_DIR:-target/ios/engine/{iphoneos,iphonesimulator}, target/engine}'); pass header dir as arg 1 or DINGO_ENGINE_HEADER_DIR" >&2
    exit 1
fi

TEST_SRC="$REPO_ROOT/platform/ios/TunnelExtension/Tests/DingoIOSProviderTests.m"
if [[ ! -f "$TEST_SRC" ]]; then
    echo "error: iOS provider test suite not found at $TEST_SRC" >&2
    exit 1
fi

MACOS_SDK_PATH="$(xcrun --sdk macosx --show-sdk-path)"
MACOS_CLANG="$(xcrun --sdk macosx --find clang)"
HOST_ARCH="$(uname -m)"

WORK_DIR="$(mktemp -d -t dingo-ios-provider-tests)"
trap 'rm -rf "$WORK_DIR"' EXIT

INCLUDE_ARGS=(
    -I"$HEADER_DIR"
    -I"$REPO_ROOT/platform/apple"
    -I"$REPO_ROOT/platform/apple/Tunnel"
    -I"$REPO_ROOT/platform/ios/Shared"
    -I"$REPO_ROOT/platform/ios/TunnelExtension"
)
if [[ -d "$REPO_ROOT/crates/dingo-tunnel-control/include" ]]; then
    INCLUDE_ARGS+=(-I"$REPO_ROOT/crates/dingo-tunnel-control/include")
fi

PROVIDER_SRCS=(
    "$REPO_ROOT/platform/apple/Tunnel/DingoPacketWriter.m"
    "$REPO_ROOT/platform/apple/Tunnel/DingoTunnelSettings.m"
    "$REPO_ROOT/platform/apple/Tunnel/DingoTunnelEngine.m"
    "$REPO_ROOT/platform/ios/TunnelExtension/DingoPacketTunnelProvider.m"
)

if ! command -v cargo >/dev/null 2>&1; then
    echo "error: cargo not found; required to build the Rust provider policy static library" >&2
    exit 1
fi

echo "[test-ios-provider] 1/3 Build production Rust provider policy (cargo build --locked)..."
CARGO_JSON="$WORK_DIR/cargo-build.json"
MACOSX_DEPLOYMENT_TARGET=14.0 \
    cargo build --locked -q \
    --manifest-path "$REPO_ROOT/crates/Cargo.toml" \
    -p dingo-provider-policy-test-lib --lib \
    --message-format=json-render-diagnostics >"$CARGO_JSON"
# Resolve the archive from Cargo so local and CI target caches can both be reused.
POLICY_LIB="$(python3 - "$CARGO_JSON" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    for line in stream:
        for path in json.loads(line).get("filenames", []):
            if path.endswith("/libdingo_provider_policy_test_lib.a"):
                print(path)
                sys.exit(0)
PY
)"
if [[ -z "$POLICY_LIB" || ! -f "$POLICY_LIB" ]]; then
    echo "error: libdingo_provider_policy_test_lib.a not produced by cargo build" >&2
    exit 1
fi

echo "[test-ios-provider] 2/3 Build and run DingoIOSProviderTests (macOS host, real Rust policy)..."
"$MACOS_CLANG" -arch "$HOST_ARCH" -isysroot "$MACOS_SDK_PATH" -mmacosx-version-min=14.0 \
    -fobjc-arc -fblocks -Wall -Wextra -Werror \
    "${INCLUDE_ARGS[@]}" \
    "${PROVIDER_SRCS[@]}" \
    "$TEST_SRC" \
    "$POLICY_LIB" \
    -framework Foundation -framework NetworkExtension -framework Network \
    -framework Security -framework CoreFoundation -framework SystemConfiguration -framework IOKit \
    -lresolv -liconv \
    -o "$WORK_DIR/DingoIOSProviderTests"
"$WORK_DIR/DingoIOSProviderTests"

echo "[test-ios-provider] 3/3 Strict -Werror compile check for iphoneos & iphonesimulator..."
for ios_sdk in iphoneos iphonesimulator; do
    IOS_SDK_PATH="$(xcrun --sdk "$ios_sdk" --show-sdk-path 2>/dev/null || true)"
    if [[ -z "$IOS_SDK_PATH" ]]; then
        if [[ "$REQUIRE_IOS_SDKS" -eq 1 ]]; then
            echo "error: required iOS SDK '$ios_sdk' is not available via xcrun" >&2
            exit 1
        fi
        echo "[test-ios-provider] skipping $ios_sdk compile check (SDK not installed)"
        continue
    fi
    IOS_CLANG="$(xcrun --sdk "$ios_sdk" --find clang)"
    if [[ "$ios_sdk" == "iphoneos" ]]; then
        IOS_TARGET="arm64-apple-ios17.0"
    else
        IOS_TARGET="arm64-apple-ios17.0-simulator"
    fi
    for ios_src in "${PROVIDER_SRCS[@]}"; do
        ios_base="$(basename "$ios_src" .m)"
        "$IOS_CLANG" -c \
            -target "$IOS_TARGET" \
            -isysroot "$IOS_SDK_PATH" \
            -fobjc-arc -fblocks \
            -Wall -Wextra -Werror \
            "${INCLUDE_ARGS[@]}" \
            "$ios_src" \
            -o "$WORK_DIR/ios-${ios_sdk}-${ios_base}.o"
    done
    echo "[test-ios-provider]   $ios_sdk ($IOS_TARGET): OK"
done

echo "[test-ios-provider] ALL CHECKS PASSED!"
