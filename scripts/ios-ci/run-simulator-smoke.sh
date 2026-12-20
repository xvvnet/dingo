#!/usr/bin/env bash
set -euo pipefail

# Build and run the real-launch iOS Simulator XCTest smoke suite (`DingoSmoke` /
# `DingoSmokeTests`) using Xcode's native `xcodebuild` test runner.
#
# Usage:
#   scripts/ios-ci/run-simulator-smoke.sh [options]
#
# Options:
#   --build-only             Compile app + XCTest bundle via `build-for-testing`
#                            without booting or launching any simulator.
#   --skip-app-build         Skip invoking scripts/build-ios.sh (expects staged
#                            iphonesimulator artifacts under --target-dir).
#   --target-dir <dir>       Override DINGO_IOS_TARGET_DIR (default: target/ios).
#   --derived-data <dir>     Override xcodebuild -derivedDataPath.
#   --destination <dest>     Override xcodebuild -destination.
#   --result-bundle <path>   Optional xcodebuild -resultBundlePath output.
#   --min-ios <ver>          Minimum iOS Simulator runtime version (default: 17.0).
#   -h, --help               Show this help.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

export PATH="${HOME:-}/.cargo/bin:${HOME:-}/.local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/run/current-system/sw/bin:$PATH"

unset CPATH LIBRARY_PATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH \
      DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH \
      NIX_LDFLAGS NIX_CFLAGS_COMPILE \
      MACOSX_DEPLOYMENT_TARGET TVOS_DEPLOYMENT_TARGET SDKROOT

BUILD_ONLY=0
SKIP_APP_BUILD=0
TARGET_DIR="${DINGO_IOS_TARGET_DIR:-$REPO_ROOT/target/ios}"
DERIVED_DATA_DIR=""
DESTINATION=""
RESULT_BUNDLE=""
MIN_IOS="${IPHONEOS_DEPLOYMENT_TARGET:-17.0}"
IOS_BUILD="${IOS_BUILD:-1}"

usage() {
    cat <<'EOF'
Usage: scripts/ios-ci/run-simulator-smoke.sh [options]

Builds the iOS Simulator app (Debug, arm64, iphonesimulator) and runs the
hosted XCTest smoke suite (`DingoSmoke` / `DingoSmokeTests`) via `xcodebuild`.

Options:
  --build-only             Run `xcodebuild build-for-testing` only (no simulator boot/run)
  --skip-app-build         Reuse pre-staged artifacts in --target-dir instead of running scripts/build-ios.sh
  --target-dir <dir>       Override DINGO_IOS_TARGET_DIR (default: target/ios)
  --derived-data <dir>     Override xcodebuild -derivedDataPath
  --destination <dest>     Override xcodebuild -destination
  --result-bundle <path>   Write .xcresult bundle to this path
  --min-ios <ver>          Minimum iOS runtime for simulator selection (default: 17.0)
  -h, --help               Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --build-only)     BUILD_ONLY=1; shift ;;
        --skip-app-build) SKIP_APP_BUILD=1; shift ;;
        --target-dir)     TARGET_DIR="$2"; shift 2 ;;
        --derived-data)   DERIVED_DATA_DIR="$2"; shift 2 ;;
        --destination)    DESTINATION="$2"; shift 2 ;;
        --result-bundle)  RESULT_BUNDLE="$2"; shift 2 ;;
        --min-ios)        MIN_IOS="$2"; shift 2 ;;
        -h|--help)        usage; exit 0 ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "error: scripts/ios-ci/run-simulator-smoke.sh requires macOS (Darwin)" >&2
    exit 1
fi

HOST_ARCH="$(uname -m)"
if [[ "$HOST_ARCH" != "arm64" ]]; then
    echo "error: iOS Simulator smoke requires an arm64 macOS host/runner (got '$HOST_ARCH')" >&2
    exit 1
fi

if ! [[ "$IOS_BUILD" =~ ^[1-9][0-9]*$ ]]; then
    echo "error: IOS_BUILD must be a positive integer (got '$IOS_BUILD')" >&2
    exit 2
fi

if [[ -z "$DERIVED_DATA_DIR" ]]; then
    DERIVED_DATA_DIR="$TARGET_DIR/DerivedData-iphonesimulator"
fi

if [[ "$SKIP_APP_BUILD" -eq 0 && "$TARGET_DIR" != "$REPO_ROOT/target/ios" ]]; then
    echo "error: --target-dir outside target/ios requires --skip-app-build (scripts/build-ios.sh writes to target/ios)" >&2
    exit 2
fi

# Verify static architecture boundaries before touching any build or test target.
python3 "$REPO_ROOT/scripts/ios-ci/verify-architecture.py" --repo-root "$REPO_ROOT"

DINGO_PRODUCT_VERSION="$(python3 - "$REPO_ROOT/nsh.json" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    ver = str(json.load(f).get("version", "")).strip()
if not ver:
    raise SystemExit("nsh.json missing non-empty 'version'")
print(ver)
PY
)"

if [[ "$SKIP_APP_BUILD" -eq 0 ]]; then
    echo "==> Building & verifying Debug iOS Simulator app (iphonesimulator, arm64)"
    IOS_SDK=iphonesimulator \
    IOS_CONFIGURATION=Debug \
    IOS_BUILD="$IOS_BUILD" \
    DINGO_IOS_EMBED_SERVER=false \
    IPHONEOS_DEPLOYMENT_TARGET="$MIN_IOS" \
    env -u DINGO_API_URL -u DINGO_CONFIG_KEY \
        "$REPO_ROOT/scripts/build-ios.sh" build
fi

ENGINE_OUT_DIR="$TARGET_DIR/engine/iphonesimulator"
python3 "$REPO_ROOT/scripts/ios-ci/verify-architecture.py" \
    --repo-root "$REPO_ROOT" \
    --engine-dir "$ENGINE_OUT_DIR" \
    --sdk iphonesimulator \
    --nsh-dir "$TARGET_DIR/nsh" \
    --product-version "$DINGO_PRODUCT_VERSION" \
    --build "$IOS_BUILD" \
    --runtime-lib "$TARGET_DIR/runtime/iphonesimulator/libdingo_ios_runtime.a" \
    --control-lib "$TARGET_DIR/control/iphonesimulator/libdingo_tunnel_control.a"

ENGINE_EXTRA_LDFLAGS=""
if [[ -f "$ENGINE_OUT_DIR/link-flags.txt" ]]; then
    ENGINE_EXTRA_LDFLAGS="$(tr '\n' ' ' < "$ENGINE_OUT_DIR/link-flags.txt" | sed 's/  */ /g; s/^ //; s/ $//')"
fi

if [[ -z "$DESTINATION" ]]; then
    if [[ "$BUILD_ONLY" -eq 1 ]]; then
        DESTINATION="generic/platform=iOS Simulator"
    else
        DESTINATION="$(python3 "$SCRIPT_DIR/select-simulator.py" --min-ios "$MIN_IOS" --destination)"
    fi
fi

XCODEPROJ="$REPO_ROOT/platform/ios/Dingo.xcodeproj"
XCODE_ARGS=(
    -project "$XCODEPROJ"
    -scheme "DingoSmoke"
    -configuration "Debug"
    -sdk "iphonesimulator"
    -destination "$DESTINATION"
    -derivedDataPath "$DERIVED_DATA_DIR"
    "ARCHS=arm64"
    "ONLY_ACTIVE_ARCH=YES"
    "IPHONEOS_DEPLOYMENT_TARGET=$MIN_IOS"
    "CURRENT_PROJECT_VERSION=$IOS_BUILD"
    "DINGO_PRODUCT_VERSION=$DINGO_PRODUCT_VERSION"
    "DINGO_IOS_TARGET_DIR=$TARGET_DIR"
    "DINGO_APP_INFOPLIST_FILE=Config/App-Info.plist"
    "DINGO_TUNNEL_INFOPLIST_FILE=Config/TunnelExtension-Info.plist"
    "CODE_SIGNING_ALLOWED=YES"
    "CODE_SIGN_IDENTITY=-"
    "CODE_SIGN_STYLE=Automatic"
)
if [[ -n "$ENGINE_EXTRA_LDFLAGS" ]]; then
    XCODE_ARGS+=("DINGO_ENGINE_EXTRA_LDFLAGS=$ENGINE_EXTRA_LDFLAGS")
fi
if [[ -n "$RESULT_BUNDLE" ]]; then
    XCODE_ARGS+=(-resultBundlePath "$RESULT_BUNDLE")
fi

if [[ "$BUILD_ONLY" -eq 1 ]]; then
    echo "==> Building DingoSmokeTests for iphonesimulator ($DESTINATION)"
    xcodebuild "${XCODE_ARGS[@]}" build-for-testing
    echo "==> Build-for-testing succeeded: $DERIVED_DATA_DIR"
else
    echo "==> Running DingoSmokeTests on $DESTINATION"
    xcodebuild "${XCODE_ARGS[@]}" \
        -parallel-testing-enabled NO \
        -only-testing:DingoSmokeTests \
        test
    echo "==> iOS Simulator XCTest smoke suite PASSED ($DESTINATION)"
fi
