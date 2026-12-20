#!/usr/bin/env bash
set -euo pipefail

# Build or archive Dingo iOS App (net.xvv.dingo.ios) + Packet Tunnel Extension
# (net.xvv.dingo.ios.tunnel) with real NSH TSX bundle, Rust dingo-native
# runtime, Rust dingo-tunnel-control staticlib, and Rust meow-ios-ffi engine.
#
# Usage:
#   scripts/build-ios.sh [build|archive]
#
# Environment variables:
#   IOS_SDK                    iphoneos | iphonesimulator (default: iphonesimulator for build, iphoneos for archive)
#   IOS_BUILD                  Positive integer CFBundleVersion (default: 1)
#   IOS_CONFIGURATION          Debug | Release (default: Release)
#   IOS_ARCHIVE_PATH           Destination .xcarchive path (default: target/ios/Dingo.xcarchive)
#   DINGO_IOS_EMBED_SERVER     true | false (default: false; never embeds production defaults unless true)
#   DINGO_API_URL              Embedded server HTTPS origin (used ONLY when DINGO_IOS_EMBED_SERVER=true)
#   DINGO_CONFIG_KEY           Embedded Ed25519 public key (used ONLY when DINGO_IOS_EMBED_SERVER=true)
#   IOS_TEAM_ID                Apple Developer Team ID (optional for unsigned/simulator builds)
#   IOS_APP_PROFILE            Provisioning profile Name, UUID, or .mobileprovision path for net.xvv.dingo.ios
#   IOS_TUNNEL_PROFILE         Provisioning profile Name, UUID, or .mobileprovision path for net.xvv.dingo.ios.tunnel
#   IOS_CODE_SIGN_IDENTITY     Optional codesign identity (SHA-1 or "Apple Distribution"; default "Apple Distribution" when profiles are given)
#   IOS_KEYCHAIN               Optional keychain path for signing
#   CARGO_TARGET_DIR           Optional Cargo target dir (default: target/ios/cargo)
#   DINGO_SKIP_ENGINE_BUILD    1 to reuse prebuilt target/ios/engine/<sdk>/libmeow_core.a
#   DINGO_SKIP_NSH_BUILD       1 to reuse prebuilt target/ios/nsh/bundle.nshc
#   DINGO_SKIP_RUST_BUILD      1 to reuse prebuilt runtime & control staticlibs
#   DINGO_REGENERATE_XCODEPROJ 1 to regenerate platform/ios/Dingo.xcodeproj with xcodegen if available

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

export PATH="${HOME:-}/.cargo/bin:${HOME:-}/.local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/run/current-system/sw/bin:$PATH"

# Scrub non-Apple linker/include search paths (e.g. Nix/Homebrew) before cargo/clang/xcodebuild.
unset CPATH LIBRARY_PATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH \
      DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH \
      NIX_LDFLAGS NIX_CFLAGS_COMPILE \
      MACOSX_DEPLOYMENT_TARGET TVOS_DEPLOYMENT_TARGET

export CC="/usr/bin/clang"
export CXX="/usr/bin/clang++"
export CARGO_TARGET_AARCH64_APPLE_IOS_LINKER="/usr/bin/clang"
export CARGO_TARGET_AARCH64_APPLE_IOS_SIM_LINKER="/usr/bin/clang"
export CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER="/usr/bin/clang"
export IPHONEOS_DEPLOYMENT_TARGET="17.0"

usage() {
    cat <<'EOF'
Usage: scripts/build-ios.sh [build|archive]

Builds or archives the Dingo iOS app (`net.xvv.dingo.ios`) and its embedded
Packet Tunnel Extension (`net.xvv.dingo.ios.tunnel`).

Commands:
  build      Build for IOS_SDK (default: iphonesimulator)
  archive    Archive to IOS_ARCHIVE_PATH (default: target/ios/Dingo.xcarchive, IOS_SDK=iphoneos)

Key environment variables:
  IOS_SDK=iphoneos|iphonesimulator
  IOS_BUILD=<positive integer CFBundleVersion>
  DINGO_IOS_EMBED_SERVER=true|false
  DINGO_API_URL=<https://...>       (only when DINGO_IOS_EMBED_SERVER=true)
  DINGO_CONFIG_KEY=<base64 key>     (only when DINGO_IOS_EMBED_SERVER=true)
  IOS_TEAM_ID=<10-char Team ID>
  IOS_APP_PROFILE=<name|UUID|.mobileprovision>
  IOS_TUNNEL_PROFILE=<name|UUID|.mobileprovision>
  IOS_CODE_SIGN_IDENTITY=<SHA-1|name>
  IOS_ARCHIVE_PATH=<path/to/Dingo.xcarchive>
EOF
}

ACTION="build"
if [[ $# -gt 0 ]]; then
    case "$1" in
        build|archive)
            ACTION="$1"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown command '$1' (expected build or archive)" >&2
            usage >&2
            exit 2
            ;;
    esac
fi

if [[ $# -gt 0 ]]; then
    echo "error: unexpected extra arguments: $*" >&2
    usage >&2
    exit 2
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "error: scripts/build-ios.sh must be run on macOS" >&2
    exit 1
fi

DEFAULT_SDK="iphonesimulator"
if [[ "$ACTION" == "archive" ]]; then
    DEFAULT_SDK="iphoneos"
fi

IOS_SDK="${IOS_SDK:-$DEFAULT_SDK}"
IOS_BUILD="${IOS_BUILD:-1}"
IOS_CONFIGURATION="${IOS_CONFIGURATION:-Release}"
IOS_ARCHIVE_PATH="${IOS_ARCHIVE_PATH:-$REPO_ROOT/target/ios/Dingo.xcarchive}"
DINGO_IOS_EMBED_SERVER="${DINGO_IOS_EMBED_SERVER:-false}"
DINGO_API_URL="${DINGO_API_URL:-}"
DINGO_CONFIG_KEY="${DINGO_CONFIG_KEY:-}"
IOS_TEAM_ID="${IOS_TEAM_ID:-}"
IOS_APP_PROFILE="${IOS_APP_PROFILE:-}"
IOS_TUNNEL_PROFILE="${IOS_TUNNEL_PROFILE:-}"
IOS_CODE_SIGN_IDENTITY="${IOS_CODE_SIGN_IDENTITY:-}"
IOS_KEYCHAIN="${IOS_KEYCHAIN:-}"
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target/ios/cargo}"
DINGO_SKIP_ENGINE_BUILD="${DINGO_SKIP_ENGINE_BUILD:-0}"
DINGO_SKIP_NSH_BUILD="${DINGO_SKIP_NSH_BUILD:-0}"
DINGO_SKIP_RUST_BUILD="${DINGO_SKIP_RUST_BUILD:-0}"
DINGO_REGENERATE_XCODEPROJ="${DINGO_REGENERATE_XCODEPROJ:-0}"

case "$IOS_SDK" in
    iphoneos)
        RUST_TARGET="aarch64-apple-ios"
        XCODE_DESTINATION="generic/platform=iOS"
        ;;
    iphonesimulator)
        RUST_TARGET="aarch64-apple-ios-sim"
        XCODE_DESTINATION="generic/platform=iOS Simulator"
        ;;
    *)
        echo "error: invalid IOS_SDK='$IOS_SDK' (expected iphoneos or iphonesimulator)" >&2
        exit 2
        ;;
esac

if ! [[ "$IOS_BUILD" =~ ^[1-9][0-9]*$ ]]; then
    echo "error: IOS_BUILD must be a positive integer (got '$IOS_BUILD')" >&2
    exit 2
fi

case "$DINGO_IOS_EMBED_SERVER" in
    true|false) ;;
    *)
        echo "error: DINGO_IOS_EMBED_SERVER must be 'true' or 'false' (got '$DINGO_IOS_EMBED_SERVER')" >&2
        exit 2
        ;;
esac

if [[ "$DINGO_IOS_EMBED_SERVER" == "true" ]]; then
    if [[ -z "$DINGO_API_URL" || -z "$DINGO_CONFIG_KEY" ]]; then
        echo "error: DINGO_IOS_EMBED_SERVER=true requires both DINGO_API_URL and DINGO_CONFIG_KEY" >&2
        exit 2
    fi
else
    # Never let ambient desktop server defaults leak into iOS builds when embed is disabled.
    DINGO_API_URL=""
    DINGO_CONFIG_KEY=""
fi

# Read canonical product version solely from nsh.json.
DINGO_PRODUCT_VERSION="$(python3 - "$REPO_ROOT/nsh.json" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
ver = str(data.get("version", "")).strip()
if not ver:
    raise SystemExit("nsh.json missing non-empty 'version'")
print(ver)
PY
)"

APPLE_VERSION="$(python3 "$REPO_ROOT/scripts/ios-ci/ios_config.py")"
IOS_TARGET_ROOT="$REPO_ROOT/target/ios"
GENERATED_DIR="$IOS_TARGET_ROOT/generated"
NSH_OUT_DIR="$IOS_TARGET_ROOT/nsh"
RUNTIME_OUT_DIR="$IOS_TARGET_ROOT/runtime/$IOS_SDK"
CONTROL_OUT_DIR="$IOS_TARGET_ROOT/control/$IOS_SDK"
ENGINE_OUT_DIR="$IOS_TARGET_ROOT/engine/$IOS_SDK"
NOTICES_OUT_DIR="$IOS_TARGET_ROOT/notices/$IOS_SDK"
DERIVED_DATA_DIR="$IOS_TARGET_ROOT/DerivedData-$IOS_SDK"

mkdir -p "$GENERATED_DIR" "$NSH_OUT_DIR" "$RUNTIME_OUT_DIR" "$CONTROL_OUT_DIR" "$ENGINE_OUT_DIR" "$NOTICES_OUT_DIR"

echo "==> Dingo iOS $ACTION (sdk=$IOS_SDK, target=$RUST_TARGET, product=$DINGO_PRODUCT_VERSION, appleVersion=$APPLE_VERSION, build=$IOS_BUILD, embedServer=$DINGO_IOS_EMBED_SERVER)"

# Helper: resolve a profile argument that may be a .mobileprovision file path OR a profile Name/UUID.
# If a .mobileprovision path is given, extract its Name (for PROVISIONING_PROFILE_SPECIFIER) and
# install it into ~/Library/MobileDevice/Provisioning Profiles/<UUID>.mobileprovision if not already there.
resolve_profile_specifier() {
    local arg="$1"
    if [[ -z "$arg" ]]; then
        echo ""
        return 0
    fi
    if [[ -f "$arg" ]]; then
        python3 - "$arg" <<'PY'
import os, plistlib, shutil, subprocess, sys
path = sys.argv[1]
raw = subprocess.check_output(["security", "cms", "-D", "-i", path])
data = plistlib.loads(raw)
uuid = data["UUID"]
name = data["Name"]
dest_dirs = [
    os.path.expanduser("~/Library/MobileDevice/Provisioning Profiles"),
    os.path.expanduser("~/Library/Developer/Xcode/UserData/Provisioning Profiles"),
]
for dest_dir in dest_dirs:
    os.makedirs(dest_dir, exist_ok=True)
    dest = os.path.join(dest_dir, f"{uuid}.mobileprovision")
    if os.path.abspath(path) != os.path.abspath(dest):
        shutil.copyfile(path, dest)
print(name)
PY
    else
        echo "$arg"
    fi
}

APP_PROFILE_SPEC="$(resolve_profile_specifier "$IOS_APP_PROFILE")"
TUNNEL_PROFILE_SPEC="$(resolve_profile_specifier "$IOS_TUNNEL_PROFILE")"

# Step 1: Ensure Xcode project exists (regenerate only when missing or explicitly requested).
XCODEPROJ="$REPO_ROOT/platform/ios/Dingo.xcodeproj"
if [[ ! -d "$XCODEPROJ" || "$DINGO_REGENERATE_XCODEPROJ" == "1" ]]; then
    if command -v xcodegen >/dev/null 2>&1; then
        echo "==> Generating $XCODEPROJ via xcodegen"
        (cd "$REPO_ROOT/platform/ios" && xcodegen generate --spec project.yml)
    elif [[ ! -d "$XCODEPROJ" ]]; then
        echo "error: $XCODEPROJ does not exist and xcodegen is not installed" >&2
        exit 1
    fi
fi

# Step 2: Build NSH TSX release bundle in an isolated temp workspace copy
# (avoids contending with any root `.nsh/` build or mutating desktop files).
if [[ "$DINGO_SKIP_NSH_BUILD" != "1" ]]; then
    echo "==> Building NSH TSX release bundle (isolated copy)"
    NSH_STAGE="$(mktemp -d -t dingo-ios-nsh)"
    cleanup_nsh_stage() {
        if [[ -n "${NSH_STAGE:-}" && -d "$NSH_STAGE" ]]; then
            rm -rf "$NSH_STAGE"
        fi
    }
    trap cleanup_nsh_stage EXIT

    # Copy only files needed for `nsh build --release` (TSX, locales, assets, nsh.json, tsconfig, ext/dingo-native, crates).
    python3 - "$REPO_ROOT" "$NSH_STAGE" <<'PY'
import os, shutil, sys

src_root, dst_root = sys.argv[1], sys.argv[2]

copy_files = [
    "Mobile.tsx",
    "nsh.json",
    "nsh.lock",
    "tsconfig.json",
    "package.json",
]
copy_dirs = [
    "src",
    "locales",
    "assets",
]
# Include ext/dingo-native and crates (excluding any target/ build dirs) so nsh describes dingo-native cleanly.
rust_dirs = [
    "ext/dingo-native",
    "crates",
]
# Also copy platform/macos/DingoHost.{h,m} & platform/macos/DingoIPC.h & platform/apple because
# `nsh build` runs the host describe binary on macOS which invokes ext/dingo-native/build.rs!
extra_dirs = [
    "platform/apple",
    "platform/macos",
]

for rel in copy_files:
    s = os.path.join(src_root, rel)
    if os.path.isfile(s):
        d = os.path.join(dst_root, rel)
        os.makedirs(os.path.dirname(d), exist_ok=True)
        shutil.copy2(s, d)

def ignore_heavy(dirname, names):
    return [n for n in names if n in ("target", ".git", ".nsh", "node_modules", "DerivedData")]

for rel in copy_dirs + rust_dirs + extra_dirs:
    s = os.path.join(src_root, rel)
    if os.path.isdir(s):
        d = os.path.join(dst_root, rel)
        shutil.copytree(s, d, ignore=ignore_heavy, dirs_exist_ok=True)
PY

    # Point CARGO_TARGET_DIR inside isolated stage or shared iOS cargo dir so host describe doesn't touch root target/.
    # Build release bytecode bundle (no updater config, iOS app id & URL scheme written to app.json).
    (
        cd "$NSH_STAGE"
        env -u DINGO_API_URL -u DINGO_CONFIG_KEY \
            CARGO_TARGET_DIR="$CARGO_TARGET_DIR" \
            nsh build Mobile.tsx --release --out "$NSH_STAGE/out"
    )

    rm -rf "$NSH_OUT_DIR"
    mkdir -p "$NSH_OUT_DIR"
    cp "$NSH_STAGE/out/bundle.nshc" "$NSH_OUT_DIR/bundle.nshc"
    if [[ -f "$NSH_STAGE/out/capabilities.json" ]]; then
        cp "$NSH_STAGE/out/capabilities.json" "$NSH_OUT_DIR/capabilities.json"
    fi
    if [[ -d "$NSH_STAGE/out/assets" ]]; then
        cp -R "$NSH_STAGE/out/assets" "$NSH_OUT_DIR/assets"
        # Ensure desktop updater manifest never leaks into iOS bundle resources.
        rm -f "$NSH_OUT_DIR/assets/nsh-updater.json"
    fi

    # Write canonical iOS app.json (app id net.xvv.dingo.ios, scheme dingo, no desktop window/updater metadata).
    python3 - "$NSH_OUT_DIR/app.json" "$REPO_ROOT/platform/ios/Config/App-Info.plist" <<'PY'
import json, plistlib, sys
with open(sys.argv[2], "rb") as plist:
    info = plistlib.load(plist)
app_json = {
    "id": info["DingoAppBundleIdentifier"],
    "name": info["CFBundleDisplayName"],
    "schemes": [scheme for item in info["CFBundleURLTypes"] for scheme in item["CFBundleURLSchemes"]],
}
with open(sys.argv[1], "w", encoding="utf-8") as f:
    json.dump(app_json, f, indent=2)
    f.write("\n")
PY

    if [[ ! -f "$NSH_OUT_DIR/bundle.nshc" ]]; then
        echo "error: nsh build did not produce $NSH_OUT_DIR/bundle.nshc" >&2
        exit 1
    fi
    rm -rf "$NSH_STAGE"
    trap - EXIT
else
    echo "==> Skipping NSH TSX build (DINGO_SKIP_NSH_BUILD=1); verifying $NSH_OUT_DIR/bundle.nshc"
    if [[ ! -f "$NSH_OUT_DIR/bundle.nshc" ]]; then
        echo "error: DINGO_SKIP_NSH_BUILD=1 set, but $NSH_OUT_DIR/bundle.nshc does not exist" >&2
        exit 1
    fi
fi

# Step 3: Build iOS Rust staticlibs (App Runtime + Tunnel Control).
if [[ "$DINGO_SKIP_RUST_BUILD" != "1" ]]; then
    RUNTIME_STAGE_DIR="$IOS_TARGET_ROOT/runtime-stage"
    echo "==> Staging iOS-only patched nsh-platform-apple runtime ($RUST_TARGET)"
    RUNTIME_MANIFEST="$(
        python3 "$REPO_ROOT/platform/ios/Patches/stage-ios-runtime.py" \
            --repo-root "$REPO_ROOT" \
            --stage-dir "$RUNTIME_STAGE_DIR" \
            --target "$RUST_TARGET"
    )"

    echo "==> Building iOS NSH + dingo-native Rust runtime ($RUST_TARGET)"
    # Never leak ambient DINGO_API_URL/DINGO_CONFIG_KEY into Rust compile-time env on iOS;
    # embedded server config on iOS is read exclusively from Info.plist when gated by DINGO_IOS_EMBED_SERVER=true.
    env -u DINGO_API_URL -u DINGO_CONFIG_KEY \
        CARGO_TARGET_DIR="$CARGO_TARGET_DIR" \
        IPHONEOS_DEPLOYMENT_TARGET="17.0" \
        cargo build --release --locked \
            --manifest-path "$RUNTIME_MANIFEST" \
            --target "$RUST_TARGET"

    RUNTIME_LIB="$CARGO_TARGET_DIR/$RUST_TARGET/release/libdingo_ios_runtime.a"
    if [[ ! -f "$RUNTIME_LIB" ]]; then
        echo "error: expected runtime staticlib at $RUNTIME_LIB" >&2
        exit 1
    fi
    python3 - "$RUNTIME_LIB" <<'PY'
import sys
from pathlib import Path

data = Path(sys.argv[1]).read_bytes()
forbidden = (
    b"AppleICUDateFormatStrings",
    b"standardUserDefaults",
    b"NSUserDefaults",
    b"CFPreferences",
)
hits = [tok.decode("ascii") for tok in forbidden if tok in data]
if hits:
    raise SystemExit(f"error: iOS runtime staticlib unexpectedly references forbidden UserDefaults APIs: {hits}")
PY
    cp "$RUNTIME_LIB" "$RUNTIME_OUT_DIR/libdingo_ios_runtime.a"

    if [[ -f "$REPO_ROOT/crates/dingo-tunnel-control/Cargo.toml" ]]; then
        echo "==> Building iOS Rust tunnel control staticlib ($RUST_TARGET)"
        env -u DINGO_API_URL -u DINGO_CONFIG_KEY \
            CARGO_TARGET_DIR="$CARGO_TARGET_DIR" \
            IPHONEOS_DEPLOYMENT_TARGET="17.0" \
            cargo build --release --locked \
                --manifest-path "$REPO_ROOT/crates/dingo-tunnel-control/Cargo.toml" \
                --target "$RUST_TARGET"

        CONTROL_LIB="$CARGO_TARGET_DIR/$RUST_TARGET/release/libdingo_tunnel_control.a"
        if [[ ! -f "$CONTROL_LIB" ]]; then
            echo "error: expected tunnel control staticlib at $CONTROL_LIB" >&2
            exit 1
        fi
        cp "$CONTROL_LIB" "$CONTROL_OUT_DIR/libdingo_tunnel_control.a"
    else
        echo "error: crates/dingo-tunnel-control/Cargo.toml not found" >&2
        exit 1
    fi
else
    echo "==> Skipping Rust staticlib builds (DINGO_SKIP_RUST_BUILD=1)"
fi

bash "$REPO_ROOT/platform/ios/build-nativeshell.sh" "$IOS_SDK" "$RUNTIME_OUT_DIR"

# Step 4: Build or verify iOS Packet Tunnel engine staticlib (`libmeow_core.a`).
if [[ "$DINGO_SKIP_ENGINE_BUILD" != "1" ]]; then
    if [[ -x "$REPO_ROOT/scripts/build-ios-engine.sh" ]]; then
        echo "==> Building iOS engine staticlib ($IOS_SDK) via scripts/build-ios-engine.sh"
        IOS_SDK="$IOS_SDK" \
        CARGO_TARGET_DIR="$CARGO_TARGET_DIR/engine" \
            "$REPO_ROOT/scripts/build-ios-engine.sh" --sdk "$IOS_SDK"
    else
        echo "error: scripts/build-ios-engine.sh not found or not executable" >&2
        exit 1
    fi
else
    echo "==> Skipping iOS engine build (DINGO_SKIP_ENGINE_BUILD=1); verifying $ENGINE_OUT_DIR/libmeow_core.a"
fi

if [[ ! -f "$ENGINE_OUT_DIR/libmeow_core.a" || ! -f "$ENGINE_OUT_DIR/meow_core.h" ]]; then
    echo "error: missing iOS engine artifacts in $ENGINE_OUT_DIR (expected libmeow_core.a and meow_core.h)" >&2
    exit 1
fi

# Read optional extra link flags published by scripts/build-ios-engine.sh (`link-flags.txt`).
ENGINE_EXTRA_LDFLAGS=""
if [[ -f "$ENGINE_OUT_DIR/link-flags.txt" ]]; then
    ENGINE_EXTRA_LDFLAGS="$(tr '\n' ' ' < "$ENGINE_OUT_DIR/link-flags.txt" | sed 's/  */ /g; s/^ //; s/ $//')"
fi

# Step 4b: Generate required third-party Rust & engine notices for Dingo.app root.
echo "==> Generating iOS third-party and engine notices ($IOS_SDK / $RUST_TARGET)"
TMP_CLIENT_NOTICES="$NOTICES_OUT_DIR/ThirdPartyNotices.txt.tmp.$$"
python3 "$REPO_ROOT/scripts/notices.py" ios-client --target "$RUST_TARGET" > "$TMP_CLIENT_NOTICES" || {
    rm -f "$TMP_CLIENT_NOTICES"
    echo "error: failed to generate ThirdPartyNotices.txt ($RUST_TARGET)" >&2
    exit 1
}
if [[ ! -s "$TMP_CLIENT_NOTICES" ]]; then
    rm -f "$TMP_CLIENT_NOTICES"
    echo "error: generated ThirdPartyNotices.txt is empty ($RUST_TARGET)" >&2
    exit 1
fi
mv "$TMP_CLIENT_NOTICES" "$NOTICES_OUT_DIR/ThirdPartyNotices.txt"

ENGINE_CRATE_DIR="$IOS_TARGET_ROOT/engine/src/meow-ios/core/rust/meow-ios-ffi"
if [[ -s "$ENGINE_OUT_DIR/notices.txt" ]]; then
    cp "$ENGINE_OUT_DIR/notices.txt" "$NOTICES_OUT_DIR/EngineNotices.txt"
elif [[ -f "$ENGINE_CRATE_DIR/Cargo.toml" ]]; then
    TMP_ENGINE_NOTICES="$ENGINE_OUT_DIR/notices.txt.tmp.$$"
    python3 "$REPO_ROOT/scripts/notices.py" ios-engine \
        --target "$RUST_TARGET" \
        --engine-dir "$ENGINE_CRATE_DIR" > "$TMP_ENGINE_NOTICES" || {
        rm -f "$TMP_ENGINE_NOTICES"
        echo "error: failed to generate EngineNotices.txt ($RUST_TARGET)" >&2
        exit 1
    }
    if [[ ! -s "$TMP_ENGINE_NOTICES" ]]; then
        rm -f "$TMP_ENGINE_NOTICES"
        echo "error: generated EngineNotices.txt is empty ($RUST_TARGET)" >&2
        exit 1
    fi
    mv "$TMP_ENGINE_NOTICES" "$ENGINE_OUT_DIR/notices.txt"
    cp "$ENGINE_OUT_DIR/notices.txt" "$NOTICES_OUT_DIR/EngineNotices.txt"
else
    echo "error: missing generated iOS engine notices at $ENGINE_OUT_DIR/notices.txt and engine source checkout is absent; rebuild with scripts/build-ios-engine.sh --sdk $IOS_SDK" >&2
    exit 1
fi

# Step 5: Generate build-time Info.plists (when DINGO_IOS_EMBED_SERVER=true) and Overrides.xcconfig.
APP_INFOPLIST_SETTING="Config/App-Info.plist"
TUNNEL_INFOPLIST_SETTING="Config/TunnelExtension-Info.plist"

if [[ "$DINGO_IOS_EMBED_SERVER" == "true" ]]; then
    GEN_APP_PLIST="$GENERATED_DIR/App-Info.embedded.plist"
    GEN_TUNNEL_PLIST="$GENERATED_DIR/TunnelExtension-Info.embedded.plist"
    python3 - \
        "$REPO_ROOT/platform/ios/Config/App-Info.plist" "$GEN_APP_PLIST" \
        "$REPO_ROOT/platform/ios/Config/TunnelExtension-Info.plist" "$GEN_TUNNEL_PLIST" \
        "$DINGO_API_URL" "$DINGO_CONFIG_KEY" <<'PY'
import plistlib, sys
app_src, app_dst, ext_src, ext_dst, url, key = sys.argv[1:7]
for src, dst in ((app_src, app_dst), (ext_src, ext_dst)):
    with open(src, "rb") as f:
        data = plistlib.load(f)
    data["DingoServerURL"] = url
    data["DingoServerKey"] = key
    with open(dst, "wb") as f:
        plistlib.dump(data, f, fmt=plistlib.FMT_XML, sort_keys=True)
PY
    APP_INFOPLIST_SETTING="$GEN_APP_PLIST"
    TUNNEL_INFOPLIST_SETTING="$GEN_TUNNEL_PLIST"
else
    rm -f "$GENERATED_DIR/App-Info.embedded.plist" "$GENERATED_DIR/TunnelExtension-Info.embedded.plist"
fi

OVERRIDES_XCCONFIG="$GENERATED_DIR/Overrides.xcconfig"
{
    echo "// Auto-generated by scripts/build-ios.sh — do not commit."
    echo "CURRENT_PROJECT_VERSION = $IOS_BUILD"
    echo "DINGO_PRODUCT_VERSION = $DINGO_PRODUCT_VERSION"
    echo "DINGO_APP_INFOPLIST_FILE = $APP_INFOPLIST_SETTING"
    echo "DINGO_TUNNEL_INFOPLIST_FILE = $TUNNEL_INFOPLIST_SETTING"
    if [[ -n "$ENGINE_EXTRA_LDFLAGS" ]]; then
        echo "DINGO_ENGINE_EXTRA_LDFLAGS = $ENGINE_EXTRA_LDFLAGS"
    fi
    if [[ -n "$IOS_TEAM_ID" ]]; then
        echo "DEVELOPMENT_TEAM = $IOS_TEAM_ID"
    fi
    if [[ -n "$APP_PROFILE_SPEC" && -n "$TUNNEL_PROFILE_SPEC" ]]; then
        SIGN_ID="${IOS_CODE_SIGN_IDENTITY:-Apple Distribution}"
        echo "CODE_SIGN_STYLE = Manual"
        echo "CODE_SIGN_IDENTITY = $SIGN_ID"
        echo "DINGO_APP_PROVISIONING_PROFILE_SPECIFIER = $APP_PROFILE_SPEC"
        echo "DINGO_TUNNEL_PROVISIONING_PROFILE_SPECIFIER = $TUNNEL_PROFILE_SPEC"
    elif [[ -n "$APP_PROFILE_SPEC" || -n "$TUNNEL_PROFILE_SPEC" ]]; then
        echo "error: IOS_APP_PROFILE and IOS_TUNNEL_PROFILE must be provided together" >&2
        exit 2
    fi
} > "$OVERRIDES_XCCONFIG"

# Step 6: Run xcodebuild (build or archive).
XCODE_ARGS=(
    -project "$XCODEPROJ"
    -scheme "Dingo"
    -configuration "$IOS_CONFIGURATION"
    -sdk "$IOS_SDK"
    -destination "$XCODE_DESTINATION"
    -derivedDataPath "$DERIVED_DATA_DIR"
    "ARCHS=arm64"
    "CURRENT_PROJECT_VERSION=$IOS_BUILD"
    "DINGO_PRODUCT_VERSION=$DINGO_PRODUCT_VERSION"
    "DINGO_APP_INFOPLIST_FILE=$APP_INFOPLIST_SETTING"
    "DINGO_TUNNEL_INFOPLIST_FILE=$TUNNEL_INFOPLIST_SETTING"
)
if [[ -n "$ENGINE_EXTRA_LDFLAGS" ]]; then
    XCODE_ARGS+=("DINGO_ENGINE_EXTRA_LDFLAGS=$ENGINE_EXTRA_LDFLAGS")
fi

if [[ -n "$APP_PROFILE_SPEC" && -n "$TUNNEL_PROFILE_SPEC" ]]; then
    SIGN_ID="${IOS_CODE_SIGN_IDENTITY:-Apple Distribution}"
    XCODE_ARGS+=(
        "CODE_SIGN_STYLE=Manual"
        "CODE_SIGN_IDENTITY=$SIGN_ID"
        "DINGO_APP_PROVISIONING_PROFILE_SPECIFIER=$APP_PROFILE_SPEC"
        "DINGO_TUNNEL_PROVISIONING_PROFILE_SPECIFIER=$TUNNEL_PROFILE_SPEC"
    )
    if [[ -n "$IOS_TEAM_ID" ]]; then
        XCODE_ARGS+=("DEVELOPMENT_TEAM=$IOS_TEAM_ID")
    fi
    if [[ -n "$IOS_KEYCHAIN" ]]; then
        XCODE_ARGS+=("OTHER_CODE_SIGN_FLAGS=--keychain $IOS_KEYCHAIN")
    fi
elif [[ "$IOS_SDK" == "iphonesimulator" ]]; then
    # Simulator Keychain access needs an application identity even for local builds.
    XCODE_ARGS+=("CODE_SIGNING_ALLOWED=YES" "CODE_SIGN_IDENTITY=-" "CODE_SIGN_STYLE=Automatic")
else
    # Unsigned device CI builds do not require a developer account.
    XCODE_ARGS+=(
        "CODE_SIGNING_ALLOWED=NO"
        "CODE_SIGNING_REQUIRED=NO"
        "CODE_SIGN_IDENTITY="
        "EXPANDED_CODE_SIGN_IDENTITY="
    )
fi

if [[ "$ACTION" == "archive" ]]; then
    mkdir -p "$(dirname "$IOS_ARCHIVE_PATH")"
    rm -rf "$IOS_ARCHIVE_PATH"
    echo "==> Archiving to $IOS_ARCHIVE_PATH"
    xcodebuild "${XCODE_ARGS[@]}" archive -archivePath "$IOS_ARCHIVE_PATH"

    APP_BUNDLE="$IOS_ARCHIVE_PATH/Products/Applications/Dingo.app"
    EXT_BUNDLE="$APP_BUNDLE/PlugIns/DingoTunnel.appex"
else
    echo "==> Building ($IOS_SDK, $IOS_CONFIGURATION)"
    xcodebuild "${XCODE_ARGS[@]}" build

    PRODUCTS_DIR="$DERIVED_DATA_DIR/Build/Products/${IOS_CONFIGURATION}-${IOS_SDK}"
    APP_BUNDLE="$PRODUCTS_DIR/Dingo.app"
    EXT_BUNDLE="$APP_BUNDLE/PlugIns/DingoTunnel.appex"
fi

# Step 7: Post-build metadata & hygiene verification.
echo "==> Verifying built bundle metadata ($APP_BUNDLE)"
python3 - "$APP_BUNDLE" "$EXT_BUNDLE" "$DINGO_PRODUCT_VERSION" "$APPLE_VERSION" "$IOS_BUILD" "$DINGO_IOS_EMBED_SERVER" "$DINGO_API_URL" "$DINGO_CONFIG_KEY" <<'PY'
import os, plistlib, sys

app_bundle, ext_bundle, prod_ver, apple_ver, ios_build, embed_server, api_url, cfg_key = sys.argv[1:9]

def check_plist(bundle, expected_id, is_app):
    plist_path = os.path.join(bundle, "Info.plist")
    if not os.path.isfile(plist_path):
        raise SystemExit(f"Missing Info.plist: {plist_path}")
    with open(plist_path, "rb") as f:
        info = plistlib.load(f)

    assert info.get("CFBundleIdentifier") == expected_id, f"CFBundleIdentifier mismatch: {info.get('CFBundleIdentifier')} != {expected_id}"
    assert info.get("CFBundleShortVersionString") == apple_ver, f"CFBundleShortVersionString mismatch: {info.get('CFBundleShortVersionString')}"
    assert str(info.get("CFBundleVersion")) == str(ios_build), f"CFBundleVersion mismatch: {info.get('CFBundleVersion')} != {ios_build}"
    assert info.get("DingoProductVersion") == prod_ver, f"DingoProductVersion mismatch: {info.get('DingoProductVersion')} != {prod_ver}"

    if embed_server == "true":
        assert info.get("DingoServerURL") == api_url, "DingoServerURL missing or mismatch when DINGO_IOS_EMBED_SERVER=true"
        assert info.get("DingoServerKey") == cfg_key, "DingoServerKey missing or mismatch when DINGO_IOS_EMBED_SERVER=true"
    else:
        assert "DingoServerURL" not in info, "DingoServerURL must NOT be present when DINGO_IOS_EMBED_SERVER=false"
        assert "DingoServerKey" not in info, "DingoServerKey must NOT be present when DINGO_IOS_EMBED_SERVER=false"

    if is_app:
        schemes = [
            s
            for entry in info.get("CFBundleURLTypes", [])
            for s in entry.get("CFBundleURLSchemes", [])
        ]
        assert "dingo" in schemes, f"Missing URL scheme 'dingo' in {plist_path}"
        assert info.get("NSCameraUsageDescription"), "Missing NSCameraUsageDescription"
        nsh_bundle = os.path.join(bundle, "nsh", "bundle.nshc")
        assert os.path.isfile(nsh_bundle), f"Missing NSH bundle at {nsh_bundle}"
        nsh_app_json = os.path.join(bundle, "nsh", "app.json")
        assert os.path.isfile(nsh_app_json), f"Missing NSH app.json at {nsh_app_json}"
        assert not os.path.exists(os.path.join(bundle, "nsh", "bundle.js.map")), "Source map must not ship in iOS bundle"
        nsh_updater_cfg = os.path.join(bundle, "nsh", "assets", "nsh-updater.json")
        assert not os.path.exists(nsh_updater_cfg), "Desktop updater manifest leaked into iOS bundle!"
        assert os.path.isfile(os.path.join(bundle, "PrivacyInfo.xcprivacy")), "Missing App PrivacyInfo.xcprivacy"
        for notice, marker in (
            ("LICENSE", "Apache License"),
            ("ThirdPartyNotices.txt", "nsh-platform-ios"),
            ("EngineNotices.txt", "boring-sys"),
        ):
            np = os.path.join(bundle, notice)
            assert os.path.isfile(np) and os.path.getsize(np) > 0, f"Missing non-empty notice file: {notice}"
            with open(np, "r", encoding="utf-8", errors="replace") as nf:
                text = nf.read()
            assert marker in text, f"{notice} missing expected attribution marker {marker!r}"
            if notice == "EngineNotices.txt":
                assert "meow-ios" in text, "EngineNotices.txt missing meow-ios attribution"
    else:
        ext = info.get("NSExtension", {})
        assert ext.get("NSExtensionPointIdentifier") == "com.apple.networkextension.packet-tunnel"
        assert ext.get("NSExtensionPrincipalClass") == "DingoPacketTunnelProvider"
        assert os.path.isfile(os.path.join(bundle, "PrivacyInfo.xcprivacy")), "Missing TunnelExtension PrivacyInfo.xcprivacy"

check_plist(app_bundle, "net.xvv.dingo.ios", True)
check_plist(ext_bundle, "net.xvv.dingo.ios.tunnel", False)
print("Verified App + PacketTunnel Info.plist, NSH bundle, and embedded-server gating.")
PY

echo "==> Done: $APP_BUNDLE"
