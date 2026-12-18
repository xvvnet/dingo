#!/usr/bin/env bash
set -euo pipefail

# Build Dingo's macOS NEPacketTunnelProvider System Extension (.systemextension)
# linked against target/engine/libmeow_core.a (meow-ios-ffi).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

read_nsh_json() {
    local key="$1"
    local fallback="$2"
    if [[ -f "$REPO_ROOT/nsh.json" ]]; then
        python3 - "$REPO_ROOT/nsh.json" "$key" "$fallback" <<'PY'
import json, sys
path, key, fallback = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    val = data.get(key)
    print(fallback if val is None or str(val) == "" else str(val))
except Exception:
    print(fallback)
PY
    else
        echo "$fallback"
    fi
}

BUNDLE_ID="${DINGO_BUNDLE_ID:-$(read_nsh_json id net.xvv.dingo)}"
EXT_BUNDLE_ID="${DINGO_EXT_BUNDLE_ID:-}"
TEAM_ID="${DINGO_TEAM_ID:-}"
APP_GROUP="${DINGO_APP_GROUP:-}"
NE_MACH_SERVICE_NAME="${DINGO_NE_MACH_SERVICE_NAME:-}"
APP_VERSION="${DINGO_APP_VERSION:-$(read_nsh_json version 1.0.0)}"
APP_BUILD="${DINGO_APP_BUILD:-$(read_nsh_json build 1)}"
ARCH="${DINGO_ARCH:-$(uname -m)}"
MIN_MACOS="${DINGO_MIN_MACOS:-14.0}"
ENGINE_DIR="${DINGO_ENGINE_DIR:-$REPO_ROOT/target/engine}"
OUTPUT_DIR="${DINGO_EXT_OUTPUT_DIR:-$REPO_ROOT/target/macos/extensions}"
SKIP_ENGINE_BUILD=0

usage() {
    cat <<'EOF'
Usage: scripts/build-macos-extension.sh [options]

Options:
  --bundle-id <id>          Main app bundle ID (default: from nsh.json or net.xvv.dingo)
  --ext-bundle-id <id>      Extension bundle ID (default: <bundle-id>.tunnel)
  --team-id <id>            Apple Team ID used to prefix default App Group / NEMachServiceName
  --app-group <group>       macOS App Group identifier (default: <team-id>.<bundle-id> when team-id set)
  --mach-service-name <nm>  NetworkExtension NEMachServiceName (default: <app-group>.DingoTunnel)
  --version <ver>           CFBundleShortVersionString (default: from nsh.json)
  --build <num>             CFBundleVersion (default: from nsh.json)
  --arch <arch>             Target arch: arm64 or x86_64 (default: current machine arch)
  --min-macos <ver>         Minimum macOS deployment target (default: 14.0)
  --engine-dir <dir>        Directory with libmeow_core.a, meow_core.h, link-flags.txt (default: target/engine)
  --output-dir <dir>        Directory to write <ext-bundle-id>.systemextension (default: target/macos/extensions)
  --skip-engine-build       Do not invoke scripts/build-engine.sh if engine lib is missing
  -h, --help                Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --bundle-id)         BUNDLE_ID="$2"; shift 2 ;;
        --ext-bundle-id)     EXT_BUNDLE_ID="$2"; shift 2 ;;
        --team-id)           TEAM_ID="$2"; shift 2 ;;
        --app-group)         APP_GROUP="$2"; shift 2 ;;
        --mach-service-name) NE_MACH_SERVICE_NAME="$2"; shift 2 ;;
        --version)           APP_VERSION="$2"; shift 2 ;;
        --build)             APP_BUILD="$2"; shift 2 ;;
        --arch)              ARCH="$2"; shift 2 ;;
        --min-macos)         MIN_MACOS="$2"; shift 2 ;;
        --engine-dir)        ENGINE_DIR="$2"; shift 2 ;;
        --output-dir)        OUTPUT_DIR="$2"; shift 2 ;;
        --skip-engine-build) SKIP_ENGINE_BUILD=1; shift ;;
        -h|--help)           usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ -z "$EXT_BUNDLE_ID" ]]; then
    EXT_BUNDLE_ID="${BUNDLE_ID}.tunnel"
fi

if [[ -z "$NE_MACH_SERVICE_NAME" ]]; then
    if [[ -n "$APP_GROUP" ]]; then
        NE_MACH_SERVICE_NAME="${APP_GROUP}.DingoTunnel"
    elif [[ -n "$TEAM_ID" ]]; then
        NE_MACH_SERVICE_NAME="${TEAM_ID}.${BUNDLE_ID}.DingoTunnel"
    else
        NE_MACH_SERVICE_NAME="${BUNDLE_ID}.DingoTunnel"
    fi
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "error: build-macos-extension.sh must be run on macOS" >&2
    exit 1
fi

python3 - "$EXT_BUNDLE_ID" "$NE_MACH_SERVICE_NAME" <<'PY'
import re, sys
ext_id, mach_name = sys.argv[1:3]
if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]*$", ext_id) or ".." in ext_id:
    raise SystemExit(f"error: invalid extension bundle identifier: {ext_id!r}")
if not mach_name or any(c.isspace() for c in mach_name):
    raise SystemExit(f"error: invalid NEMachServiceName: {mach_name!r}")
if "$(" in mach_name or "@" in mach_name:
    raise SystemExit(f"error: unresolved placeholder in NEMachServiceName: {mach_name!r}")
if len(mach_name.encode("utf-8")) > 128:
    raise SystemExit(f"error: NEMachServiceName exceeds 128-byte Mach limit ({len(mach_name.encode('utf-8'))} bytes): {mach_name}")
PY

# Scrub non-Apple linker/include search paths (e.g. Nix/Homebrew) before building.
unset IPHONEOS_DEPLOYMENT_TARGET TVOS_DEPLOYMENT_TARGET \
      LIBRARY_PATH CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH \
      DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH \
      NIX_LDFLAGS NIX_CFLAGS_COMPILE

ENGINE_LIB="$ENGINE_DIR/libmeow_core.a"
ENGINE_HEADER="$ENGINE_DIR/meow_core.h"
LINK_FLAGS_FILE="$ENGINE_DIR/link-flags.txt"

if [[ ! -f "$ENGINE_LIB" || ! -f "$ENGINE_HEADER" ]]; then
    if [[ "$SKIP_ENGINE_BUILD" -eq 0 && -x "$REPO_ROOT/scripts/build-engine.sh" ]]; then
        echo "[build-macos-extension] Engine artifacts missing; running scripts/build-engine.sh..." >&2
        # The packager reads the bundle path from stdout, including on a cold build.
        (cd "$REPO_ROOT" && "$REPO_ROOT/scripts/build-engine.sh") >&2
    fi
fi

if [[ ! -f "$ENGINE_LIB" ]]; then
    echo "error: missing engine static library: $ENGINE_LIB" >&2
    echo "hint: run scripts/build-engine.sh first or pass --engine-dir <dir>" >&2
    exit 1
fi
if [[ ! -f "$ENGINE_HEADER" ]]; then
    echo "error: missing engine header: $ENGINE_HEADER" >&2
    exit 1
fi

SDK_PATH="$(xcrun --sdk macosx --show-sdk-path)"
CLANG="$(xcrun --sdk macosx --find clang)"

EXTRA_LINK_FLAGS=()
if [[ -f "$LINK_FLAGS_FILE" ]]; then
    # Read whitespace-separated linker flags safely without glob expansion.
    set -f
    # shellcheck disable=SC2207
    EXTRA_LINK_FLAGS=( $(tr '\n\r\t' '   ' < "$LINK_FLAGS_FILE") )
    set +f
fi

EXT_SRC_DIR="$REPO_ROOT/platform/macos/TunnelExtension"
EXT_BUNDLE_NAME="${EXT_BUNDLE_ID}.systemextension"
EXT_BUNDLE="$OUTPUT_DIR/$EXT_BUNDLE_NAME"

# Validate existing destination path before doing work (refuse symlinks or arbitrary dirs).
validate_ext_destination() {
    python3 - "$1" <<'PY'
import os, plistlib, sys
dest = sys.argv[1]
if os.path.islink(dest):
    raise SystemExit(f"error: refusing to replace symlink at extension destination: {dest}")
if os.path.exists(dest):
    if not os.path.isdir(dest):
        raise SystemExit(f"error: refusing to replace non-directory at extension destination: {dest}")
    info_path = os.path.join(dest, "Contents", "Info.plist")
    if not os.path.isfile(info_path) or os.path.islink(info_path):
        raise SystemExit(f"error: refusing to replace existing directory that is not a .systemextension bundle: {dest}")
    try:
        with open(info_path, "rb") as f:
            info = plistlib.load(f)
    except Exception as exc:
        raise SystemExit(f"error: refusing to replace directory with unreadable Info.plist ({exc}): {dest}")
    if info.get("CFBundlePackageType") != "SYSX":
        raise SystemExit(f"error: refusing to replace non-SYSX bundle at extension destination: {dest}")
PY
}

validate_ext_destination "$EXT_BUNDLE"

WORK_DIR="$(mktemp -d -t dingo-ext)"
STAGE_SIBLING=""
cleanup() {
    if [[ -n "$STAGE_SIBLING" && -d "$STAGE_SIBLING" ]]; then
        rm -rf "$STAGE_SIBLING"
    fi
    if [[ -n "$WORK_DIR" && -d "$WORK_DIR" ]]; then
        rm -rf "$WORK_DIR"
    fi
}
trap cleanup EXIT

STAGED_EXT="$WORK_DIR/$EXT_BUNDLE_NAME"
STAGED_CONTENTS="$STAGED_EXT/Contents"
STAGED_MACOS="$STAGED_CONTENTS/MacOS"
STAGED_BIN="$STAGED_MACOS/DingoTunnel"
mkdir -p "$STAGED_MACOS"

SOURCES=(
    "$EXT_SRC_DIR/main.m"
    "$EXT_SRC_DIR/DingoPacketWriter.m"
    "$EXT_SRC_DIR/DingoTunnelSettings.m"
    "$EXT_SRC_DIR/DingoTunnelEngine.m"
    "$EXT_SRC_DIR/DingoPacketTunnelProvider.m"
)

echo "[build-macos-extension] Compiling $EXT_BUNDLE_ID ($ARCH, macOS >= $MIN_MACOS)..." >&2
"$CLANG" \
    -arch "$ARCH" \
    -isysroot "$SDK_PATH" \
    -mmacosx-version-min="$MIN_MACOS" \
    -fobjc-arc \
    -fblocks \
    -O2 \
    -Wall \
    -Wextra \
    -I"$ENGINE_DIR" \
    -I"$REPO_ROOT/platform/macos" \
    -I"$EXT_SRC_DIR" \
    "${SOURCES[@]}" \
    "$ENGINE_LIB" \
    -framework Foundation \
    -framework NetworkExtension \
    -framework Network \
    -framework Security \
    -framework SystemConfiguration \
    ${EXTRA_LINK_FLAGS[@]+"${EXTRA_LINK_FLAGS[@]}"} \
    -o "$STAGED_BIN"

chmod 0755 "$STAGED_BIN"

python3 - "$EXT_SRC_DIR/Info.plist.in" "$STAGED_CONTENTS/Info.plist" \
    "$EXT_BUNDLE_ID" "$APP_VERSION" "$APP_BUILD" "$MIN_MACOS" "$NE_MACH_SERVICE_NAME" <<'PY'
import plistlib, re, sys
src, dst, ext_id, version, build, min_macos, mach_name = sys.argv[1:8]
with open(src, "r", encoding="utf-8") as f:
    text = f.read()
text = (
    text.replace("@EXT_BUNDLE_ID@", ext_id)
        .replace("@APP_VERSION@", version)
        .replace("@APP_BUILD@", build)
        .replace("@MIN_MACOS_VERSION@", min_macos)
        .replace("@NE_MACH_SERVICE_NAME@", mach_name)
)
leftover = re.findall(r"@[A-Z0-9_]+@|\$\([^)]+\)", text)
if leftover:
    raise SystemExit(f"error: unresolved template placeholders in extension Info.plist: {leftover}")
with open(dst, "w", encoding="utf-8") as f:
    f.write(text)
with open(dst, "rb") as f:
    pl = plistlib.load(f)
ne = pl.get("NetworkExtension") or {}
if ne.get("NEMachServiceName") != mach_name:
    raise SystemExit("error: rendered extension Info.plist missing expected NetworkExtension.NEMachServiceName")
if not pl.get("CFBundleDevelopmentRegion"):
    pl["CFBundleDevelopmentRegion"] = "en"
existing_locs = pl.get("CFBundleLocalizations")
if existing_locs is None:
    merged_locs = []
elif isinstance(existing_locs, list):
    merged_locs = []
    for item in existing_locs:
        if not isinstance(item, str) or not item:
            raise SystemExit(f"error: invalid entry {item!r} in extension CFBundleLocalizations")
        if item not in merged_locs:
            merged_locs.append(item)
else:
    raise SystemExit("error: extension CFBundleLocalizations must be an array of strings")
for loc in ("en", "zh-Hans"):
    if loc not in merged_locs:
        merged_locs.append(loc)
pl["CFBundleLocalizations"] = merged_locs
with open(dst, "wb") as f:
    plistlib.dump(pl, f, fmt=plistlib.FMT_XML, sort_keys=True)
PY

plutil -lint "$STAGED_CONTENTS/Info.plist" >/dev/null

# Install localized InfoPlist.strings (en and zh-Hans) for NSSystemExtensionUsageDescription.
RES_SRC_DIR="$REPO_ROOT/platform/macos/Resources"
for loc in en zh-Hans; do
    src_strings="$RES_SRC_DIR/${loc}.lproj/InfoPlist.strings"
    if [[ ! -f "$src_strings" ]]; then
        echo "error: missing localization resource: $src_strings" >&2
        exit 1
    fi
    plutil -lint "$src_strings" >/dev/null
    mkdir -p "$STAGED_CONTENTS/Resources/${loc}.lproj"
    install -m 0644 "$src_strings" "$STAGED_CONTENTS/Resources/${loc}.lproj/InfoPlist.strings"
    plutil -lint "$STAGED_CONTENTS/Resources/${loc}.lproj/InfoPlist.strings" >/dev/null
done

# Verify extension links ONLY Apple system frameworks/libraries (no /nix/store, /opt/homebrew, etc.).
python3 - "$STAGED_BIN" <<'PY'
import subprocess, sys
bin_path = sys.argv[1]
out = subprocess.check_output(["otool", "-L", bin_path], text=True)
bad = []
for raw in out.splitlines():
    if not raw.startswith("\t"):
        continue
    lib = raw.strip().split(" (", 1)[0]
    if not (lib.startswith("/System/Library/") or lib.startswith("/usr/lib/")):
        bad.append(lib)
if bad:
    raise SystemExit(
        "error: DingoTunnel links non-system dynamic libraries "
        "(incompatible with macOS System Extension sandbox/distribution):\n  "
        + "\n  ".join(bad)
    )
PY

# Stage into target parent directory and atomically replace destination on success.
mkdir -p "$OUTPUT_DIR"
validate_ext_destination "$EXT_BUNDLE"
STAGE_SIBLING="$(mktemp -d "$OUTPUT_DIR/.dingo-ext-stage.XXXXXX")"
ditto "$STAGED_EXT" "$STAGE_SIBLING/$EXT_BUNDLE_NAME"

if [[ -e "$EXT_BUNDLE" ]]; then
    mv "$EXT_BUNDLE" "$STAGE_SIBLING/previous.systemextension"
    if ! mv "$STAGE_SIBLING/$EXT_BUNDLE_NAME" "$EXT_BUNDLE"; then
        mv "$STAGE_SIBLING/previous.systemextension" "$EXT_BUNDLE" || true
        exit 1
    fi
else
    mv "$STAGE_SIBLING/$EXT_BUNDLE_NAME" "$EXT_BUNDLE"
fi

rm -rf "$STAGE_SIBLING"
STAGE_SIBLING=""

echo "[build-macos-extension] Built $EXT_BUNDLE (NEMachServiceName=$NE_MACH_SERVICE_NAME)" >&2
echo "$EXT_BUNDLE"
