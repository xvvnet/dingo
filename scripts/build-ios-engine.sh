#!/usr/bin/env bash
# Reproducibly fetch, patch (with bounded iOS mobile settings, privacy
# hardening, and bounded local and managed connection telemetry),
# and build the pinned meow-rs (meow-ios-ffi) static library for arm64 iOS
# device (`iphoneos`) and/or iOS Simulator (`iphonesimulator`).
#
# Preserves desktop `target/engine/` and desktop engine cache inputs untouched.
#
# Outputs (relative to project root):
#   target/ios/engine/iphoneos/{libmeow_core.a,meow_core.h,link-flags.txt,notices.txt}
#   target/ios/engine/iphonesimulator/{libmeow_core.a,meow_core.h,link-flags.txt,notices.txt}
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# Load immutable upstream pins (shared read-only with desktop engine build).
# shellcheck source=../engine/pin.env
source "$ROOT/engine/pin.env"

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "error: scripts/build-ios-engine.sh requires macOS (Darwin)" >&2
    exit 1
fi

# Ensure rustup/cargo and Homebrew/Nix cmake binaries are reachable in minimal shells,
# while keeping Apple's /usr/bin ahead of /run/current-system/sw/bin so `cc` never
# resolves to GNU gcc on NixOS/nix-darwin hosts.
export PATH="${HOME:-}/.cargo/bin:${HOME:-}/.local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/run/current-system/sw/bin:$PATH"

for cmd in git cargo rustc xcrun cmake python3; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "error: required tool not found in PATH: $cmd" >&2
        exit 1
    fi
done

IPHONEOS_DEPLOYMENT_TARGET_DEFAULT="17.0"
SDK_SELECTION="${IOS_SDK:-all}"
SDK_POSITIONAL_SET=0
MIN_IOS="${IPHONEOS_DEPLOYMENT_TARGET:-$IPHONEOS_DEPLOYMENT_TARGET_DEFAULT}"
IOS_ENGINE_ROOT="${DINGO_IOS_ENGINE_DIR:-$ROOT/target/ios/engine}"

usage() {
    cat <<'EOF'
Usage: scripts/build-ios-engine.sh [iphoneos|iphonesimulator|all] [options]

Options:
  --sdk <sdk>          iphoneos, iphonesimulator, or all (default: $IOS_SDK or all)
  --min-ios <ver>      Minimum iOS deployment target (default: 17.0)
  --output-root <dir>  Output directory root (default: target/ios/engine)
  -h, --help           Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --sdk)         SDK_SELECTION="$2"; shift 2 ;;
        --min-ios)     MIN_IOS="$2"; shift 2 ;;
        --output-root) IOS_ENGINE_ROOT="$2"; shift 2 ;;
        -h|--help)     usage; exit 0 ;;
        iphoneos|iphonesimulator|all)
            if [[ "$SDK_POSITIONAL_SET" -ne 0 ]]; then
                echo "error: duplicate positional SDK argument: $1" >&2
                usage >&2
                exit 2
            fi
            SDK_SELECTION="$1"
            SDK_POSITIONAL_SET=1
            shift
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "$SDK_SELECTION" in
    iphoneos)
        SDKS=("iphoneos")
        ;;
    iphonesimulator)
        SDKS=("iphonesimulator")
        ;;
    all)
        SDKS=("iphoneos" "iphonesimulator")
        ;;
    *)
        echo "error: unsupported IOS_SDK '$SDK_SELECTION' (expected iphoneos, iphonesimulator, or all)" >&2
        exit 2
        ;;
esac

# Scrub conflicting SDK/deployment/compiler search-path env vars so Apple's
# clang driver and CMake (boring-sys, meow-lwip, zstd-sys) build cleanly for
# both macOS host proc-macros/build-scripts and iOS cross targets.
unset MACOSX_DEPLOYMENT_TARGET TVOS_DEPLOYMENT_TARGET IPHONEOS_DEPLOYMENT_TARGET
unset SDKROOT
unset CPATH LIBRARY_PATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH
unset DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH NIX_LDFLAGS NIX_CFLAGS_COMPILE
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES
unset CBINDGEN_SKIP

# Pin Apple Xcode toolchain (never Nix/Homebrew clang) while keeping host vs
# target compilers explicit so Cargo host build scripts target macOS cleanly.
HOST_CLANG="$(xcrun --sdk macosx --find clang)"
HOST_CLANGXX="$(xcrun --sdk macosx --find clang++)"
HOST_AR="$(xcrun --sdk macosx --find ar)"
HOST_RANLIB="$(xcrun --sdk macosx --find ranlib)"

export CC="/usr/bin/clang"
export CXX="/usr/bin/clang++"
export AR="$HOST_AR"
export RANLIB="$HOST_RANLIB"
export CC_aarch64_apple_darwin="$HOST_CLANG"
export CXX_aarch64_apple_darwin="$HOST_CLANGXX"
export AR_aarch64_apple_darwin="$HOST_AR"
export CC_x86_64_apple_darwin="$HOST_CLANG"
export CXX_x86_64_apple_darwin="$HOST_CLANGXX"
export AR_x86_64_apple_darwin="$HOST_AR"
export CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER="$HOST_CLANG"
export CARGO_TARGET_X86_64_APPLE_DARWIN_LINKER="$HOST_CLANG"

SRC_DIR="$IOS_ENGINE_ROOT/src/meow-ios"
CRATE_DIR="$SRC_DIR/core/rust/meow-ios-ffi"
SHARED_PATCH_DIR="$ROOT/engine/patches"
IOS_PATCH_DIR="$ROOT/engine/ios/patches"
DIAG_BASE_SRC="$ROOT/engine/diagnostics.rs"
DIAG_IOS_PATCH="$ROOT/engine/ios/diagnostics-mobile.patch"
MANAGED_PATCH="$ROOT/platform/ios/Patches/managed-samples.patch"
DIAG_OVERLAY_DST="$CRATE_DIR/src/dingo_diagnostics.rs"
PROBE_SRC="$ROOT/engine/probe.rs"
PROBE_DST="$CRATE_DIR/src/dingo_probe.rs"
CARGO_TARGET_DIR="${DINGO_IOS_ENGINE_CARGO_TARGET_DIR:-${CARGO_TARGET_DIR:-$IOS_ENGINE_ROOT/cargo-target}}"
export CARGO_TARGET_DIR

refuse_if_symlink() {
    local path="$1"
    if [[ -L "$path" ]]; then
        echo "error: refusing to operate on symlink path: $path" >&2
        exit 1
    fi
}

install_if_changed() {
    local src="$1"
    local dst="$2"
    refuse_if_symlink "$dst"
    if [[ -f "$dst" ]] && cmp -s "$src" "$dst"; then
        return 0
    fi
    local tmp="${dst}.tmp.$$"
    cp "$src" "$tmp"
    mv "$tmp" "$dst"
}

if [[ ! -f "$DIAG_BASE_SRC" ]]; then
    echo "error: required shared diagnostics overlay missing: $DIAG_BASE_SRC" >&2
    exit 1
fi
if [[ ! -f "$DIAG_IOS_PATCH" ]]; then
    echo "error: required iOS mobile diagnostics patch missing: $DIAG_IOS_PATCH" >&2
    exit 1
fi
refuse_if_symlink "$DIAG_BASE_SRC"
refuse_if_symlink "$DIAG_IOS_PATCH"
refuse_if_symlink "$MANAGED_PATCH"

for managed_path in \
    "$ROOT/target" \
    "$ROOT/target/ios" \
    "$IOS_ENGINE_ROOT" \
    "$IOS_ENGINE_ROOT/src" \
    "$SRC_DIR" \
    "$CARGO_TARGET_DIR"; do
    refuse_if_symlink "$managed_path"
done

mkdir -p "$IOS_ENGINE_ROOT/src"
EXPECTED_SRC_DIR="$(cd "$IOS_ENGINE_ROOT/src" && pwd -P)/meow-ios"

verify_managed_checkout() {
    refuse_if_symlink "$IOS_ENGINE_ROOT"
    refuse_if_symlink "$IOS_ENGINE_ROOT/src"
    refuse_if_symlink "$SRC_DIR"
    refuse_if_symlink "$SRC_DIR/.git"

    if [[ ! -d "$SRC_DIR" || ! -d "$SRC_DIR/.git" ]]; then
        echo "error: refusing to operate on non-git or worktree checkout: $SRC_DIR" >&2
        exit 1
    fi

    local real_src_dir git_toplevel git_dir_raw git_dir_abs git_common_raw git_common_abs origin_url
    real_src_dir="$(cd "$SRC_DIR" && pwd -P)"
    if [[ "$real_src_dir" != "$EXPECTED_SRC_DIR" ]]; then
        echo "error: checkout resolved outside managed path: $real_src_dir (expected $EXPECTED_SRC_DIR)" >&2
        exit 1
    fi

    git_toplevel="$(git -C "$SRC_DIR" rev-parse --show-toplevel 2>/dev/null)" || {
        echo "error: failed to resolve git toplevel for $SRC_DIR" >&2
        exit 1
    }
    git_toplevel="$(cd "$git_toplevel" && pwd -P)"
    if [[ "$git_toplevel" != "$EXPECTED_SRC_DIR" ]]; then
        echo "error: git toplevel mismatch: $git_toplevel (expected $EXPECTED_SRC_DIR)" >&2
        exit 1
    fi

    git_dir_raw="$(git -C "$SRC_DIR" rev-parse --git-dir 2>/dev/null)" || {
        echo "error: failed to resolve git-dir for $SRC_DIR" >&2
        exit 1
    }
    git_dir_abs="$(cd "$SRC_DIR" && cd "$git_dir_raw" && pwd -P)"
    if [[ "$git_dir_abs" != "$EXPECTED_SRC_DIR/.git" ]]; then
        echo "error: refusing external git-dir: $git_dir_abs (expected $EXPECTED_SRC_DIR/.git)" >&2
        exit 1
    fi

    git_common_raw="$(git -C "$SRC_DIR" rev-parse --git-common-dir 2>/dev/null)" || {
        echo "error: failed to resolve git-common-dir for $SRC_DIR" >&2
        exit 1
    }
    git_common_abs="$(cd "$SRC_DIR" && cd "$git_common_raw" && pwd -P)"
    if [[ "$git_common_abs" != "$EXPECTED_SRC_DIR/.git" ]]; then
        echo "error: refusing linked/external git-common-dir: $git_common_abs (expected $EXPECTED_SRC_DIR/.git)" >&2
        exit 1
    fi

    origin_url="$(git -C "$SRC_DIR" remote get-url origin 2>/dev/null || true)"
    if [[ "$origin_url" != "$MEOW_IOS_REPO" ]]; then
        echo "error: refusing checkout with unexpected origin '$origin_url' (expected '$MEOW_IOS_REPO')" >&2
        exit 1
    fi

    local marker="$SRC_DIR/.git/dingo-ios-managed-checkout"
    refuse_if_symlink "$marker"
    if [[ ! -f "$marker" ]]; then
        echo "error: refusing destructive operations on unmanaged checkout: $SRC_DIR" >&2
        exit 1
    fi
}

verify_managed_crate_paths() {
    for p in \
        "$SRC_DIR/core" \
        "$SRC_DIR/core/rust" \
        "$CRATE_DIR" \
        "$CRATE_DIR/src" \
        "$CRATE_DIR/src/lib.rs" \
        "$DIAG_OVERLAY_DST" \
        "$CRATE_DIR/cbindgen.toml" \
        "$CRATE_DIR/include" \
        "$CRATE_DIR/include/meow_core.h" \
        "$SRC_DIR/MeowCore" \
        "$SRC_DIR/MeowCore/include" \
        "$SRC_DIR/MeowCore/include/meow_core.h"; do
        refuse_if_symlink "$p"
    done
}

# Fetch pinned upstream meow-ios commit reproducibly into our isolated iOS checkout.
# Reuse local objects from target/engine/src/meow-ios when already present to avoid
# unnecessary network fetches while keeping origin locked to $MEOW_IOS_REPO.
LOCAL_SEED_SRC="$ROOT/target/engine/src/meow-ios"
if [[ ! -e "$SRC_DIR" ]]; then
    echo "==> Fetching meow-ios @ $MEOW_IOS_COMMIT (iOS managed checkout)"
    git init -q "$SRC_DIR"
    printf 'managed-by=scripts/build-ios-engine.sh\n' > "$SRC_DIR/.git/dingo-ios-managed-checkout"
    git -C "$SRC_DIR" remote add origin "$MEOW_IOS_REPO"
    verify_managed_checkout
    if [[ -d "$LOCAL_SEED_SRC/.git" ]] && git -C "$LOCAL_SEED_SRC" cat-file -e "${MEOW_IOS_COMMIT}^{commit}" 2>/dev/null; then
        echo "==> Seeding pinned commit from local desktop engine checkout"
        git -C "$SRC_DIR" fetch -q --depth 1 "$LOCAL_SEED_SRC" "$MEOW_IOS_COMMIT"
    else
        git -C "$SRC_DIR" fetch --depth 1 origin "$MEOW_IOS_COMMIT"
    fi
    git -C "$SRC_DIR" checkout -q --force FETCH_HEAD
elif [[ ! -e "$SRC_DIR/.git" ]]; then
    echo "error: existing path is not a managed git checkout: $SRC_DIR" >&2
    exit 1
else
    verify_managed_checkout
    if ! git -C "$SRC_DIR" cat-file -e "${MEOW_IOS_COMMIT}^{commit}" 2>/dev/null; then
        echo "==> Updating managed iOS meow-ios checkout to $MEOW_IOS_COMMIT"
        if [[ -d "$LOCAL_SEED_SRC/.git" ]] && git -C "$LOCAL_SEED_SRC" cat-file -e "${MEOW_IOS_COMMIT}^{commit}" 2>/dev/null; then
            git -C "$SRC_DIR" fetch -q --depth 1 "$LOCAL_SEED_SRC" "$MEOW_IOS_COMMIT"
        else
            git -C "$SRC_DIR" fetch --depth 1 origin "$MEOW_IOS_COMMIT"
        fi
    fi
fi

wire_diagnostics_module() {
    local lib_rs="$CRATE_DIR/src/lib.rs"
    refuse_if_symlink "$lib_rs"
    if grep -q '^mod dingo_diagnostics;$' "$lib_rs"; then
        return 0
    fi
    local tmp="${lib_rs}.tmp.$$"
    awk '
        BEGIN { inserted = 0 }
        {
            print
            if (!inserted && $0 == "mod diagnostics;") {
                print "mod dingo_diagnostics;"
                inserted = 1
            }
        }
        END { if (!inserted) exit 2 }
    ' "$lib_rs" > "$tmp" || {
        rm -f "$tmp"
        echo "error: failed to wire mod dingo_diagnostics into $lib_rs" >&2
        exit 1
    }
    mv "$tmp" "$lib_rs"
}

wire_cbindgen_excludes() {
    local cfg="$CRATE_DIR/cbindgen.toml"
    refuse_if_symlink "$cfg"
    if grep -q 'dingo_recent_flows' "$cfg"; then
        return 0
    fi
    local tmp="${cfg}.tmp.$$"
    awk '
        BEGIN { in_export = 0; inserted = 0 }
        /^\[export\][[:space:]]*$/ { in_export = 1; print; next }
        /^\[/ { in_export = 0; print; next }
        {
            print
            if (in_export && !inserted && $0 == "prefix = \"\"") {
                print "exclude = [\"dingo_ios_control_snapshot\", \"dingo_enable_diagnostics\", \"dingo_recent_diagnostics\", \"dingo_recent_flows\", \"dingo_set_resource_source\", \"dingo_clear_resource_source\", \"dingo_probe\", \"MAX_DOWNLOAD_BYTES\", \"MAX_RESULTS\"]"
                inserted = 1
            }
        }
        END { if (!inserted) exit 2 }
    ' "$cfg" > "$tmp" || {
        rm -f "$tmp"
        echo "error: failed to add overlay cbindgen excludes in $cfg" >&2
        exit 1
    }
    mv "$tmp" "$cfg"
}

render_mobile_diagnostics_overlay() {
    local tmp_dir
    tmp_dir="$(mktemp -d)"
    mkdir -p "$tmp_dir/core/rust/meow-ios-ffi/src"
    cp "$DIAG_BASE_SRC" "$tmp_dir/core/rust/meow-ios-ffi/src/dingo_diagnostics.rs"
    git -C "$tmp_dir" apply --whitespace=nowarn "$DIAG_IOS_PATCH"
    git -C "$tmp_dir" apply --whitespace=nowarn "$MANAGED_PATCH"
    install_if_changed "$tmp_dir/core/rust/meow-ios-ffi/src/dingo_diagnostics.rs" "$DIAG_OVERLAY_DST"
    rm -rf "$tmp_dir"
}

PATCH_FILES=()
if [[ -d "$SHARED_PATCH_DIR" ]]; then
    while IFS= read -r p; do
        PATCH_FILES+=("$p")
    done < <(LC_ALL=C find "$SHARED_PATCH_DIR" -maxdepth 1 -type f -name '*.patch' | sort)
fi
if [[ -d "$IOS_PATCH_DIR" ]]; then
    while IFS= read -r p; do
        PATCH_FILES+=("$p")
    done < <(LC_ALL=C find "$IOS_PATCH_DIR" -maxdepth 1 -type f -name '*.patch' | sort)
fi

OVERLAY_WIRING_SPEC="ios-overlay-v5:mod=dingo_diagnostics:cbindgen-exclude=dingo_ios_control_snapshot,dingo_enable_diagnostics,dingo_recent_diagnostics,dingo_recent_flows,dingo_set_resource_source,dingo_clear_resource_source,dingo_probe,MAX_DOWNLOAD_BYTES,MAX_RESULTS"

compute_base_input_hash() {
    {
        printf 'commit:%s\n' "$MEOW_IOS_COMMIT"
        printf 'meow_rs_tag:%s\n' "$MEOW_RS_TAG"
        printf 'meow_rs_commit:%s\n' "$MEOW_RS_COMMIT"
        printf 'wiring:%s\n' "$OVERLAY_WIRING_SPEC"
        for p in "${PATCH_FILES[@]}"; do
            printf 'patch:%s\n' "$p"
            cat "$p"
        done
    } | shasum -a 256 | awk '{print $1}'
}

compute_diag_input_hash() {
    {
        cat "$DIAG_BASE_SRC"
        cat "$DIAG_IOS_PATCH"
        cat "$MANAGED_PATCH"
    } | shasum -a 256 | awk '{print $1}'
}

BASE_INPUT_HASH="$(compute_base_input_hash)"
DIAG_INPUT_HASH="$(compute_diag_input_hash)"
STAMP_FILE="$SRC_DIR/.dingo-ios-patch-stamp"
refuse_if_symlink "$STAMP_FILE"

CURRENT_DIFF_HASH="$(git -C "$SRC_DIR" diff HEAD | shasum -a 256 | awk '{print $1}')"
if [[ -f "$DIAG_OVERLAY_DST" && ! -L "$DIAG_OVERLAY_DST" ]]; then
    CURRENT_DIAG_HASH="$(shasum -a 256 "$DIAG_OVERLAY_DST" | awk '{print $1}')"
else
    CURRENT_DIAG_HASH="missing"
fi

SYNC_MODE="repatch"
if [[ -f "$STAMP_FILE" ]]; then
    RECORDED_BASE_HASH="$(sed -n '1p' "$STAMP_FILE" 2>/dev/null || true)"
    RECORDED_DIFF_HASH="$(sed -n '2p' "$STAMP_FILE" 2>/dev/null || true)"
    RECORDED_DIAG_INPUT_HASH="$(sed -n '3p' "$STAMP_FILE" 2>/dev/null || true)"
    RECORDED_DIAG_FILE_HASH="$(sed -n '4p' "$STAMP_FILE" 2>/dev/null || true)"
    if [[ "$RECORDED_BASE_HASH" == "$BASE_INPUT_HASH" && "$RECORDED_DIFF_HASH" == "$CURRENT_DIFF_HASH" ]]; then
        if [[ "$RECORDED_DIAG_INPUT_HASH" == "$DIAG_INPUT_HASH" && "$RECORDED_DIAG_FILE_HASH" == "$CURRENT_DIAG_HASH" ]]; then
            SYNC_MODE="noop"
        else
            SYNC_MODE="overlay-only"
        fi
    fi
fi

case "$SYNC_MODE" in
    repatch)
        verify_managed_checkout
        echo "==> Resetting managed iOS meow-ios checkout, applying ${#PATCH_FILES[@]} patch(es), and syncing bounded mobile flows overlay"
        git -C "$SRC_DIR" reset -q --hard "$MEOW_IOS_COMMIT"
        git -C "$SRC_DIR" clean -q -fd \
            -e 'core/rust/meow-ios-ffi/include/meow_core.h' \
            -e 'core/rust/meow-ios-ffi/src/dingo_diagnostics.rs' \
            -e 'core/rust/meow-ios-ffi/src/dingo_probe.rs'
        for p in "${PATCH_FILES[@]}"; do
            echo "    applying $(basename "$p")"
            git -C "$SRC_DIR" apply --whitespace=nowarn "$p"
        done
        wire_diagnostics_module
        wire_cbindgen_excludes
        render_mobile_diagnostics_overlay
        APPLIED_DIFF_HASH="$(git -C "$SRC_DIR" diff HEAD | shasum -a 256 | awk '{print $1}')"
        APPLIED_DIAG_FILE_HASH="$(shasum -a 256 "$DIAG_OVERLAY_DST" | awk '{print $1}')"
        printf '%s\n%s\n%s\n%s\n' "$BASE_INPUT_HASH" "$APPLIED_DIFF_HASH" "$DIAG_INPUT_HASH" "$APPLIED_DIAG_FILE_HASH" > "$STAMP_FILE"
        ;;
    overlay-only)
        verify_managed_checkout
        verify_managed_crate_paths
        echo "==> Syncing updated bounded mobile diagnostics/flows overlay (incremental)"
        render_mobile_diagnostics_overlay
        APPLIED_DIAG_FILE_HASH="$(shasum -a 256 "$DIAG_OVERLAY_DST" | awk '{print $1}')"
        printf '%s\n%s\n%s\n%s\n' "$BASE_INPUT_HASH" "$CURRENT_DIFF_HASH" "$DIAG_INPUT_HASH" "$APPLIED_DIAG_FILE_HASH" > "$STAMP_FILE"
        ;;
    noop)
        echo "==> iOS meow-ios checkout, patches, and mobile overlay already up to date"
        ;;
esac

# Declared by 0009-device-probe.patch. The same file is a module of crates/dingo-engine.
refuse_if_symlink "$PROBE_SRC"
install_if_changed "$PROBE_SRC" "$PROBE_DST"

# Build against the repository's meow-config (engine/meow-config). A config file next to the
# crate also covers `cargo metadata` in scripts/notices.py.
wire_vendored_meow_config() {
    refuse_if_symlink "$CRATE_DIR/.cargo"
    mkdir -p "$CRATE_DIR/.cargo"
    refuse_if_symlink "$CRATE_DIR/.cargo/config.toml"
    python3 - "$ROOT/engine/meow-config" "$MEOW_RS_REPO" > "$CRATE_DIR/.cargo/config.toml" <<'PY'
import json, sys

path, repo = map(json.dumps, sys.argv[1:3])
print(f"[patch.{repo}]\nmeow-config = {{ path = {path} }}")
PY
}

wire_vendored_meow_config

verify_patched_cargo_lock() {
    python3 - "$CRATE_DIR/Cargo.lock" "$MEOW_RS_REPO" "$MEOW_RS_TAG" "$MEOW_RS_COMMIT" <<'PY'
import re, sys
from pathlib import Path

lock_path, repo, tag, commit = sys.argv[1:5]
expected_version = tag.lstrip("v")
repo_prefix = f"git+{repo.rstrip('/')}"
text = Path(lock_path).read_text(encoding="utf-8")
found = []
for block in text.split("[[package]]")[1:]:
    m_name = re.search(r'^name = "([^"]+)"', block, re.M)
    m_ver = re.search(r'^version = "([^"]+)"', block, re.M)
    m_src = re.search(r'^source = "([^"]+)"', block, re.M)
    if not m_name or not m_src:
        continue
    name = m_name.group(1)
    ver = m_ver.group(1) if m_ver else ""
    src = m_src.group(1)
    if src.startswith(repo_prefix):
        found.append((name, ver, src))
        if ver != expected_version or not src.endswith(f"#{commit}"):
            raise SystemExit(
                f"error: Cargo.lock pins {name} {ver} ({src}); expected {expected_version} @ {commit}"
            )
if not found:
    raise SystemExit(f"error: no {repo} packages found in {lock_path}")
PY
}

verify_patched_cargo_lock
LOCK_HASH_BEFORE="$(shasum -a 256 "$CRATE_DIR/Cargo.lock" | awk '{print $1}')"

build_one_sdk() {
    local sdk="$1"
    local rust_target expected_platform cc_var cxx_var ar_var linker_var sdk_clang sdk_clangxx sdk_ar
    case "$sdk" in
        iphoneos)
            rust_target="aarch64-apple-ios"
            expected_platform="IOS"
            cc_var="CC_aarch64_apple_ios"
            cxx_var="CXX_aarch64_apple_ios"
            ar_var="AR_aarch64_apple_ios"
            linker_var="CARGO_TARGET_AARCH64_APPLE_IOS_LINKER"
            ;;
        iphonesimulator)
            rust_target="aarch64-apple-ios-sim"
            expected_platform="IOSSIMULATOR"
            cc_var="CC_aarch64_apple_ios_sim"
            cxx_var="CXX_aarch64_apple_ios_sim"
            ar_var="AR_aarch64_apple_ios_sim"
            linker_var="CARGO_TARGET_AARCH64_APPLE_IOS_SIM_LINKER"
            ;;
        *)
            echo "error: unsupported SDK: $sdk" >&2
            exit 1
            ;;
    esac

    if command -v rustup >/dev/null 2>&1; then
        if ! rustup target list --installed | grep -qx "$rust_target"; then
            echo "==> Installing Rust target $rust_target"
            rustup target add "$rust_target"
        fi
    fi

    sdk_clang="$(xcrun --sdk "$sdk" --find clang)"
    sdk_clangxx="$(xcrun --sdk "$sdk" --find clang++)"
    sdk_ar="$(xcrun --sdk "$sdk" --find ar)"

    local out_dir="$IOS_ENGINE_ROOT/$sdk"
    refuse_if_symlink "$out_dir"
    mkdir -p "$out_dir"
    refuse_if_symlink "$out_dir/libmeow_core.a"
    refuse_if_symlink "$out_dir/meow_core.h"
    refuse_if_symlink "$out_dir/link-flags.txt"
    refuse_if_symlink "$out_dir/notices.txt"

    echo "==> Building meow-ios-ffi staticlib ($rust_target, $sdk >= $MIN_IOS)"
    local build_log
    build_log="$(mktemp)"

    (
        cd "$CRATE_DIR"
        env \
            "IPHONEOS_DEPLOYMENT_TARGET=$MIN_IOS" \
            "$cc_var=$sdk_clang" \
            "$cxx_var=$sdk_clangxx" \
            "$ar_var=$sdk_ar" \
            "$linker_var=$sdk_clang" \
            cargo rustc \
                --lib \
                --release \
                --locked \
                --target "$rust_target" \
                --crate-type staticlib \
                -- --print native-static-libs
    ) 2>&1 | tee "$build_log"

    local lock_hash_after
    lock_hash_after="$(shasum -a 256 "$CRATE_DIR/Cargo.lock" | awk '{print $1}')"
    if [[ "$LOCK_HASH_BEFORE" != "$lock_hash_after" ]]; then
        rm -f "$build_log"
        echo "error: Cargo.lock was unexpectedly modified during iOS build ($rust_target)" >&2
        exit 1
    fi

    local raw_lib="$CARGO_TARGET_DIR/$rust_target/release/libmeow_ios_ffi.a"
    if [[ ! -f "$raw_lib" ]]; then
        rm -f "$build_log"
        echo "error: expected static library missing: $raw_lib" >&2
        exit 1
    fi

    local header_generated="$CRATE_DIR/include/meow_core.h"
    local header_upstream="$SRC_DIR/MeowCore/include/meow_core.h"
    if [[ ! -f "$header_generated" ]]; then
        rm -f "$build_log"
        echo "error: expected cbindgen header missing: $header_generated" >&2
        exit 1
    fi
    if ! cmp -s "$header_generated" "$header_upstream"; then
        rm -f "$build_log"
        echo "error: generated meow_core.h diverges from upstream C ABI header" >&2
        diff -u "$header_upstream" "$header_generated" >&2 || true
        exit 1
    fi

    local raw_native_libs
    raw_native_libs="$(grep 'note: native-static-libs:' "$build_log" | tail -n 1 | sed 's/.*note: native-static-libs:[[:space:]]*//')"
    rm -f "$build_log"
    if [[ -z "$raw_native_libs" ]]; then
        echo "error: failed to capture 'note: native-static-libs:' from cargo rustc ($rust_target)" >&2
        exit 1
    fi

    local filtered_flags=()
    local tokens=()
    set -f
    # shellcheck disable=SC2206
    tokens=($raw_native_libs)
    set +f
    local tok
    for tok in "${tokens[@]}"; do
        case "$tok" in
            -lSystem)
                continue
                ;;
            *)
                filtered_flags+=("$tok")
                ;;
        esac
    done
    local link_flags_str="${filtered_flags[*]}"
    if [[ -z "$link_flags_str" ]]; then
        echo "error: normalized link flags are empty ($rust_target)" >&2
        exit 1
    fi

    install_if_changed "$raw_lib" "$out_dir/libmeow_core.a"
    install_if_changed "$header_generated" "$out_dir/meow_core.h"

    local tmp_flags="$out_dir/link-flags.txt.tmp.$$"
    printf '%s\n' "$link_flags_str" > "$tmp_flags"
    if [[ -f "$out_dir/link-flags.txt" ]] && cmp -s "$tmp_flags" "$out_dir/link-flags.txt"; then
        rm -f "$tmp_flags"
    else
        mv "$tmp_flags" "$out_dir/link-flags.txt"
    fi

    local tmp_notices="$out_dir/notices.txt.tmp.$$"
    python3 "$ROOT/scripts/notices.py" ios-engine \
        --target "$rust_target" \
        --engine-dir "$CRATE_DIR" > "$tmp_notices" || {
        rm -f "$tmp_notices"
        echo "error: failed to generate iOS engine notices ($rust_target)" >&2
        exit 1
    }
    if [[ ! -s "$tmp_notices" ]]; then
        rm -f "$tmp_notices"
        echo "error: generated iOS engine notices are empty ($rust_target)" >&2
        exit 1
    fi
    if [[ -f "$out_dir/notices.txt" ]] && cmp -s "$tmp_notices" "$out_dir/notices.txt"; then
        rm -f "$tmp_notices"
    else
        mv "$tmp_notices" "$out_dir/notices.txt"
    fi

    # Verify arm64 slice, Mach-O LC_BUILD_VERSION platform, and required exported symbols.
    local arch_info
    arch_info="$(xcrun lipo -info "$out_dir/libmeow_core.a")"
    if [[ "$arch_info" != *"arm64"* ]]; then
        echo "error: unexpected archive architecture for $sdk: $arch_info (expected arm64)" >&2
        exit 1
    fi

    python3 - "$out_dir/libmeow_core.a" "$expected_platform" <<'PY'
import re, subprocess, sys
lib_path, expected = sys.argv[1:3]
out = subprocess.check_output(["xcrun", "otool", "-lv", lib_path], text=True, errors="replace")
platforms = set(re.findall(r"^\s*platform\s+(\S+)", out, flags=re.MULTILINE))
if not platforms:
    raise SystemExit(f"error: no LC_BUILD_VERSION platform found in {lib_path}")
allowed = {expected}
if expected == "IOS":
    allowed.add("2")
elif expected == "IOSSIMULATOR":
    allowed.add("7")
bad = platforms - allowed
if bad:
    raise SystemExit(f"error: {lib_path} contains unexpected Mach-O platforms {sorted(bad)} (expected {expected})")
PY

    local defined_syms
    defined_syms="$( (xcrun nm -gU "$out_dir/libmeow_core.a" 2>/dev/null || true) | awk '$2 == "T" && $3 ~ /^_(meow|dingo)_/ { print $3 }' )"
    local sym
    for sym in \
        _meow_core_init \
        _meow_core_set_home_dir \
        _meow_string_free \
        _meow_patch_config \
        _meow_engine_validate_config \
        _meow_engine_start \
        _meow_engine_reload \
        _meow_engine_stop \
        _meow_engine_traffic \
        _meow_active_tcp_conns \
        _meow_tun_start \
        _meow_tun_ingest \
        _meow_tun_stop_blocking \
        _meow_tun_close_all_tcp_flows \
        _meow_tun_health_probe \
        _meow_tun_set_tcp_idle_ttl_ms \
        _meow_tun_set_tcp_first_payload_wait_ms \
        _meow_tun_set_udp_first_reply_deadline_ms \
        _dingo_enable_diagnostics \
        _dingo_ios_control_snapshot \
        _dingo_recent_diagnostics \
        _dingo_recent_flows \
        _dingo_set_resource_source \
        _dingo_clear_resource_source \
        _dingo_probe; do
        if ! grep -qx "$sym" <<< "$defined_syms"; then
            echo "error: required symbol missing from $out_dir/libmeow_core.a: $sym" >&2
            exit 1
        fi
    done

    echo "==> Built iOS engine artifacts ($sdk / $rust_target):"
    echo "    lib:   $out_dir/libmeow_core.a ($(du -h "$out_dir/libmeow_core.a" | awk '{print $1}'), arm64, $expected_platform)"
    echo "    hdr:     $out_dir/meow_core.h"
    echo "    flags:   $out_dir/link-flags.txt -> $(cat "$out_dir/link-flags.txt")"
    echo "    notices: $out_dir/notices.txt ($(wc -l < "$out_dir/notices.txt" | tr -d ' ') lines)"
}

for sdk in "${SDKS[@]}"; do
    build_one_sdk "$sdk"
done
