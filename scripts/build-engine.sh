#!/usr/bin/env bash
# Reproducibly fetch, patch, and build the pinned meow-rs (meow-ios-ffi)
# static library for the current macOS architecture.
#
# Outputs (relative to project root):
#   target/engine/libmeow_core.a
#   target/engine/meow_core.h
#   target/engine/link-flags.txt
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# Load immutable upstream pins.
# shellcheck source=../engine/pin.env
source "$ROOT/engine/pin.env"

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "error: scripts/build-engine.sh requires macOS (Darwin)" >&2
    exit 1
fi

# Ensure rustup/cargo binaries are reachable even in minimal shells.
if [[ -d "${HOME:-}/.cargo/bin" ]]; then
    export PATH="$HOME/.cargo/bin:$PATH"
fi

for cmd in git cargo rustc xcrun cmake python3; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "error: required tool not found in PATH: $cmd" >&2
        exit 1
    fi
done

HOST_ARCH="$(uname -m)"
case "$HOST_ARCH" in
    arm64|aarch64)
        DEFAULT_RUST_TARGET="aarch64-apple-darwin"
        EXPECTED_MACHO_ARCH="arm64"
        ;;
    x86_64)
        DEFAULT_RUST_TARGET="x86_64-apple-darwin"
        EXPECTED_MACHO_ARCH="x86_64"
        ;;
    *)
        echo "error: unsupported macOS architecture: $HOST_ARCH" >&2
        exit 1
        ;;
esac

RUST_TARGET="${DINGO_ENGINE_TARGET:-$DEFAULT_RUST_TARGET}"
case "$RUST_TARGET" in
    aarch64-apple-darwin) EXPECTED_MACHO_ARCH="arm64" ;;
    x86_64-apple-darwin)  EXPECTED_MACHO_ARCH="x86_64" ;;
esac

if command -v rustup >/dev/null 2>&1; then
    if ! rustup target list --installed | grep -qx "$RUST_TARGET"; then
        echo "==> Installing Rust target $RUST_TARGET"
        rustup target add "$RUST_TARGET"
    fi
fi

# Pin C/C++ build tools to Apple's Xcode toolchain and macOS SDK so C/C++
# dependencies (boring-sys via CMake, meow-lwip, bundled sqlite3, zstd-sys)
# match Apple's linker and avoid Nix/Homebrew toolchain drift. Unset iOS/tvOS
# deployment targets because Apple clang rejects conflicting *_DEPLOYMENT_TARGET,
# sanitize compiler search path env vars, and clear Git/cbindgen override vars
# so git commands only operate on our managed checkout and headers always build.
unset IPHONEOS_DEPLOYMENT_TARGET TVOS_DEPLOYMENT_TARGET
unset CPATH LIBRARY_PATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_COMMON_DIR GIT_OBJECT_DIRECTORY GIT_ALTERNATE_OBJECT_DIRECTORIES
unset CBINDGEN_SKIP
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-$MACOSX_DEPLOYMENT_TARGET_DEFAULT}"
export SDKROOT="$(xcrun --sdk macosx --show-sdk-path)"
export CC="$(xcrun --find clang)"
export CXX="$(xcrun --find clang++)"
export AR="$(xcrun --find ar)"
export RANLIB="$(xcrun --find ranlib)"

ENGINE_OUT_DIR="$ROOT/target/engine"
SRC_DIR="$ENGINE_OUT_DIR/src/meow-ios"
CRATE_DIR="$SRC_DIR/core/rust/meow-ios-ffi"
PATCH_DIR="$ROOT/engine/patches"
DIAG_OVERLAY_SRC="$ROOT/engine/diagnostics.rs"
DIAG_OVERLAY_DST="$CRATE_DIR/src/dingo_diagnostics.rs"
PROBE_SRC="$ROOT/engine/probe.rs"
PROBE_DST="$CRATE_DIR/src/dingo_probe.rs"
CARGO_TARGET_DIR="$ENGINE_OUT_DIR/cargo-target"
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

if [[ ! -f "$DIAG_OVERLAY_SRC" ]]; then
    echo "error: required diagnostics overlay missing: $DIAG_OVERLAY_SRC" >&2
    exit 1
fi
refuse_if_symlink "$DIAG_OVERLAY_SRC"

# Refuse symlinks on any managed directory or output artifact before creating
# or modifying anything under target/engine.
for managed_path in \
    "$ROOT/target" \
    "$ENGINE_OUT_DIR" \
    "$ENGINE_OUT_DIR/src" \
    "$SRC_DIR" \
    "$CARGO_TARGET_DIR" \
    "$ENGINE_OUT_DIR/libmeow_core.a" \
    "$ENGINE_OUT_DIR/meow_core.h" \
    "$ENGINE_OUT_DIR/link-flags.txt"; do
    refuse_if_symlink "$managed_path"
done

mkdir -p "$ENGINE_OUT_DIR/src"

REAL_ROOT="$(cd "$ROOT" && pwd -P)"
REAL_SRC_PARENT="$(cd "$ENGINE_OUT_DIR/src" && pwd -P)"
if [[ "$REAL_SRC_PARENT" != "$REAL_ROOT/target/engine/src" ]]; then
    echo "error: managed source parent escaped project root: $REAL_SRC_PARENT" >&2
    exit 1
fi
EXPECTED_SRC_DIR="$REAL_SRC_PARENT/meow-ios"

verify_managed_checkout() {
    refuse_if_symlink "$ROOT/target"
    refuse_if_symlink "$ENGINE_OUT_DIR"
    refuse_if_symlink "$ENGINE_OUT_DIR/src"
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

    local marker="$SRC_DIR/.git/dingo-managed-checkout"
    refuse_if_symlink "$marker"
    if [[ ! -f "$marker" ]]; then
        # Migrate checkouts created by the first pass of build-engine.sh.
        if [[ -f "$SRC_DIR/.dingo-patch-stamp" && ! -L "$SRC_DIR/.dingo-patch-stamp" ]]; then
            printf 'managed-by=scripts/build-engine.sh\n' > "$marker"
        else
            echo "error: refusing destructive operations on unmanaged/external checkout: $SRC_DIR" >&2
            echo "       (missing $marker; remove or relocate external checkout manually)" >&2
            exit 1
        fi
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

# Fetch pinned upstream meow-ios commit reproducibly into our managed checkout.
if [[ ! -e "$SRC_DIR" ]]; then
    echo "==> Fetching meow-ios @ $MEOW_IOS_COMMIT"
    git init -q "$SRC_DIR"
    printf 'managed-by=scripts/build-engine.sh\n' > "$SRC_DIR/.git/dingo-managed-checkout"
    git -C "$SRC_DIR" remote add origin "$MEOW_IOS_REPO"
    verify_managed_checkout
    git -C "$SRC_DIR" fetch --depth 1 origin "$MEOW_IOS_COMMIT"
    git -C "$SRC_DIR" checkout -q --force FETCH_HEAD
elif [[ ! -e "$SRC_DIR/.git" ]]; then
    echo "error: refusing to overwrite unmanaged non-git path: $SRC_DIR" >&2
    exit 1
else
    verify_managed_checkout
    CURRENT_HEAD="$(git -C "$SRC_DIR" rev-parse HEAD 2>/dev/null || true)"
    if [[ "$CURRENT_HEAD" != "$MEOW_IOS_COMMIT" ]]; then
        echo "==> Updating meow-ios checkout to $MEOW_IOS_COMMIT"
        git -C "$SRC_DIR" fetch --depth 1 origin "$MEOW_IOS_COMMIT"
        git -C "$SRC_DIR" checkout -q --force FETCH_HEAD
    fi
fi

verify_managed_crate_paths

wire_diagnostics_module() {
    local lib_rs="$CRATE_DIR/src/lib.rs"
    refuse_if_symlink "$lib_rs"
    if grep -qx 'mod dingo_diagnostics;' "$lib_rs"; then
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
        echo "error: failed to declare mod dingo_diagnostics in $lib_rs" >&2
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
                print "exclude = [\"dingo_enable_diagnostics\", \"dingo_recent_diagnostics\", \"dingo_recent_flows\", \"dingo_set_resource_source\", \"dingo_clear_resource_source\", \"dingo_probe\", \"MAX_DOWNLOAD_BYTES\", \"MAX_RESULTS\"]"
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

# Compute deterministic stamps of (upstream commit + patches + overlay wiring)
# and engine/diagnostics.rs so repeated runs preserve source mtimes and reuse
# Cargo's release build cache (and overlay-only edits skip full git resets).
PATCH_FILES=()
if [[ -d "$PATCH_DIR" ]]; then
    while IFS= read -r p; do
        PATCH_FILES+=("$p")
    done < <(LC_ALL=C find "$PATCH_DIR" -maxdepth 1 -type f -name '*.patch' | sort)
fi

OVERLAY_WIRING_SPEC="overlay-v5:mod=dingo_diagnostics:cbindgen-exclude=dingo_enable_diagnostics,dingo_recent_diagnostics,dingo_recent_flows,dingo_set_resource_source,dingo_clear_resource_source,dingo_probe,MAX_DOWNLOAD_BYTES,MAX_RESULTS"

compute_base_input_hash() {
    {
        printf 'commit:%s\n' "$MEOW_IOS_COMMIT"
        printf 'meow_rs_tag:%s\n' "$MEOW_RS_TAG"
        printf 'meow_rs_commit:%s\n' "$MEOW_RS_COMMIT"
        printf 'wiring:%s\n' "$OVERLAY_WIRING_SPEC"
        for p in "${PATCH_FILES[@]}"; do
            printf 'patch:%s\n' "$(basename "$p")"
            cat "$p"
        done
    } | shasum -a 256 | awk '{print $1}'
}

BASE_INPUT_HASH="$(compute_base_input_hash)"
DIAG_INPUT_HASH="$(shasum -a 256 "$DIAG_OVERLAY_SRC" | awk '{print $1}')"
STAMP_FILE="$SRC_DIR/.dingo-patch-stamp"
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
    RECORDED_DIAG_HASH="$(sed -n '3p' "$STAMP_FILE" 2>/dev/null || true)"
    if [[ "$RECORDED_BASE_HASH" == "$BASE_INPUT_HASH" && "$RECORDED_DIFF_HASH" == "$CURRENT_DIFF_HASH" ]]; then
        if [[ "$RECORDED_DIAG_HASH" == "$DIAG_INPUT_HASH" && "$CURRENT_DIAG_HASH" == "$DIAG_INPUT_HASH" ]]; then
            SYNC_MODE="noop"
        else
            SYNC_MODE="overlay-only"
        fi
    fi
fi

case "$SYNC_MODE" in
    repatch)
        verify_managed_checkout
        echo "==> Resetting managed meow-ios checkout, applying ${#PATCH_FILES[@]} patch(es), and syncing diagnostics overlay"
        git -C "$SRC_DIR" reset -q --hard "$MEOW_IOS_COMMIT"
        # Preserve generated header and overlay file mtimes across clean.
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
        install_if_changed "$DIAG_OVERLAY_SRC" "$DIAG_OVERLAY_DST"
        APPLIED_DIFF_HASH="$(git -C "$SRC_DIR" diff HEAD | shasum -a 256 | awk '{print $1}')"
        printf '%s\n%s\n%s\n' "$BASE_INPUT_HASH" "$APPLIED_DIFF_HASH" "$DIAG_INPUT_HASH" > "$STAMP_FILE"
        ;;
    overlay-only)
        verify_managed_checkout
        verify_managed_crate_paths
        echo "==> Syncing updated engine/diagnostics.rs overlay (incremental)"
        install_if_changed "$DIAG_OVERLAY_SRC" "$DIAG_OVERLAY_DST"
        printf '%s\n%s\n%s\n' "$BASE_INPUT_HASH" "$CURRENT_DIFF_HASH" "$DIAG_INPUT_HASH" > "$STAMP_FILE"
        ;;
    noop)
        echo "==> Upstream checkout, patches, and diagnostics overlay already up to date"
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

# Verify patched Cargo.lock pins every meow-rs crate to the exact MEOW_RS_COMMIT
# and MEOW_RS_TAG declared in engine/pin.env before building with --locked.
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

echo "==> Building meow-ios-ffi staticlib ($RUST_TARGET, macOS >= $MACOSX_DEPLOYMENT_TARGET)"
BUILD_LOG="$(mktemp)"
trap 'rm -f "$BUILD_LOG"' EXIT

# Build ONLY staticlib (not rlib) so release LTO emits clean native Mach-O
# objects without LLVM bitcode bloat or Apple nm/ld reader mismatches.
(
    cd "$CRATE_DIR"
    cargo rustc \
        --lib \
        --release \
        --locked \
        --target "$RUST_TARGET" \
        --crate-type staticlib \
        -- --print native-static-libs
) 2>&1 | tee "$BUILD_LOG"

LOCK_HASH_AFTER="$(shasum -a 256 "$CRATE_DIR/Cargo.lock" | awk '{print $1}')"
if [[ "$LOCK_HASH_BEFORE" != "$LOCK_HASH_AFTER" ]]; then
    echo "error: Cargo.lock was unexpectedly modified during build" >&2
    exit 1
fi

RAW_LIB="$CARGO_TARGET_DIR/$RUST_TARGET/release/libmeow_ios_ffi.a"
if [[ ! -f "$RAW_LIB" ]]; then
    echo "error: expected static library missing: $RAW_LIB" >&2
    exit 1
fi

HEADER_GENERATED="$CRATE_DIR/include/meow_core.h"
HEADER_UPSTREAM="$SRC_DIR/MeowCore/include/meow_core.h"
if [[ ! -f "$HEADER_GENERATED" ]]; then
    echo "error: expected cbindgen header missing: $HEADER_GENERATED" >&2
    exit 1
fi
if ! cmp -s "$HEADER_GENERATED" "$HEADER_UPSTREAM"; then
    echo "error: generated meow_core.h diverges from upstream C ABI header" >&2
    diff -u "$HEADER_UPSTREAM" "$HEADER_GENERATED" >&2 || true
    exit 1
fi

# Extract native-static-libs from rustc output and normalize whitespace.
# Drop -lSystem because Apple clang's driver always links libSystem and warns
# about duplicate -lSystem entries.
RAW_NATIVE_LIBS="$(grep 'note: native-static-libs:' "$BUILD_LOG" | tail -n 1 | sed 's/.*note: native-static-libs:[[:space:]]*//')"
if [[ -z "$RAW_NATIVE_LIBS" ]]; then
    echo "error: failed to capture 'note: native-static-libs:' from cargo rustc" >&2
    exit 1
fi

FILTERED_FLAGS=()
# Word-split rustc's space-delimited linker flags intentionally.
# shellcheck disable=SC2206
TOKENS=($RAW_NATIVE_LIBS)
for tok in "${TOKENS[@]}"; do
    case "$tok" in
        -lSystem)
            continue
            ;;
        *)
            FILTERED_FLAGS+=("$tok")
            ;;
    esac
done
LINK_FLAGS_STR="${FILTERED_FLAGS[*]}"
if [[ -z "$LINK_FLAGS_STR" ]]; then
    echo "error: normalized link flags are empty" >&2
    exit 1
fi

install_if_changed "$RAW_LIB" "$ENGINE_OUT_DIR/libmeow_core.a"
install_if_changed "$HEADER_GENERATED" "$ENGINE_OUT_DIR/meow_core.h"

refuse_if_symlink "$ENGINE_OUT_DIR/link-flags.txt"
TMP_FLAGS="$ENGINE_OUT_DIR/link-flags.txt.tmp.$$"
printf '%s\n' "$LINK_FLAGS_STR" > "$TMP_FLAGS"
if [[ -f "$ENGINE_OUT_DIR/link-flags.txt" ]] && cmp -s "$TMP_FLAGS" "$ENGINE_OUT_DIR/link-flags.txt"; then
    rm -f "$TMP_FLAGS"
else
    mv "$TMP_FLAGS" "$ENGINE_OUT_DIR/link-flags.txt"
fi

# Sanity-check architecture and required exported C symbols (upstream + overlay).
ARCH_INFO="$(xcrun lipo -info "$ENGINE_OUT_DIR/libmeow_core.a")"
if [[ "$ARCH_INFO" != *"$EXPECTED_MACHO_ARCH"* ]]; then
    echo "error: unexpected archive architecture: $ARCH_INFO (expected $EXPECTED_MACHO_ARCH)" >&2
    exit 1
fi

DEFINED_SYMS="$( (xcrun nm -gU "$ENGINE_OUT_DIR/libmeow_core.a" 2>/dev/null || true) | awk '$2 == "T" && $3 ~ /^_(meow|dingo)_/ { print $3 }' )"
for sym in \
    _meow_core_init \
    _meow_core_set_home_dir \
    _meow_string_free \
    _meow_patch_config \
    _meow_engine_validate_config \
    _meow_engine_start \
    _meow_engine_reload \
    _meow_engine_stop \
    _meow_engine_test_dns \
    _meow_tun_start \
    _meow_tun_ingest \
    _meow_tun_stop_blocking \
    _meow_tun_health_probe \
    _dingo_enable_diagnostics \
    _dingo_recent_diagnostics \
    _dingo_recent_flows \
    _dingo_set_resource_source \
    _dingo_clear_resource_source \
    _dingo_probe; do
    if ! grep -qx "$sym" <<< "$DEFINED_SYMS"; then
        echo "error: required symbol missing from libmeow_core.a: $sym" >&2
        exit 1
    fi
done

echo "==> Built engine artifacts:"
echo "    lib:   $ENGINE_OUT_DIR/libmeow_core.a ($(du -h "$ENGINE_OUT_DIR/libmeow_core.a" | awk '{print $1}'), $EXPECTED_MACHO_ARCH)"
echo "    hdr:   $ENGINE_OUT_DIR/meow_core.h"
echo "    flags: $ENGINE_OUT_DIR/link-flags.txt -> $(cat "$ENGINE_OUT_DIR/link-flags.txt")"
