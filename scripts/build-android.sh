#!/usr/bin/env bash
set -euo pipefail

# Build the Dingo Android app (net.xvv.dingo, debug: net.xvv.dingo.debug).
#
# Usage:
#   scripts/build-android.sh debug            Gradle :app:assembleDebug  (arm64-v8a + x86_64)
#   scripts/build-android.sh release          Gradle :app:assembleRelease (arm64-v8a) + dist copy + checks
#   scripts/build-android.sh check-apk <apk>  16 KiB page-size / zip alignment / signature checks
#   scripts/build-android.sh env              Print the resolved toolchain configuration
#
# Steps Gradle runs through this script (also usable by hand):
#   scripts/build-android.sh nsh-java   --out DIR            NSH 0.10.0 Java runtime, from the crate Cargo.lock pins
#   scripts/build-android.sh nsh-bundle --out DIR            Mobile.tsx release bytecode bundle -> DIR/nsh/
#   scripts/build-android.sh rust --out DIR --abis A,B --profile release|dev
#                                                            libdingo_android.so -> DIR/<abi>/libnsh.so
#
# Release signing comes only from the environment (never from the repository, never the debug key):
#   DINGO_ANDROID_KEYSTORE, DINGO_ANDROID_STORE_PASSWORD, DINGO_ANDROID_KEY_ALIAS, [DINGO_ANDROID_KEY_PASSWORD]
# Without them `release` fails, unless DINGO_ANDROID_ALLOW_UNSIGNED=1 (CI): the result is then an unsigned,
# uninstallable *-unsigned-ci.apk whose versionName ends in -ci-unsigned and which is not a release.
#
# Other environment:
#   ANDROID_HOME                      SDK (default ~/Library/Android/sdk)
#   DINGO_ANDROID_NDK_VERSION         default 27.1.12297006
#   CARGO_TARGET_DIR                  default <repo>/target/android/cargo
#   DINGO_ANDROID_CARGO_JOBS          default 2
#   DINGO_ANDROID_RUST_PROFILE        release (default) | dev
#   DINGO_ANDROID_EMBED_SERVER        true to compile DINGO_API_URL / DINGO_CONFIG_KEY in (default: never embedded)
#   DINGO_UPDATE_KEY                  public key of the signed update feed (BuildConfig.UPDATE_PUBLIC_KEY)
#   DINGO_ANDROID_RUNTIME_MANIFEST    default <repo>/platform/android/runtime/Cargo.toml

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
ANDROID_DIR="$REPO_ROOT/platform/android"

export PATH="${HOME:-}/.cargo/bin:${HOME:-}/.local/bin:$PATH:/opt/homebrew/bin"

NDK_VERSION="${DINGO_ANDROID_NDK_VERSION:-27.1.12297006}"
export ANDROID_HOME="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}}"
export ANDROID_SDK_ROOT="$ANDROID_HOME"
NDK_HOME="$ANDROID_HOME/ndk/$NDK_VERSION"
CARGO_JOBS="${DINGO_ANDROID_CARGO_JOBS:-2}"
RUNTIME_MANIFEST="${DINGO_ANDROID_RUNTIME_MANIFEST:-$ANDROID_DIR/runtime/Cargo.toml}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target/android/cargo}"
NSH_VERSION_PIN="0.10.0"

die() { echo "error: $*" >&2; exit 1; }

verify_capabilities() {
    local target="$1" artifact="$2"
    python3 -I "$REPO_ROOT/scripts/capabilities-ci/verify-capabilities.py" \
        "$artifact" --target "$target" --nsh-json "$REPO_ROOT/nsh.json" --if-declared
}

ndk_bin() {
    local tag
    case "$(uname -s)-$(uname -m)" in
        Darwin-*) tag=darwin-x86_64 ;;
        Linux-x86_64) tag=linux-x86_64 ;;
        *) die "unsupported build host $(uname -s)-$(uname -m)" ;;
    esac
    local bin="$NDK_HOME/toolchains/llvm/prebuilt/$tag/bin"
    [[ -d "$bin" ]] || die "NDK $NDK_VERSION not found at $NDK_HOME (install it with sdkmanager)"
    echo "$bin"
}

abi_triple() {
    case "$1" in
        arm64-v8a) echo aarch64-linux-android ;;
        x86_64) echo x86_64-linux-android ;;
        *) die "unsupported ABI $1 (arm64-v8a release; arm64-v8a and x86_64 debug)" ;;
    esac
}

json_value() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$@"; }

product_version() { json_value "$REPO_ROOT/nsh.json" version; }
product_build() { json_value "$REPO_ROOT/nsh.json" build; }

require_nsh_pin() {
    local pin
    pin="$(json_value "$REPO_ROOT/nsh.json" nsh)"
    [[ "$pin" == "=$NSH_VERSION_PIN" ]] || die "nsh.json pins nsh $pin; platform/android is written against =$NSH_VERSION_PIN"
    local cli
    cli="$(nsh --version 2>/dev/null | awk '{print $2}')" || die "nsh CLI not found"
    [[ "$cli" == "$NSH_VERSION_PIN" ]] || die "nsh CLI is $cli; install $NSH_VERSION_PIN (nsh.json pins =$NSH_VERSION_PIN)"
}

# ---------------------------------------------------------------------------------------------------------
# nsh-java: the Java half of NSH, from the exact nsh-platform-android crate the Rust runtime links.
# ---------------------------------------------------------------------------------------------------------
nsh_platform_dir() {
    [[ -f "$RUNTIME_MANIFEST" ]] || die "missing $RUNTIME_MANIFEST"
    [[ -f "$(dirname "$RUNTIME_MANIFEST")/Cargo.lock" ]] || die "missing Cargo.lock next to $RUNTIME_MANIFEST (builds are --locked)"
    cargo fetch --locked --manifest-path "$RUNTIME_MANIFEST" --target aarch64-linux-android >&2
    cargo metadata --format-version 1 --locked --filter-platform aarch64-linux-android \
        --manifest-path "$RUNTIME_MANIFEST" |
        python3 -I -c '
import json, sys
from pathlib import Path
packages = [p for p in json.load(sys.stdin)["packages"] if p["name"] == "nsh-platform-android"]
if len(packages) != 1:
    sys.exit("expected exactly one nsh-platform-android in the runtime dependency graph, found %d" % len(packages))
package = packages[0]
if package["version"] != sys.argv[1]:
    sys.exit("nsh-platform-android is %s, expected %s" % (package["version"], sys.argv[1]))
print(Path(package["manifest_path"]).parent)
' "$NSH_VERSION_PIN"
}

cmd_nsh_java() {
    local out=""
    while [[ $# -gt 0 ]]; do case "$1" in --out) out="$2"; shift 2 ;; *) die "unknown option $1" ;; esac; done
    [[ -n "$out" ]] || die "nsh-java needs --out DIR"
    local crate
    crate="$(nsh_platform_dir)"
    [[ -d "$crate/java/com/longbridge/nsh" ]] || die "no NSH Java sources in $crate"
    mkdir -p "$out"
    rm -rf "$out/com/longbridge/nsh" "$out/org/rustls/platformverifier"
    cp -R "$crate/java/." "$out/"
    # The Java and the JNI exports must be the same version: record what was copied.
    echo "==> NSH Java $NSH_VERSION_PIN from $crate -> $out ($(find "$out" -name '*.java' | wc -l | tr -d ' ') files)"
}

# ---------------------------------------------------------------------------------------------------------
# nsh-bundle: Mobile.tsx -> release bytecode bundle (isolated copy, like scripts/build-ios.sh).
# ---------------------------------------------------------------------------------------------------------
cmd_nsh_bundle() (
    local out=""
    while [[ $# -gt 0 ]]; do case "$1" in --out) out="$2"; shift 2 ;; *) die "unknown option $1" ;; esac; done
    [[ -n "$out" ]] || die "nsh-bundle needs --out DIR"
    local bundle="$out/nsh"
    require_nsh_pin
    stage="$(mktemp -d "${TMPDIR:-/tmp}/dingo-android-nsh.XXXXXXXX")"
    trap 'rm -rf "$stage"' EXIT
    echo "==> Building NSH TSX release bundle (isolated copy)"
    python3 -I - "$REPO_ROOT" "$stage" <<'PY'
import os, shutil, sys

src_root, dst_root = sys.argv[1], sys.argv[2]
files = ["Mobile.tsx", "nsh.json", "nsh.lock", "tsconfig.json", "package.json"]
# `nsh build` describes the app's native module with a host build of ext/dingo-native, which needs the
# workspace crates and (on macOS) the Apple host sources its build.rs looks for.
dirs = ["src", "locales", "assets", "ext/dingo-native", "crates", "platform/apple", "platform/macos"]
heavy = {"target", ".git", ".nsh", "node_modules", "DerivedData", "build", ".gradle"}
for rel in files:
    s = os.path.join(src_root, rel)
    if os.path.isfile(s):
        d = os.path.join(dst_root, rel)
        os.makedirs(os.path.dirname(d), exist_ok=True)
        shutil.copy2(s, d)
for rel in dirs:
    s = os.path.join(src_root, rel)
    if os.path.isdir(s):
        shutil.copytree(s, os.path.join(dst_root, rel), ignore=lambda _d, names: [n for n in names if n in heavy], dirs_exist_ok=True)
PY
    (
        cd "$stage"
        # Never bake operator/updater defaults into the bundle; the host build decides separately.
        unset DINGO_API_URL DINGO_CONFIG_KEY DINGO_UPDATE_URL DINGO_UPDATE_KEY
        export CARGO_TARGET_DIR="${DINGO_ANDROID_NSH_HOST_TARGET_DIR:-$REPO_ROOT/target/android/nsh-host-cargo}"
        export CARGO_BUILD_JOBS="$CARGO_JOBS"
        nsh check Mobile.tsx
        nsh build Mobile.tsx --release --out "$stage/out"
    )
    [[ -f "$stage/out/bundle.nshc" ]] || die "nsh build did not produce bundle.nshc"
    verify_capabilities nsh "$stage/out" || die "packaged capabilities do not match nsh.json"
    rm -rf "$bundle"
    mkdir -p "$bundle"
    cp "$stage/out/bundle.nshc" "$bundle/bundle.nshc"
    [[ -f "$stage/out/capabilities.json" ]] && cp "$stage/out/capabilities.json" "$bundle/capabilities.json"
    if [[ -d "$stage/out/assets" ]]; then
        cp -R "$stage/out/assets" "$bundle/assets"
        # The desktop updater feed must never reach a mobile bundle (Android updates through update/).
        rm -f "$bundle/assets/nsh-updater.json"
    fi
    python3 -I - "$REPO_ROOT/nsh.json" "$bundle/app.json" <<'PY'
import json, sys

app = json.load(open(sys.argv[1]))
manifest = {
    "id": app["id"],
    "name": app["name"],
    "schemes": app["schemes"],
    "version": app["version"],
    "build": app["build"],
    "nsh": app["nsh"].lstrip("="),
}
with open(sys.argv[2], "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")
PY
    [[ -f "$out/nsh/bundle.nshc" && -f "$out/nsh/app.json" ]] || die "incomplete NSH bundle in $out/nsh"
    echo "==> NSH bundle -> $out/nsh"
)

# ---------------------------------------------------------------------------------------------------------
# rust: libdingo_android.so, shipped as libnsh.so (NSH's Java runs System.loadLibrary("nsh")).
# ---------------------------------------------------------------------------------------------------------
check_elf() {
    local so="$1" bin="$2"
    local readelf="$bin/llvm-readelf" nm="$bin/llvm-nm"
    # Every PT_LOAD segment must be aligned to at least 16 KiB (0x4000) for 16 KiB page devices.
    local bad
    bad="$("$readelf" -lW "$so" | awk '$1=="LOAD" { print $NF }' | grep -vE '^0x(4000|8000|10000|20000|40000|100000|200000)$' || true)"
    [[ -z "$bad" ]] || die "$so has PT_LOAD alignment below 16 KiB: $bad"
    local exports
    exports="$("$nm" -D --defined-only "$so")"
    for symbol in JNI_OnLoad Java_com_longbridge_nsh_Native_create Java_net_xvv_dingo_Native_init; do
        grep -q " $symbol\$" <<<"$exports" || die "$so does not export $symbol"
    done
}

cmd_rust() {
    local out="" abis="arm64-v8a" profile="${DINGO_ANDROID_RUST_PROFILE:-release}"
    while [[ $# -gt 0 ]]; do case "$1" in
        --out) out="$2"; shift 2 ;;
        --abis) abis="$2"; shift 2 ;;
        --profile) profile="$2"; shift 2 ;;
        *) die "unknown option $1" ;;
    esac; done
    [[ -n "$out" ]] || die "rust needs --out DIR"
    [[ "$profile" == release || "$profile" == dev ]] || die "profile must be release or dev"
    [[ -f "$RUNTIME_MANIFEST" ]] || die "missing $RUNTIME_MANIFEST"
    local bin
    bin="$(ndk_bin)"

    local profile_args=() profile_dir=debug
    if [[ "$profile" == release ]]; then profile_args=(--release); profile_dir=release; fi

    # Embedded server defaults only when asked, exactly like the iOS build: ambient values never leak in.
    # Host-side include/library search paths (Nix, Homebrew OpenMP, Xcode SDK) must not leak into the NDK build:
    # bindgen would find the host's headers or none at all.
    local scrub=(-u CPATH -u LIBRARY_PATH -u C_INCLUDE_PATH -u CPLUS_INCLUDE_PATH -u OBJC_INCLUDE_PATH
        -u NIX_LDFLAGS -u NIX_CFLAGS_COMPILE -u OpenMP_ROOT -u SDKROOT -u MACOSX_DEPLOYMENT_TARGET
        -u DYLD_LIBRARY_PATH -u DYLD_FALLBACK_LIBRARY_PATH)
    local embed=(env "${scrub[@]}" -u DINGO_API_URL -u DINGO_CONFIG_KEY)
    if [[ "${DINGO_ANDROID_EMBED_SERVER:-false}" == "true" ]]; then
        [[ -n "${DINGO_API_URL:-}" && -n "${DINGO_CONFIG_KEY:-}" ]] || die "DINGO_ANDROID_EMBED_SERVER=true needs DINGO_API_URL and DINGO_CONFIG_KEY"
        embed=(env "${scrub[@]}")
    fi

    mkdir -p "$out"
    rm -f "$out/arm64-v8a/libnsh.so" "$out/x86_64/libnsh.so"
    if [[ -x "$ANDROID_HOME/cmake/3.22.1/bin/cmake" ]]; then
        export PATH="$ANDROID_HOME/cmake/3.22.1/bin:$PATH"
    fi
    local abi
    IFS=',' read -r -a abi_list <<<"$abis"
    for abi in "${abi_list[@]}"; do
        local triple upper cc
        triple="$(abi_triple "$abi")"
        upper="$(tr '[:lower:]-' '[:upper:]_' <<<"$triple")"
        cc="$bin/${triple}29-clang"
        [[ -x "$cc" ]] || die "missing NDK compiler $cc"
        local dest="$out/$abi"
        echo "==> cargo build $profile for $triple (jobs=$CARGO_JOBS, target dir $CARGO_TARGET_DIR)"
        # cmake-rs and the NDK toolchain can inherit Apple CMake defaults on macOS,
        # even though the compiler target is Android. Keep the toolchain explicit and
        # clear those host-only variables before boring-sys configures BoringSSL.
        local cmake_toolchain="$CARGO_TARGET_DIR/$triple/android-toolchain.cmake"
        mkdir -p "$(dirname "$cmake_toolchain")"
        cat > "$cmake_toolchain" <<EOF
set(CMAKE_SYSTEM_NAME Android CACHE STRING "" FORCE)
set(CMAKE_SYSTEM_VERSION 29 CACHE STRING "" FORCE)
set(CMAKE_ANDROID_ARCH_ABI $abi CACHE STRING "" FORCE)
set(CMAKE_ANDROID_STL_TYPE c++_shared CACHE STRING "" FORCE)
set(CMAKE_C_COMPILER "$cc" CACHE FILEPATH "" FORCE)
set(CMAKE_CXX_COMPILER "$bin/${triple}29-clang++" CACHE FILEPATH "" FORCE)
set(CMAKE_ASM_COMPILER "$cc" CACHE FILEPATH "" FORCE)
set(CMAKE_OSX_ARCHITECTURES "" CACHE STRING "" FORCE)
set(CMAKE_OSX_SYSROOT "" CACHE PATH "" FORCE)
set(CMAKE_OSX_DEPLOYMENT_TARGET "" CACHE STRING "" FORCE)
EOF
        # One RUSTFLAGS source for the whole graph: 16 KiB pages everywhere, reproducible paths.
        local flags="-C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-z,common-page-size=16384"
        flags="$flags --remap-path-prefix=$REPO_ROOT=/dingo --remap-path-prefix=$HOME/.cargo=/cargo"
        "${embed[@]}" \
            CMAKE_TOOLCHAIN_FILE="$cmake_toolchain" \
            "CARGO_TARGET_${upper}_LINKER=$cc" \
            "CARGO_TARGET_${upper}_RUSTFLAGS=$flags" \
            "BINDGEN_EXTRA_CLANG_ARGS_${triple//-/_}=--sysroot=$bin/../sysroot --target=${triple}29" \
            "CC_${triple//-/_}=$cc" "CXX_${triple//-/_}=$bin/${triple}29-clang++" \
            "AR_${triple//-/_}=$bin/llvm-ar" \
            ANDROID_NDK_HOME="$NDK_HOME" ANDROID_NDK_ROOT="$NDK_HOME" \
            cargo build ${profile_args[@]+"${profile_args[@]}"} --locked --jobs "$CARGO_JOBS" \
                --manifest-path "$RUNTIME_MANIFEST" --target "$triple"
        local so="$CARGO_TARGET_DIR/$triple/$profile_dir/libdingo_android.so"
        [[ -f "$so" ]] || die "expected $so"
        check_elf "$so" "$bin"
        mkdir -p "$dest"
        cp "$so" "$dest/libnsh.so"
        local cxx_shared="$bin/../sysroot/usr/lib/${triple}/libc++_shared.so"
        [[ -f "$cxx_shared" ]] || die "missing Android libc++ runtime $cxx_shared"
        cp "$cxx_shared" "$dest/libc++_shared.so"
        echo "==> $abi: $(wc -c <"$dest/libnsh.so" | tr -d ' ') bytes -> $dest/libnsh.so"
    done
}

# ---------------------------------------------------------------------------------------------------------
# APK checks and Gradle front ends.
# ---------------------------------------------------------------------------------------------------------
build_tools_dir() {
    local latest
    latest="$(ls -1 "$ANDROID_HOME/build-tools" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1)"
    [[ -n "$latest" ]] || die "no Android build-tools in $ANDROID_HOME"
    echo "$ANDROID_HOME/build-tools/$latest"
}

cmd_check_apk() {
    local apk="${1:-}"
    [[ -f "$apk" ]] || die "usage: build-android.sh check-apk <apk>"
    verify_capabilities android "$apk" || die "APK capabilities do not match nsh.json"
    local tools bin
    tools="$(build_tools_dir)"
    bin="$(ndk_bin)"
    # Uncompressed native libraries stored at 16 KiB zip alignment.
    "$tools/zipalign" -c -P 16 -v 4 "$apk" >/dev/null || die "$apk is not 16 KiB zip aligned for native libraries"
    local tmp
    tmp="$(mktemp -d -t dingo-apk.XXXXXX)"
    trap 'rm -rf "$tmp"' RETURN
    unzip -q -o "$apk" 'lib/*' -d "$tmp" || true
    local found=0 so
    while IFS= read -r so; do
        found=1
        local bad
        bad="$("$bin/llvm-readelf" -lW "$so" | awk '$1=="LOAD" { print $NF }' | grep -vE '^0x(4000|8000|10000|20000|40000|100000|200000)$' || true)"
        [[ -z "$bad" ]] || die "$so in the APK has PT_LOAD alignment below 16 KiB: $bad"
    done < <(find "$tmp/lib" -name '*.so' 2>/dev/null)
    [[ "$found" == 1 ]] || die "$apk contains no native libraries"
    echo "==> $apk: native libraries are 16 KiB aligned"
    rm -rf "$tmp"
    trap - RETURN
}

gradle() {
    (cd "$ANDROID_DIR" && ./gradlew --max-workers=2 "$@")
}

cmd_debug() {
    gradle :app:assembleDebug
    echo "==> $ANDROID_DIR/app/build/outputs/apk/debug/"
}

cmd_release() {
    local version signed=0
    version="$(product_version)"
    if [[ -n "${DINGO_ANDROID_KEYSTORE:-}" && -n "${DINGO_ANDROID_STORE_PASSWORD:-}" && -n "${DINGO_ANDROID_KEY_ALIAS:-}" ]]; then signed=1; fi
    gradle :app:assembleRelease
    local dist="$REPO_ROOT/target/android/dist"
    mkdir -p "$dist"
    local out="$ANDROID_DIR/app/build/outputs/apk/release"
    local tools
    tools="$(build_tools_dir)"
    if [[ "$signed" == 1 ]]; then
        local apk="$out/app-release.apk"
        [[ -f "$apk" ]] || die "signed build did not produce $apk"
        "$tools/apksigner" verify --min-sdk-version 29 "$apk" >/dev/null || die "apksigner rejected $apk"
        cmd_check_apk "$apk"
        local final="$dist/Dingo-$version-android-arm64-v8a.apk"
        cp "$apk" "$final"
        echo "==> signed release: $final"
    else
        local apk="$out/app-release-unsigned.apk"
        [[ -f "$apk" ]] || die "unsigned build did not produce $apk"
        if "$tools/apksigner" verify "$apk" >/dev/null 2>&1; then die "an unsigned CI build verified as signed"; fi
        cmd_check_apk "$apk"
        local final="$dist/Dingo-$version-android-arm64-v8a-unsigned-ci.apk"
        cp "$apk" "$final"
        echo "==> UNSIGNED CI ARTIFACT (not a release, cannot be installed): $final"
    fi
}

cmd_env() {
    echo "repo=$REPO_ROOT"
    echo "android_home=$ANDROID_HOME ndk=$NDK_HOME"
    echo "cargo=$(command -v cargo) target_dir=$CARGO_TARGET_DIR jobs=$CARGO_JOBS"
    echo "runtime_manifest=$RUNTIME_MANIFEST"
    echo "product_version=$(product_version) build=$(product_build) nsh=$NSH_VERSION_PIN"
}

case "${1:-}" in
    nsh-java) shift; cmd_nsh_java "$@" ;;
    nsh-bundle) shift; cmd_nsh_bundle "$@" ;;
    rust) shift; cmd_rust "$@" ;;
    check-apk) shift; cmd_check_apk "$@" ;;
    debug) shift; cmd_debug "$@" ;;
    release) shift; cmd_release "$@" ;;
    env) shift; cmd_env "$@" ;;
    -h|--help|help|"") sed -n '4,36p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' ;;
    *) die "unknown command $1 (see --help)" ;;
esac
