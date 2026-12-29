#!/usr/bin/env bash
set -euo pipefail

# Compile and run macOS ObjC host bridge + PacketTunnel extension unit tests
# and packaging pipeline checks (without invoking nsh, real signing identities,
# real provisioning profiles, or changing system networking).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

unset IPHONEOS_DEPLOYMENT_TARGET TVOS_DEPLOYMENT_TARGET \
      LIBRARY_PATH CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH \
      DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH \
      NIX_LDFLAGS NIX_CFLAGS_COMPILE

SDK_PATH="$(xcrun --sdk macosx --show-sdk-path)"
CLANG="$(xcrun --sdk macosx --find clang)"
ARCH="$(uname -m)"

PACKAGING_ONLY=0
HEADER_DIR="${DINGO_ENGINE_HEADER_DIR:-}"

usage() {
    cat <<'EOF'
Usage: scripts/test-macos.sh [--packaging-only] [engine-header-dir]

Options:
  --packaging-only   Run plist/script lints and packaging/profile/otool/output-safety
                     checks without compiling ObjC unit tests or real-engine smoke.
  -h, --help         Show this help
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --packaging-only) PACKAGING_ONLY=1; shift ;;
        -h|--help)        usage; exit 0 ;;
        -*)               echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
        *)
            if [[ -z "$HEADER_DIR" ]]; then
                HEADER_DIR="$1"
                shift
            else
                echo "error: unexpected positional argument: $1" >&2
                usage >&2
                exit 2
            fi
            ;;
    esac
done

if [[ -z "$HEADER_DIR" && -f "$REPO_ROOT/target/engine/meow_core.h" ]]; then
    HEADER_DIR="$REPO_ROOT/target/engine"
fi

if [[ "$PACKAGING_ONLY" -eq 0 && -z "$HEADER_DIR" ]]; then
    echo "error: meow_core.h not found in target/engine; run scripts/build-engine.sh or pass header dir as arg 1 (or DINGO_ENGINE_HEADER_DIR)" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d -t dingo-macos-tests)"
trap 'rm -rf "$WORK_DIR"' EXIT

if [[ "$PACKAGING_ONLY" -eq 0 ]]; then
    echo "[test-macos] 1/5 Strict -Werror compile check for DingoHost.m + TunnelExtension/*.m..."
    "$CLANG" -c \
        -arch "$ARCH" \
        -isysroot "$SDK_PATH" \
        -mmacosx-version-min=12.0 \
        -fobjc-arc -fblocks \
        -Wall -Wextra -Werror \
        "$REPO_ROOT/platform/macos/DingoHost.m" \
        -o "$WORK_DIR/DingoHost.o"

    for src in "$REPO_ROOT"/platform/macos/TunnelExtension/*.m; do
        base="$(basename "$src" .m)"
        "$CLANG" -c \
            -arch "$ARCH" \
            -isysroot "$SDK_PATH" \
            -mmacosx-version-min=14.0 \
            -fobjc-arc -fblocks \
            -Wall -Wextra -Werror \
            -I"$HEADER_DIR" \
            -I"$REPO_ROOT/platform/macos" \
            -I"$REPO_ROOT/platform/macos/TunnelExtension" \
            "$src" \
            -o "$WORK_DIR/${base}.o"
    done
fi

echo "[test-macos] 2/5 Lint entitlements, Info.plist template, and shell scripts..."
plutil -lint "$REPO_ROOT/platform/macos/DingoApp.entitlements.plist" >/dev/null
plutil -lint "$REPO_ROOT/platform/macos/DingoApp.adhoc.entitlements.plist" >/dev/null
plutil -lint "$REPO_ROOT/platform/macos/TunnelExtension/DingoTunnel.entitlements.plist" >/dev/null
plutil -lint "$REPO_ROOT/platform/macos/TunnelExtension/DingoTunnel.adhoc.entitlements.plist" >/dev/null
plutil -lint "$REPO_ROOT/platform/macos/TunnelExtension/Info.plist.in" >/dev/null
plutil -lint "$REPO_ROOT/platform/macos/Resources/en.lproj/InfoPlist.strings" >/dev/null
plutil -lint "$REPO_ROOT/platform/macos/Resources/zh-Hans.lproj/InfoPlist.strings" >/dev/null
bash -n "$REPO_ROOT/scripts/build-macos-extension.sh"
bash -n "$REPO_ROOT/scripts/build-ios-engine.sh"
bash -n "$REPO_ROOT/scripts/package-macos.sh"
bash -n "$REPO_ROOT/scripts/test-ios-provider.sh"
bash -n "$REPO_ROOT/scripts/test-macos.sh"
zsh -f -n "$REPO_ROOT/scripts/admin.command"

# Ensure Info.plist.in declares NetworkExtension.NEMachServiceName per Xcode template
# and matches platform/macos/Resources/{en,zh-Hans}.lproj/InfoPlist.strings.
python3 - "$REPO_ROOT/platform/macos/TunnelExtension/Info.plist.in" "$REPO_ROOT/platform/macos/Resources" <<'PY'
import os, plistlib, subprocess, sys
with open(sys.argv[1], "rb") as f:
    pl = plistlib.load(f)
ne = pl.get("NetworkExtension") or {}
assert ne.get("NEMachServiceName") == "@NE_MACH_SERVICE_NAME@", f"unexpected NEMachServiceName: {ne!r}"
providers = ne.get("NEProviderClasses") or {}
assert providers.get("com.apple.networkextension.packet-tunnel") == "DingoPacketTunnelProvider"

res_dir = sys.argv[2]
def read_strings(loc: str) -> dict:
    p = os.path.join(res_dir, f"{loc}.lproj", "InfoPlist.strings")
    raw = subprocess.check_output(["plutil", "-convert", "xml1", "-o", "-", "--", p])
    return plistlib.loads(raw)

en_desc = read_strings("en").get("NSSystemExtensionUsageDescription", "")
zh_desc = read_strings("zh-Hans").get("NSSystemExtensionUsageDescription", "")
assert en_desc and en_desc == pl.get("NSSystemExtensionUsageDescription"), (
    f"en InfoPlist.strings mismatch with Info.plist.in: {en_desc!r} vs {pl.get('NSSystemExtensionUsageDescription')!r}"
)
assert zh_desc and zh_desc != en_desc, f"unexpected zh-Hans description: {zh_desc!r}"
assert any("\u4e00" <= ch <= "\u9fff" for ch in zh_desc), f"zh-Hans description lacks CJK: {zh_desc!r}"
PY

# The host's static Info.plist metadata is declared in nsh.json "macos" and must stay in sync with the
# extension's platform/macos/Resources (package-macos.sh refuses a host that differs).
python3 - "$REPO_ROOT/nsh.json" "$REPO_ROOT/platform/macos/Resources" <<'PY'
import json, os, plistlib, subprocess, sys
with open(sys.argv[1], encoding="utf-8") as f:
    macos = json.load(f)["macos"]
def read_strings(loc: str) -> dict:
    p = os.path.join(sys.argv[2], f"{loc}.lproj", "InfoPlist.strings")
    return plistlib.loads(subprocess.check_output(["plutil", "-convert", "xml1", "-o", "-", "--", p]))
key = "NSSystemExtensionUsageDescription"
assert macos["infoPlistStrings"] == {loc: {key: read_strings(loc)[key]} for loc in ("en", "zh-Hans")}, \
    "nsh.json macos.infoPlistStrings differs from platform/macos/Resources"
assert macos["infoPlist"][key] == read_strings("en")[key], "nsh.json macos.infoPlist differs from en InfoPlist.strings"
assert tuple(int(x) for x in macos["infoPlist"]["LSMinimumSystemVersion"].split(".")) >= (14, 0)
# Dynamic values stay with package-macos.sh, and entitlements/profiles with its signing step.
for dynamic in ("CFBundleIdentifier", "DingoTunnelExtensionBundleIdentifier", "CFBundleLocalizations"):
    assert dynamic not in macos["infoPlist"], f"nsh.json macos.infoPlist must not pin {dynamic}"
assert "entitlements" not in macos, "macos entitlements are derived from provisioning profiles by package-macos.sh"
PY

if [[ "$PACKAGING_ONLY" -eq 0 ]]; then
    echo "[test-macos] 3/5 Build and run Objective-C unit tests..."
    for suite in DingoMacOSTests DingoProviderTests; do
        "$CLANG" -arch "$ARCH" -isysroot "$SDK_PATH" -mmacosx-version-min=14.0 \
            -fobjc-arc -fblocks -Wall -Wextra -Werror \
            -I"$HEADER_DIR" -I"$REPO_ROOT/platform/macos" \
            -I"$REPO_ROOT/platform/macos/TunnelExtension" \
            "$WORK_DIR"/Dingo*.o "$REPO_ROOT/platform/macos/Tests/$suite.m" \
            -framework Foundation -framework NetworkExtension \
            -framework SystemExtensions -framework Network -o "$WORK_DIR/$suite"
        "$WORK_DIR/$suite"
    done

    # Run iOS PacketTunnelProvider & mobile-mode unit tests + dual-SDK strict checks via shared script.
    if [[ -f "$REPO_ROOT/platform/ios/TunnelExtension/Tests/DingoIOSProviderTests.m" ]]; then
        "$REPO_ROOT/scripts/test-ios-provider.sh" "$HEADER_DIR"
    fi
fi

echo "[test-macos] 4/5 Test build-macos-extension.sh & package-macos.sh (unsigned, adhoc, profiles, otool, safe output)..."

# Prepare synthetic host .app (with LSMinimumSystemVersion=14.0, matching NSH).
SYNTH_APP="$WORK_DIR/in/Dingo.app"
mkdir -p "$SYNTH_APP/Contents/MacOS"
cat > "$WORK_DIR/host_main.c" <<'EOF'
int main(void) { return 0; }
EOF
"$CLANG" -arch "$ARCH" -isysroot "$SDK_PATH" -mmacosx-version-min=14.0 \
    "$WORK_DIR/host_main.c" -o "$SYNTH_APP/Contents/MacOS/Dingo"
# The host as `nsh package` writes it: static metadata from nsh.json (id, version, build, macos.infoPlist,
# macos.infoPlistStrings, locales); package-macos.sh only adds the bundle IDs and minimum version.
python3 - "$REPO_ROOT/nsh.json" "$SYNTH_APP" <<'PY'
import json, os, plistlib, runpy, sys
from pathlib import Path
verifier = Path(sys.argv[1]).parent / "scripts/capabilities-ci/verify-capabilities.py"
expected = runpy.run_path(str(verifier))["expected_capabilities"]
resources = Path(sys.argv[2]) / "Contents/Resources/nsh"
resources.mkdir(parents=True)
(resources / "capabilities.json").write_text(json.dumps(expected(sys.argv[1])))
with open(sys.argv[1], encoding="utf-8") as f:
    app = json.load(f)
root = sys.argv[2]
macos = app["macos"]
langs = ["en", "zh"]
for lang in macos["infoPlistStrings"]:
    if lang not in langs:
        langs.append(lang)
pl = {
    "CFBundleDevelopmentRegion": "en",
    "CFBundleExecutable": "Dingo",
    "CFBundleIdentifier": app["id"],
    "CFBundleLocalizations": langs,
    "CFBundleName": "Dingo",
    "CFBundlePackageType": "APPL",
    "CFBundleShortVersionString": app["version"],
    "CFBundleVersion": str(app["build"]),
    **macos["infoPlist"],
}
with open(os.path.join(root, "Contents", "Info.plist"), "wb") as f:
    plistlib.dump(pl, f, fmt=plistlib.FMT_XML, sort_keys=True)
for lang, strings in macos["infoPlistStrings"].items():
    lproj = os.path.join(root, "Contents", "Resources", f"{lang}.lproj")
    os.makedirs(lproj)
    with open(os.path.join(lproj, "InfoPlist.strings"), "w", encoding="utf-8") as f:
        for key, value in sorted(strings.items()):
            f.write(f'"{key}" = "{value}";\n')
PY

# Determine how to obtain the system extension for packaging tests.
PKG_EXT_ARGS=()
if [[ -f "$REPO_ROOT/target/engine/libmeow_core.a" && -f "$REPO_ROOT/target/engine/meow_core.h" && "$PACKAGING_ONLY" -eq 0 ]]; then
    echo "[test-macos] Using REAL target/engine/libmeow_core.a for packaging check!"
    PKG_EXT_ARGS=(--engine-dir "$REPO_ROOT/target/engine" --skip-engine-build)
elif [[ -n "$HEADER_DIR" && -f "$HEADER_DIR/meow_core.h" && "$PACKAGING_ONLY" -eq 0 ]]; then
    echo "[test-macos] (target/engine/libmeow_core.a not present; linking synthetic stub libmeow_core.a)"
    ENGINE_TEST_DIR="$WORK_DIR/mock-engine"
    mkdir -p "$ENGINE_TEST_DIR"
    cp "$HEADER_DIR/meow_core.h" "$ENGINE_TEST_DIR/meow_core.h"
    cat > "$ENGINE_TEST_DIR/stub.c" <<'EOF'
#include "meow_core.h"
void meow_core_init(void) {}
void meow_core_log(int level, const char *msg) { (void)level; (void)msg; }
void meow_core_set_home_dir(const char *dir) { (void)dir; }
const char *meow_core_last_error(void) { return ""; }
int meow_engine_start(const char *config_path) { (void)config_path; return 0; }
void meow_engine_stop(void) {}
int meow_engine_is_running(void) { return 0; }
int meow_engine_reload(const char *config_path) { (void)config_path; return 0; }
int meow_engine_validate_config(const char *yaml, int len) { (void)yaml; (void)len; return 0; }
int64_t meow_active_tcp_conns(void) { return 0; }
int64_t meow_tun_requests(void) { return 0; }
void meow_engine_traffic(int64_t *u, int64_t *d) { if (u) *u = 0; if (d) *d = 0; }
int meow_engine_set_network_kind(int k) { (void)k; return 0; }
void meow_traffic_set_time_zone(int32_t o, int64_t n, int32_t no) { (void)o; (void)n; (void)no; }
int meow_patch_config(const char *s, int m, int a, int d, char *o, int c) {
    (void)s; (void)m; (void)a; (void)d; if (o && c > 0) o[0] = '\0'; return 0;
}
int meow_tun_start(void *ctx, MeowWritePacket cb) { (void)ctx; (void)cb; return 0; }
int meow_tun_ingest(const uint8_t *d, uintptr_t l) { (void)d; (void)l; return 0; }
void meow_tun_stop(void) {}
void meow_tun_stop_blocking(void) {}
int meow_tun_health_probe(const char *s, const char *d, int t) { (void)s; (void)d; (void)t; return 0; }
int meow_tun_set_block_http3(int e) { (void)e; return 0; }
int meow_tun_set_ipv6_enabled(int e) { (void)e; return 0; }
int meow_tun_close_all_tcp_flows(void) { return 0; }
int meow_tun_set_tcp_first_payload_wait_ms(int ms) { (void)ms; return 0; }
int meow_tun_set_udp_first_reply_deadline_ms(int ms) { (void)ms; return 0; }
int meow_tun_set_tcp_idle_ttl_ms(int ms) { (void)ms; return 0; }
uint64_t meow_resident_bytes(void) { return 0; }
void meow_string_free(char *s) { (void)s; }
void dingo_enable_diagnostics(int enabled) { (void)enabled; }
char *dingo_recent_diagnostics(void) { return 0; }
char *dingo_recent_flows(void) { return 0; }
int dingo_set_resource_source(const char *s, const char *u, const char *t) { (void)s; (void)u; (void)t; return 0; }
void dingo_clear_resource_source(void) {}
char *dingo_probe(const char *request, long long revision) { (void)request; (void)revision; return 0; }
EOF
    "$CLANG" -c -arch "$ARCH" -isysroot "$SDK_PATH" -mmacosx-version-min=14.0 \
        -I"$ENGINE_TEST_DIR" "$ENGINE_TEST_DIR/stub.c" -o "$ENGINE_TEST_DIR/stub.o"
    ar rcs "$ENGINE_TEST_DIR/libmeow_core.a" "$ENGINE_TEST_DIR/stub.o"
    : > "$ENGINE_TEST_DIR/link-flags.txt"
    PKG_EXT_ARGS=(--engine-dir "$ENGINE_TEST_DIR" --skip-engine-build)
else
    # --packaging-only: build a minimal synthetic .systemextension bundle (independent of ObjC/engine symbols).
    SYNTH_EXT="$WORK_DIR/synth-ext/net.xvv.dingo.tunnel.systemextension"
    mkdir -p "$SYNTH_EXT/Contents/MacOS"
    "$CLANG" -arch "$ARCH" -isysroot "$SDK_PATH" -mmacosx-version-min=14.0 \
        "$WORK_DIR/host_main.c" -o "$SYNTH_EXT/Contents/MacOS/DingoTunnel"
    python3 - "$REPO_ROOT/platform/macos/TunnelExtension/Info.plist.in" "$SYNTH_EXT/Contents/Info.plist" <<'PY'
import sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    text = f.read()
text = (
    text.replace("@EXT_BUNDLE_ID@", "net.xvv.dingo.tunnel")
        .replace("@APP_VERSION@", "1.0.0")
        .replace("@APP_BUILD@", "1")
        .replace("@MIN_MACOS_VERSION@", "14.0")
        .replace("@NE_MACH_SERVICE_NAME@", "net.xvv.dingo.DingoTunnel")
)
with open(sys.argv[2], "w", encoding="utf-8") as f:
    f.write(text)
PY
    PKG_EXT_ARGS=(--extension-bundle "$SYNTH_EXT" --skip-engine-build)
fi

# 4a. Test unsigned local packaging + host LSMinimumSystemVersion >= 14.0 preservation + LIBRARY_PATH/CPATH scrubbing.
OUT_UNSIGNED="$WORK_DIR/out/Dingo-unsigned.app"
LIBRARY_PATH="/nonexistent/nix/lib" CPATH="/nonexistent/nix/include" \
    "$REPO_ROOT/scripts/package-macos.sh" \
    --app "$SYNTH_APP" \
    --output "$OUT_UNSIGNED" \
    --min-macos 13.0 \
    "${PKG_EXT_ARGS[@]}" \
    --unsigned

test -x "$OUT_UNSIGNED/Contents/Library/SystemExtensions/net.xvv.dingo.tunnel.systemextension/Contents/MacOS/DingoTunnel"
python3 - "$OUT_UNSIGNED" <<'PY'
import os, plistlib, sys
app = sys.argv[1]
with open(os.path.join(app, "Contents", "Info.plist"), "rb") as f:
    host_pl = plistlib.load(f)
assert host_pl["LSMinimumSystemVersion"] == "14.0", f"expected host min 14.0, got {host_pl['LSMinimumSystemVersion']!r}"
ext_plist = os.path.join(app, "Contents", "Library", "SystemExtensions", "net.xvv.dingo.tunnel.systemextension", "Contents", "Info.plist")
with open(ext_plist, "rb") as f:
    ext_pl = plistlib.load(f)
mach = ext_pl["NetworkExtension"]["NEMachServiceName"]
assert mach == "net.xvv.dingo.DingoTunnel", f"unexpected NEMachServiceName: {mach!r}"
PY

# 4b. Test custom bundle-id + ad-hoc signing + safe replacement of existing Dingo bundle.
OUT_ADHOC="$WORK_DIR/out/Dingo-adhoc.app"
"$REPO_ROOT/scripts/package-macos.sh" \
    --app "$SYNTH_APP" \
    --output "$OUT_ADHOC" \
    "${PKG_EXT_ARGS[@]}" \
    --bundle-id com.acme.dingo \
    --sign -

# Run a second time against the same OUT_ADHOC to verify safe stage-and-replace of an existing Dingo bundle.
"$REPO_ROOT/scripts/package-macos.sh" \
    --app "$SYNTH_APP" \
    --output "$OUT_ADHOC" \
    "${PKG_EXT_ARGS[@]}" \
    --bundle-id com.acme.dingo \
    --sign -

test -x "$OUT_ADHOC/Contents/Library/SystemExtensions/com.acme.dingo.tunnel.systemextension/Contents/MacOS/DingoTunnel"

# 4c. Test unsafe --output path rejections (must fail non-zero and preserve existing dirs/files).
expect_fail() {
    local desc="$1"
    shift
    if "$@" >/dev/null 2>&1; then
        echo "FAIL: expected failure for: $desc" >&2
        exit 1
    fi
}

BAD_APP="$WORK_DIR/bad-capabilities.app"
ditto "$SYNTH_APP" "$BAD_APP"
mv "$BAD_APP/Contents/Resources/nsh/capabilities.json" "$BAD_APP/capabilities.json"
expect_fail "capabilities outside packaged nsh directory" \
    "$REPO_ROOT/scripts/package-macos.sh" --app "$BAD_APP" --output "$OUT_UNSIGNED" "${PKG_EXT_ARGS[@]}" --unsigned
echo '{"network":{"hosts":["*"]}}' > "$BAD_APP/Contents/Resources/nsh/capabilities.json"
expect_fail "unexpected capabilities" \
    "$REPO_ROOT/scripts/package-macos.sh" --app "$BAD_APP" --output "$OUT_UNSIGNED" "${PKG_EXT_ARGS[@]}" --unsigned
cmp "$SYNTH_APP/Contents/Resources/nsh/capabilities.json" "$OUT_UNSIGNED/Contents/Resources/nsh/capabilities.json"

expect_fail "output equals input" \
    "$REPO_ROOT/scripts/package-macos.sh" --app "$SYNTH_APP" --output "$SYNTH_APP" "${PKG_EXT_ARGS[@]}" --unsigned
expect_fail "output is ancestor of input" \
    "$REPO_ROOT/scripts/package-macos.sh" --app "$SYNTH_APP" --output "$WORK_DIR" "${PKG_EXT_ARGS[@]}" --unsigned
expect_fail "output non-Dingo bundle name" \
    "$REPO_ROOT/scripts/package-macos.sh" --app "$SYNTH_APP" --output "$WORK_DIR/out/OtherApp.app" "${PKG_EXT_ARGS[@]}" --unsigned

FAKE_DIR="$WORK_DIR/fake/Dingo.app"
mkdir -p "$FAKE_DIR"
echo "keep-me" > "$FAKE_DIR/sentinel.txt"
expect_fail "output is arbitrary existing dir named Dingo.app" \
    "$REPO_ROOT/scripts/package-macos.sh" --app "$SYNTH_APP" --output "$FAKE_DIR" "${PKG_EXT_ARGS[@]}" --unsigned
test -f "$FAKE_DIR/sentinel.txt"

SYMLINK_OUT="$WORK_DIR/out/Dingo-link.app"
ln -s "$OUT_UNSIGNED" "$SYMLINK_OUT"
expect_fail "output is symlink" \
    "$REPO_ROOT/scripts/package-macos.sh" --app "$SYNTH_APP" --output "$SYMLINK_OUT" "${PKG_EXT_ARGS[@]}" --unsigned
test -L "$SYMLINK_OUT"

# 4d. Test host otool -L validation rejects non-system dylibs AND preserves existing valid output.
POLLUTED_APP="$WORK_DIR/in-polluted/Dingo.app"
mkdir -p "$WORK_DIR/in-polluted"
ditto "$SYNTH_APP" "$POLLUTED_APP"
install_name_tool -change /usr/lib/libSystem.B.dylib /nix/store/fake-libiconv/lib/libiconv.2.dylib \
    "$POLLUTED_APP/Contents/MacOS/Dingo"
echo "preserved-marker" > "$OUT_UNSIGNED/Contents/preserved-marker.txt"
expect_fail "host binary linking /nix/store dylib" \
    "$REPO_ROOT/scripts/package-macos.sh" --app "$POLLUTED_APP" --output "$OUT_UNSIGNED" "${PKG_EXT_ARGS[@]}" --unsigned
test -f "$OUT_UNSIGNED/Contents/preserved-marker.txt"
rm -f "$OUT_UNSIGNED/Contents/preserved-marker.txt"

# 4e. Test provisioning profile validation & Developer ID derivation using ephemeral local openssl CMS profiles.
PROF_DIR="$WORK_DIR/profiles"
mkdir -p "$PROF_DIR"
python3 - "$PROF_DIR" <<'PY'
import datetime, os, plistlib, subprocess, sys

prof_dir = sys.argv[1]
key = os.path.join(prof_dir, "ephemeral.key")
cert = os.path.join(prof_dir, "ephemeral.crt")
subprocess.run(
    [
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", key, "-out", cert, "-days", "1", "-subj", "/CN=Dingo Ephemeral Test",
    ],
    check=True,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)

def make_profile(filename: str, payload: dict) -> None:
    xml_path = os.path.join(prof_dir, filename + ".plist")
    out_path = os.path.join(prof_dir, filename)
    with open(xml_path, "wb") as f:
        plistlib.dump(payload, f, fmt=plistlib.FMT_XML)
    subprocess.run(
        [
            "openssl", "smime", "-sign", "-nodetach", "-binary",
            "-in", xml_path, "-out", out_path, "-outform", "DER",
            "-signer", cert, "-inkey", key,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

future = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30)
past = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)

# Valid Developer ID app + ext profiles
make_profile("app-valid.provisionprofile", {
    "Name": "Dingo App DevID",
    "UUID": "11111111-1111-1111-1111-111111111111",
    "Platform": ["OSX"],
    "ExpirationDate": future,
    "TeamIdentifier": ["ABCDE12345"],
    "Entitlements": {
        "com.apple.application-identifier": "ABCDE12345.com.acme.dingo",
        "com.apple.developer.team-identifier": "ABCDE12345",
        "com.apple.developer.system-extension.install": True,
        "com.apple.developer.networking.networkextension": ["packet-tunnel-provider-systemextension"],
        "com.apple.security.application-groups": ["ABCDE12345.com.acme.dingo.shared"],
    },
})
make_profile("ext-valid.provisionprofile", {
    "Name": "Dingo Ext DevID",
    "UUID": "22222222-2222-2222-2222-222222222222",
    "Platform": ["OSX"],
    "ExpirationDate": future,
    "TeamIdentifier": ["ABCDE12345"],
    "Entitlements": {
        "com.apple.application-identifier": "ABCDE12345.com.acme.dingo.tunnel",
        "com.apple.developer.team-identifier": "ABCDE12345",
        "com.apple.developer.networking.networkextension": ["packet-tunnel-provider-systemextension"],
        "com.apple.security.application-groups": ["ABCDE12345.com.acme.dingo.shared"],
    },
})
# Mismatched team ID on ext profile
make_profile("ext-wrong-team.provisionprofile", {
    "Name": "Wrong Team Ext",
    "Platform": ["OSX"],
    "ExpirationDate": future,
    "TeamIdentifier": ["ZZZZZ99999"],
    "Entitlements": {
        "com.apple.application-identifier": "ZZZZZ99999.com.acme.dingo.tunnel",
        "com.apple.developer.team-identifier": "ZZZZZ99999",
        "com.apple.developer.networking.networkextension": ["packet-tunnel-provider-systemextension"],
    },
})
# Expired ext profile
make_profile("ext-expired.provisionprofile", {
    "Name": "Expired Ext",
    "Platform": ["OSX"],
    "ExpirationDate": past,
    "TeamIdentifier": ["ABCDE12345"],
    "Entitlements": {
        "com.apple.application-identifier": "ABCDE12345.com.acme.dingo.tunnel",
        "com.apple.developer.team-identifier": "ABCDE12345",
        "com.apple.developer.networking.networkextension": ["packet-tunnel-provider-systemextension"],
    },
})
# Missing systemextension NE entitlement on ext profile
make_profile("ext-wrong-ne.provisionprofile", {
    "Name": "Wrong NE Ext",
    "Platform": ["OSX"],
    "ExpirationDate": future,
    "TeamIdentifier": ["ABCDE12345"],
    "Entitlements": {
        "com.apple.application-identifier": "ABCDE12345.com.acme.dingo.tunnel",
        "com.apple.developer.team-identifier": "ABCDE12345",
        "com.apple.developer.networking.networkextension": ["packet-tunnel-provider"],
    },
})
# Missing system-extension.install on app profile
make_profile("app-no-sysext.provisionprofile", {
    "Name": "No SysExt App",
    "Platform": ["OSX"],
    "ExpirationDate": future,
    "TeamIdentifier": ["ABCDE12345"],
    "Entitlements": {
        "com.apple.application-identifier": "ABCDE12345.com.acme.dingo",
        "com.apple.developer.team-identifier": "ABCDE12345",
        "com.apple.developer.networking.networkextension": ["packet-tunnel-provider-systemextension"],
    },
})
# Incompatible app groups
make_profile("ext-other-group.provisionprofile", {
    "Name": "Other Group Ext",
    "Platform": ["OSX"],
    "ExpirationDate": future,
    "TeamIdentifier": ["ABCDE12345"],
    "Entitlements": {
        "com.apple.application-identifier": "ABCDE12345.com.acme.dingo.tunnel",
        "com.apple.developer.team-identifier": "ABCDE12345",
        "com.apple.developer.networking.networkextension": ["packet-tunnel-provider-systemextension"],
        "com.apple.security.application-groups": ["ABCDE12345.com.acme.unrelated"],
    },
})
PY

# Positive: --validate-profiles derives Team ID, bundle IDs, app IDs, app group, NEMachServiceName, and entitlements.
META_OUT="$WORK_DIR/derived.json"
"$REPO_ROOT/scripts/package-macos.sh" \
    --validate-profiles \
    --app-profile "$PROF_DIR/app-valid.provisionprofile" \
    --ext-profile "$PROF_DIR/ext-valid.provisionprofile" > "$META_OUT"

python3 - "$META_OUT" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    m = json.load(f)
assert m["teamId"] == "ABCDE12345", m
assert m["bundleId"] == "com.acme.dingo", m
assert m["extBundleId"] == "com.acme.dingo.tunnel", m
assert m["appApplicationId"] == "ABCDE12345.com.acme.dingo", m
assert m["extApplicationId"] == "ABCDE12345.com.acme.dingo.tunnel", m
assert m["neEntitlement"] == "packet-tunnel-provider-systemextension", m
assert m["appGroup"] == "ABCDE12345.com.acme.dingo.shared", m
assert m["neMachServiceName"] == "ABCDE12345.com.acme.dingo.shared.DingoTunnel", m
assert m["appEntitlements"]["com.apple.application-identifier"] == "ABCDE12345.com.acme.dingo"
assert m["appEntitlements"]["com.apple.developer.team-identifier"] == "ABCDE12345"
assert m["appEntitlements"]["com.apple.developer.system-extension.install"] is True
assert m["appEntitlements"]["com.apple.security.application-groups"] == ["ABCDE12345.com.acme.dingo.shared"]
assert m["extEntitlements"]["com.apple.application-identifier"] == "ABCDE12345.com.acme.dingo.tunnel"
assert m["extEntitlements"]["com.apple.developer.team-identifier"] == "ABCDE12345"
assert m["extEntitlements"]["com.apple.security.app-sandbox"] is True
assert m["extEntitlements"]["com.apple.security.application-groups"] == ["ABCDE12345.com.acme.dingo.shared"]
PY

# Positive: end-to-end unsigned packaging with valid profiles propagates derived bundle IDs & NEMachServiceName to Info.plist.
OUT_PROFILED="$WORK_DIR/out/Dingo-profiled.app"
"$REPO_ROOT/scripts/package-macos.sh" \
    --app "$SYNTH_APP" \
    --output "$OUT_PROFILED" \
    "${PKG_EXT_ARGS[@]}" \
    --app-profile "$PROF_DIR/app-valid.provisionprofile" \
    --ext-profile "$PROF_DIR/ext-valid.provisionprofile" \
    --unsigned

python3 - "$OUT_PROFILED" <<'PY'
import os, plistlib, sys
app = sys.argv[1]
with open(os.path.join(app, "Contents", "Info.plist"), "rb") as f:
    host_pl = plistlib.load(f)
assert host_pl["CFBundleIdentifier"] == "com.acme.dingo"
assert host_pl["DingoTunnelExtensionBundleIdentifier"] == "com.acme.dingo.tunnel"
ext_plist = os.path.join(app, "Contents", "Library", "SystemExtensions", "com.acme.dingo.tunnel.systemextension", "Contents", "Info.plist")
with open(ext_plist, "rb") as f:
    ext_pl = plistlib.load(f)
assert ext_pl["CFBundleIdentifier"] == "com.acme.dingo.tunnel"
assert ext_pl["NetworkExtension"]["NEMachServiceName"] == "ABCDE12345.com.acme.dingo.shared.DingoTunnel"
PY

# Negative: developer-id mode MUST fail BEFORE codesign for missing/mismatched/expired/swapped profiles.
expect_fail "developer-id without profiles" \
    "$REPO_ROOT/scripts/package-macos.sh" --app "$SYNTH_APP" --output "$WORK_DIR/out/Dingo-fail.app" "${PKG_EXT_ARGS[@]}" \
    --sign-mode developer-id --sign "Developer ID Application: Nonexistent"
expect_fail "only app profile without ext profile" \
    "$REPO_ROOT/scripts/package-macos.sh" --validate-profiles \
    --app-profile "$PROF_DIR/app-valid.provisionprofile"
expect_fail "swapped app and ext profiles" \
    "$REPO_ROOT/scripts/package-macos.sh" --validate-profiles \
    --app-profile "$PROF_DIR/ext-valid.provisionprofile" \
    --ext-profile "$PROF_DIR/app-valid.provisionprofile"
expect_fail "mismatched team IDs" \
    "$REPO_ROOT/scripts/package-macos.sh" --validate-profiles \
    --app-profile "$PROF_DIR/app-valid.provisionprofile" \
    --ext-profile "$PROF_DIR/ext-wrong-team.provisionprofile"
expect_fail "expired ext profile" \
    "$REPO_ROOT/scripts/package-macos.sh" --validate-profiles \
    --app-profile "$PROF_DIR/app-valid.provisionprofile" \
    --ext-profile "$PROF_DIR/ext-expired.provisionprofile"
expect_fail "ext profile missing packet-tunnel-provider-systemextension" \
    "$REPO_ROOT/scripts/package-macos.sh" --validate-profiles \
    --app-profile "$PROF_DIR/app-valid.provisionprofile" \
    --ext-profile "$PROF_DIR/ext-wrong-ne.provisionprofile"
expect_fail "app profile missing system-extension.install" \
    "$REPO_ROOT/scripts/package-macos.sh" --validate-profiles \
    --app-profile "$PROF_DIR/app-no-sysext.provisionprofile" \
    --ext-profile "$PROF_DIR/ext-valid.provisionprofile"
expect_fail "explicit bundle-id mismatching profile" \
    "$REPO_ROOT/scripts/package-macos.sh" --validate-profiles \
    --bundle-id com.wrong.dingo \
    --app-profile "$PROF_DIR/app-valid.provisionprofile" \
    --ext-profile "$PROF_DIR/ext-valid.provisionprofile"
expect_fail "incompatible app groups between profiles" \
    "$REPO_ROOT/scripts/package-macos.sh" --validate-profiles \
    --app-profile "$PROF_DIR/app-valid.provisionprofile" \
    --ext-profile "$PROF_DIR/ext-other-group.provisionprofile"

# 4f. Test localization resources (host's from nsh.json, extension's from platform/macos/Resources),
# NSBundle fallback, and non-destructive preservation of custom user --app inputs (including NSH resources).
CUSTOM_APP="$WORK_DIR/in-custom/Dingo.app"
mkdir -p "$CUSTOM_APP"
ditto "$SYNTH_APP" "$CUSTOM_APP"
python3 - "$CUSTOM_APP" "$REPO_ROOT/platform/macos/Resources" <<'PY'
import os, plistlib, subprocess, sys

app, res_src = sys.argv[1:3]
def usage(loc: str) -> str:
    raw = subprocess.check_output(["plutil", "-convert", "xml1", "-o", "-", "--", os.path.join(res_src, f"{loc}.lproj", "InfoPlist.strings")])
    return plistlib.loads(raw)["NSSystemExtensionUsageDescription"]
info_p = os.path.join(app, "Contents", "Info.plist")
with open(info_p, "rb") as f:
    pl = plistlib.load(f)
pl["CFBundleDevelopmentRegion"] = "en"
pl["CFBundleLocalizations"] = ["ja", "en", "zh-Hans"]
with open(info_p, "wb") as f:
    plistlib.dump(pl, f, fmt=plistlib.FMT_XML, sort_keys=True)

res = os.path.join(app, "Contents", "Resources")
os.makedirs(os.path.join(res, "nsh"), exist_ok=True)
os.makedirs(os.path.join(res, "en.lproj"), exist_ok=True)
os.makedirs(os.path.join(res, "zh-Hans.lproj"), exist_ok=True)
os.makedirs(os.path.join(res, "ja.lproj"), exist_ok=True)

with open(os.path.join(res, "AppIcon.icns"), "wb") as f:
    f.write(b"fake-icns-payload")
with open(os.path.join(res, "nsh", "bundle.js"), "w", encoding="utf-8") as f:
    f.write("// fake nsh resource\n")
with open(os.path.join(res, "en.lproj", "Extra.strings"), "w", encoding="utf-8") as f:
    f.write('"hello" = "world";\n')
with open(os.path.join(res, "en.lproj", "InfoPlist.strings"), "w", encoding="utf-8") as f:
    f.write('"CFBundleDisplayName" = "Custom Dingo";\n"NSHumanReadableCopyright" = "Copyright Test";\n"NSSystemExtensionUsageDescription" = "%s";\n' % usage("en"))
# Encode zh-Hans InfoPlist.strings as UTF-16 to verify the plutil-based host check handles UTF-16.
with open(os.path.join(res, "zh-Hans.lproj", "InfoPlist.strings"), "w", encoding="utf-16") as f:
    f.write('"CFBundleDisplayName" = "自定义 Dingo";\n"NSSystemExtensionUsageDescription" = "%s";\n' % usage("zh-Hans"))
with open(os.path.join(res, "ja.lproj", "InfoPlist.strings"), "w", encoding="utf-8") as f:
    f.write('"CFBundleDisplayName" = "カスタム Dingo";\n')
PY

CUSTOM_SNAPSHOT="$WORK_DIR/custom-before.json"
python3 - "$CUSTOM_APP" "$CUSTOM_SNAPSHOT" <<'PY'
import hashlib, json, os, sys
root, out_p = sys.argv[1], sys.argv[2]
snap = {}
for dp, dn, fn in os.walk(root):
    dn.sort()
    for name in sorted(fn):
        fp = os.path.join(dp, name)
        rel = os.path.relpath(fp, root)
        with open(fp, "rb") as f:
            snap[rel] = hashlib.sha256(f.read()).hexdigest()
with open(out_p, "w", encoding="utf-8") as f:
    json.dump(snap, f, sort_keys=True)
PY

OUT_CUSTOM="$WORK_DIR/out/Dingo-custom.app"
"$REPO_ROOT/scripts/package-macos.sh" \
    --app "$CUSTOM_APP" \
    --output "$OUT_CUSTOM" \
    "${PKG_EXT_ARGS[@]}" \
    --sign -

python3 - "$CUSTOM_APP" "$CUSTOM_SNAPSHOT" "$OUT_CUSTOM" "$REPO_ROOT/platform/macos/Resources" <<'PY'
import hashlib, json, os, plistlib, subprocess, sys

custom_in, snap_p, out_app, res_src = sys.argv[1:5]

def read_strings(path: str) -> dict:
    raw = subprocess.check_output(["plutil", "-convert", "xml1", "-o", "-", "--", path])
    return plistlib.loads(raw)

# 1. Verify custom input app is byte-for-byte untouched.
with open(snap_p, "r", encoding="utf-8") as f:
    before = json.load(f)
after = {}
for dp, dn, fn in os.walk(custom_in):
    dn.sort()
    for name in sorted(fn):
        fp = os.path.join(dp, name)
        rel = os.path.relpath(fp, custom_in)
        with open(fp, "rb") as f:
            after[rel] = hashlib.sha256(f.read()).hexdigest()
assert before == after, "custom --app input was mutated during packaging!"

# 2. Verify host & extension localizations and preserved custom/NSH resources (the host's are kept as given).
en_expected = read_strings(os.path.join(res_src, "en.lproj", "InfoPlist.strings"))["NSSystemExtensionUsageDescription"]
zh_expected = read_strings(os.path.join(res_src, "zh-Hans.lproj", "InfoPlist.strings"))["NSSystemExtensionUsageDescription"]

with open(os.path.join(out_app, "Contents", "Info.plist"), "rb") as f:
    host_pl = plistlib.load(f)
assert host_pl["CFBundleDevelopmentRegion"] == "en"
assert host_pl["CFBundleLocalizations"] == ["ja", "en", "zh-Hans"], host_pl["CFBundleLocalizations"]
assert host_pl["NSSystemExtensionUsageDescription"] == en_expected

out_res = os.path.join(out_app, "Contents", "Resources")
assert open(os.path.join(out_res, "AppIcon.icns"), "rb").read() == b"fake-icns-payload"
assert open(os.path.join(out_res, "nsh", "bundle.js"), "r", encoding="utf-8").read() == "// fake nsh resource\n"
assert os.path.isfile(os.path.join(out_res, "en.lproj", "Extra.strings"))
assert read_strings(os.path.join(out_res, "ja.lproj", "InfoPlist.strings"))["CFBundleDisplayName"] == "カスタム Dingo"

host_en = read_strings(os.path.join(out_res, "en.lproj", "InfoPlist.strings"))
assert host_en["CFBundleDisplayName"] == "Custom Dingo", host_en
assert host_en["NSHumanReadableCopyright"] == "Copyright Test", host_en
assert host_en["NSSystemExtensionUsageDescription"] == en_expected, host_en

host_zh = read_strings(os.path.join(out_res, "zh-Hans.lproj", "InfoPlist.strings"))
assert host_zh["CFBundleDisplayName"] == "自定义 Dingo", host_zh
assert host_zh["NSSystemExtensionUsageDescription"] == zh_expected, host_zh

ext_app = os.path.join(out_app, "Contents", "Library", "SystemExtensions", "net.xvv.dingo.tunnel.systemextension")
with open(os.path.join(ext_app, "Contents", "Info.plist"), "rb") as f:
    ext_pl = plistlib.load(f)
assert ext_pl["CFBundleDevelopmentRegion"] == "en"
assert ext_pl["CFBundleLocalizations"] == ["en", "zh-Hans"], ext_pl["CFBundleLocalizations"]
assert ext_pl["NSSystemExtensionUsageDescription"] == en_expected
ext_en = read_strings(os.path.join(ext_app, "Contents", "Resources", "en.lproj", "InfoPlist.strings"))
ext_zh = read_strings(os.path.join(ext_app, "Contents", "Resources", "zh-Hans.lproj", "InfoPlist.strings"))
assert ext_en["NSSystemExtensionUsageDescription"] == en_expected
assert ext_zh["NSSystemExtensionUsageDescription"] == zh_expected
PY

# 4f-2. A host that lacks (or disagrees with) the metadata nsh.json declares is refused before anything is
# built or signed, and never produces output.
for broken in no-description no-localizations stale-zh no-strings-file no-version; do
    BROKEN_APP="$WORK_DIR/in-broken-$broken/Dingo.app"
    mkdir -p "$WORK_DIR/in-broken-$broken"
    ditto "$SYNTH_APP" "$BROKEN_APP"
    python3 - "$BROKEN_APP" "$broken" <<'PY'
import os, plistlib, sys
app, case = sys.argv[1:3]
info_p = os.path.join(app, "Contents", "Info.plist")
with open(info_p, "rb") as f:
    pl = plistlib.load(f)
zh = os.path.join(app, "Contents", "Resources", "zh-Hans.lproj", "InfoPlist.strings")
if case == "no-description":
    del pl["NSSystemExtensionUsageDescription"]
elif case == "no-localizations":
    pl["CFBundleLocalizations"] = ["en"]
elif case == "stale-zh":
    with open(zh, "w", encoding="utf-8") as f:
        f.write('"NSSystemExtensionUsageDescription" = "stale";\n')
elif case == "no-strings-file":
    os.unlink(zh)
elif case == "no-version":
    del pl["CFBundleVersion"]
with open(info_p, "wb") as f:
    plistlib.dump(pl, f, fmt=plistlib.FMT_XML, sort_keys=True)
PY
    BROKEN_OUT="$WORK_DIR/out/Dingo-broken-$broken.app"
    if "$REPO_ROOT/scripts/package-macos.sh" --app "$BROKEN_APP" --output "$BROKEN_OUT" \
        "${PKG_EXT_ARGS[@]}" --unsigned >"$WORK_DIR/broken.out" 2>"$WORK_DIR/broken.err"; then
        echo "FAIL: host without nsh.json macos metadata ($broken) was packaged" >&2
        exit 1
    fi
    grep -q "declare it in nsh.json macos" "$WORK_DIR/broken.err" || {
        echo "FAIL: unexpected error for host case $broken:" >&2
        cat "$WORK_DIR/broken.err" >&2
        exit 1
    }
    test ! -e "$BROKEN_OUT"
done

# Verify macOS Foundation NSBundle preferredLocalizations resolution (en, zh-Hans, unsupported -> en)
# on both host and embedded extension of OUT_UNSIGNED (no custom ja.lproj).
osascript -l JavaScript - "$OUT_UNSIGNED" "$REPO_ROOT/platform/macos/Resources" <<'JXA'
ObjC.import("Foundation");
function run(argv) {
  var appPath = argv[0];
  var resSrc = argv[1];
  var extPath = appPath + "/Contents/Library/SystemExtensions/net.xvv.dingo.tunnel.systemextension";
  var enDict = $.NSDictionary.dictionaryWithContentsOfFile(resSrc + "/en.lproj/InfoPlist.strings");
  var zhDict = $.NSDictionary.dictionaryWithContentsOfFile(resSrc + "/zh-Hans.lproj/InfoPlist.strings");
  var enExpected = ObjC.unwrap(enDict.objectForKey("NSSystemExtensionUsageDescription"));
  var zhExpected = ObjC.unwrap(zhDict.objectForKey("NSSystemExtensionUsageDescription"));

  function checkBundle(path, label) {
    var bundle = $.NSBundle.bundleWithPath(path);
    if (!bundle) throw new Error("failed to open bundle: " + label);
    var available = bundle.localizations;
    var cases = [
      [["en-US"], "en", enExpected],
      [["zh-Hans-CN"], "zh-Hans", zhExpected],
      [["ja-JP"], "en", enExpected],
      [["fr-FR"], "en", enExpected],
    ];
    cases.forEach(function (c) {
      var prefs = $(c[0]);
      var chosen = $.NSBundle.preferredLocalizationsFromArrayForPreferences(available, prefs);
      var loc = ObjC.unwrap(chosen.objectAtIndex(0));
      if (loc !== c[1]) {
        throw new Error(label + " prefs=" + c[0] + " expected loc=" + c[1] + " got=" + loc);
      }
      var val = ObjC.unwrap(bundle.localizedStringForKeyValueTable("NSSystemExtensionUsageDescription", "", "InfoPlist"));
      // Also load the chosen lproj directly to verify exact resolved string for that locale.
      var lproj = path + "/Contents/Resources/" + loc + ".lproj/InfoPlist.strings";
      var d = $.NSDictionary.dictionaryWithContentsOfFile(lproj);
      var resolved = ObjC.unwrap(d.objectForKey("NSSystemExtensionUsageDescription"));
      if (resolved !== c[2]) {
        throw new Error(label + " loc=" + loc + " expected=" + c[2] + " got=" + resolved);
      }
    });
  }
  checkBundle(appPath, "host");
  checkBundle(extPath, "extension");
}
JXA

# Also verify standalone build-macos-extension.sh bundles InfoPlist.strings & CFBundleLocalizations
# when not in --packaging-only mode.
if [[ "$PACKAGING_ONLY" -eq 0 ]]; then
    STANDALONE_EXT_DIR="$WORK_DIR/standalone-ext"
    "$REPO_ROOT/scripts/build-macos-extension.sh" \
        --bundle-id net.xvv.dingo \
        --output-dir "$STANDALONE_EXT_DIR" \
        "${PKG_EXT_ARGS[@]}" >/dev/null
    STANDALONE_EXT="$STANDALONE_EXT_DIR/net.xvv.dingo.tunnel.systemextension"
    python3 - "$STANDALONE_EXT" <<'PY'
import os, plistlib, sys
ext = sys.argv[1]
with open(os.path.join(ext, "Contents", "Info.plist"), "rb") as f:
    pl = plistlib.load(f)
assert pl["CFBundleDevelopmentRegion"] == "en"
assert pl["CFBundleLocalizations"] == ["en", "zh-Hans"], pl["CFBundleLocalizations"]
for loc in ("en", "zh-Hans"):
    assert os.path.isfile(os.path.join(ext, "Contents", "Resources", f"{loc}.lproj", "InfoPlist.strings"))
PY
fi

# 4g. Test scripts/admin.command bilingual output, locale/AppleLanguages fallback,
# and startup/token privacy behavior (without touching real user data or OS defaults).
ADMIN_TEST_DIR="$WORK_DIR/admin-test"
mkdir -p "$ADMIN_TEST_DIR/with-server" "$ADMIN_TEST_DIR/missing-server/sub"
install -m 0755 "$REPO_ROOT/scripts/admin.command" "$ADMIN_TEST_DIR/with-server/admin.command"
install -m 0755 "$REPO_ROOT/scripts/admin.command" "$ADMIN_TEST_DIR/missing-server/sub/admin.command"
cat > "$ADMIN_TEST_DIR/with-server/dingo-server" <<'EOF'
#!/bin/sh
set -eu
printf '%s\n' "$@" > "$FAKE_SERVER_ARGS_FILE"
printf '%s' "${DINGO_ADMIN_TOKEN:-}" > "$FAKE_SERVER_TOKEN_FILE"
EOF
chmod 0755 "$ADMIN_TEST_DIR/with-server/dingo-server"

python3 - "$ADMIN_TEST_DIR" "$WORK_DIR" <<'PY'
import os, pty, re, select, subprocess, sys

admin_dir, work_dir = sys.argv[1], sys.argv[2]
with_server = os.path.join(admin_dir, "with-server", "admin.command")
missing_server = os.path.join(admin_dir, "missing-server", "sub", "admin.command")
data_dir = os.path.join(work_dir, "admin-data")
args_file = os.path.join(work_dir, "fake-server-args.txt")
token_file = os.path.join(work_dir, "fake-server-token.txt")

def base_env(**overrides):
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": work_dir,
        "DINGO_SERVER_DATA_DIR": data_dir,
        "DINGO_APPLE_LANGUAGES": "()",
        "FAKE_SERVER_ARGS_FILE": args_file,
        "FAKE_SERVER_TOKEN_FILE": token_file,
    }
    env.update(overrides)
    return {k: v for k, v in env.items() if v is not None}

def run_pipe(cmd, **env_kw):
    for p in (args_file, token_file):
        if os.path.exists(p):
            os.unlink(p)
    return subprocess.run([cmd], env=base_env(**env_kw), capture_output=True, text=True)

def run_pty(cmd, **env_kw):
    for p in (args_file, token_file):
        if os.path.exists(p):
            os.unlink(p)
    master, slave = pty.openpty()
    try:
        proc = subprocess.Popen(
            [cmd], env=base_env(**env_kw), stdin=slave, stdout=slave, stderr=slave, close_fds=True
        )
        os.close(slave)
        chunks = []
        while True:
            r, _, _ = select.select([master], [], [], 5.0)
            if not r:
                break
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            chunks.append(chunk)
        rc = proc.wait(timeout=5.0)
        return rc, b"".join(chunks).decode("utf-8", errors="replace")
    finally:
        os.close(master)

# Missing dingo-server error message (zh-Hans & en).
r = run_pipe(missing_server, LC_ALL="zh_CN.UTF-8")
assert r.returncode == 1 and "请将 admin.command 和 dingo-server 放在同一目录。" in r.stderr, r
r = run_pipe(missing_server, LC_ALL="en_US.UTF-8")
assert r.returncode == 1 and "Place admin.command and dingo-server in the same folder." in r.stderr, r

# Non-TTY without DINGO_ADMIN_TOKEN must refuse to print a generated token and exit 1.
r = run_pipe(with_server, LC_ALL="zh_CN.UTF-8")
assert r.returncode == 1 and r.stdout == "" and "后台运行请设置 DINGO_ADMIN_TOKEN。" in r.stderr, r
assert not os.path.exists(args_file)
r = run_pipe(with_server, LC_ALL="en_US.UTF-8")
assert r.returncode == 1 and r.stdout == "" and "Set DINGO_ADMIN_TOKEN when running in the background." in r.stderr, r
assert not os.path.exists(args_file)

# Non-TTY WITH preset DINGO_ADMIN_TOKEN: must NOT print token, must pass it to server via env.
secret = "preset-super-secret-token-xyz"
locale_cases = [
    ({"LC_ALL": "zh_CN.UTF-8"}, "zh-Hans"),
    ({"LC_MESSAGES": "zh_SG.UTF-8"}, "zh-Hans"),
    ({"LANG": "zh-Hans-CN"}, "zh-Hans"),
    ({"LANG": "zh.UTF-8"}, "zh-Hans"),
    ({"LC_ALL": "en_US.UTF-8", "LANG": "zh_CN.UTF-8"}, "en"),
    ({"LC_ALL": "C", "LANG": "zh_CN.UTF-8"}, "en"),
    ({"LANG": "ja_JP.UTF-8"}, "en"),
    ({"LANG": "zh_TW.UTF-8"}, "en"),
    ({"LANG": "UTF-8", "DINGO_APPLE_LANGUAGES": '(\n    "zh-Hans-US",\n    "en-US"\n)'}, "zh-Hans"),
    ({"DINGO_APPLE_LANGUAGES": '(\n    "en-AU",\n    "zh-Hans-AU"\n)'}, "en"),
    ({"DINGO_APPLE_LANGUAGES": '(\n    "ja-JP",\n    "zh-Hans-CN",\n    "en-US"\n)'}, "zh-Hans"),
    ({"DINGO_APPLE_LANGUAGES": '(\n    "ja-JP",\n    "fr-FR"\n)'}, "en"),
    ({"DINGO_APPLE_LANGUAGES": '(\n    "zh-Hant-TW",\n    "en-US"\n)'}, "en"),
]
for env_kw, expected_lang in locale_cases:
    r = run_pipe(with_server, DINGO_ADMIN_TOKEN=secret, **env_kw)
    assert r.returncode == 0, (env_kw, r)
    assert secret not in r.stdout and secret not in r.stderr, f"token leaked for {env_kw}"
    assert open(token_file, "r", encoding="utf-8").read() == secret
    args = open(args_file, "r", encoding="utf-8").read().splitlines()
    assert args == ["--data-dir", data_dir, "serve", "--bind", "127.0.0.1:18787"], args
    assert "http://127.0.0.1:18787/admin/" in r.stdout
    if expected_lang == "zh-Hans":
        assert "Dingo 管理台" in r.stdout and "按 Control-C 停止服务" in r.stdout, (env_kw, r.stdout)
    else:
        assert "Dingo Admin" in r.stdout and "Press Control-C to stop" in r.stdout, (env_kw, r.stdout)

# TTY without DINGO_ADMIN_TOKEN: prints 64-hex token and exports identical token to server.
for lang_env, label in (("zh_CN.UTF-8", "本次管理令牌"), ("en_US.UTF-8", "Session admin token")):
    rc, out = run_pty(with_server, LC_ALL=lang_env)
    assert rc == 0, (lang_env, out)
    m = re.search(re.escape(label) + r"  ([0-9a-f]{64})", out)
    assert m, f"missing token line for {lang_env}: {out!r}"
    shown = m.group(1)
    passed = open(token_file, "r", encoding="utf-8").read()
    assert shown == passed, f"token mismatch for {lang_env}"
PY

if [[ "$PACKAGING_ONLY" -eq 0 && -f "$REPO_ROOT/target/engine/libmeow_core.a" && -f "$REPO_ROOT/target/engine/meow_core.h" ]]; then
    echo "[test-macos] 5/5 Live integration smoke against REAL target/engine/libmeow_core.a..."
    EXTRA_LINK_FLAGS=()
    if [[ -f "$REPO_ROOT/target/engine/link-flags.txt" ]]; then
        set -f
        # shellcheck disable=SC2207
        EXTRA_LINK_FLAGS=( $(tr '\n\r\t' '   ' < "$REPO_ROOT/target/engine/link-flags.txt") )
        set +f
    fi
    "$CLANG" \
        -arch "$ARCH" \
        -isysroot "$SDK_PATH" \
        -mmacosx-version-min=14.0 \
        -fobjc-arc -fblocks \
        -Wall -Wextra -Werror \
        -I"$REPO_ROOT/target/engine" \
        -I"$REPO_ROOT/platform/macos" \
        -I"$REPO_ROOT/platform/macos/TunnelExtension" \
        "$REPO_ROOT/platform/macos/TunnelExtension/DingoPacketWriter.m" \
        "$REPO_ROOT/platform/macos/TunnelExtension/DingoTunnelSettings.m" \
        "$REPO_ROOT/platform/macos/TunnelExtension/DingoTunnelEngine.m" \
        "$REPO_ROOT/platform/macos/Tests/DingoRealEngineSmoke.m" \
        "$REPO_ROOT/target/engine/libmeow_core.a" \
        -framework Foundation \
        -framework NetworkExtension \
        -framework Network \
        -framework Security \
        -framework SystemConfiguration \
        ${EXTRA_LINK_FLAGS[@]+"${EXTRA_LINK_FLAGS[@]}"} \
        -o "$WORK_DIR/DingoRealEngineSmoke"

    "$WORK_DIR/DingoRealEngineSmoke"
fi

echo "[test-macos] ALL CHECKS PASSED!"
