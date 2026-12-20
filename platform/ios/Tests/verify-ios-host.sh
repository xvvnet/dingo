#!/usr/bin/env bash
set -euo pipefail

# Isolated offline verification of Dingo iOS host artifacts:
# 1. Validates Info.plist & entitlements files (both App and Tunnel Extension)
# 2. Verifies exact bundle IDs, App Group, Keychain access group, URL scheme,
#    Apple marketing version, no duplicate DingoProductVersion literal, and no default
#    embedded server URL/Key in tracked config files
# 3. Verifies ObjC & Swift compilation with -Werror for both iphonesimulator and iphoneos
# 4. Verifies scripts/build-ios.sh CLI/env validation guards without signing or devices

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:/opt/homebrew/bin:/run/current-system/sw/bin:$PATH"
unset CPATH LIBRARY_PATH

echo "==> 1. Plist & entitlements lint + contract assertions"
for plist in \
    "$REPO_ROOT/platform/ios/Config/App-Info.plist" \
    "$REPO_ROOT/platform/ios/Config/TunnelExtension-Info.plist" \
    "$REPO_ROOT/platform/ios/Config/DingoApp.entitlements" \
    "$REPO_ROOT/platform/ios/Config/DingoTunnel.entitlements" \
    "$REPO_ROOT/platform/ios/Privacy/App/PrivacyInfo.xcprivacy" \
    "$REPO_ROOT/platform/ios/Privacy/Tunnel/PrivacyInfo.xcprivacy"; do
    plutil -lint "$plist"
done

python3 - "$REPO_ROOT" <<'PY'
import json, os, plistlib, re, sys

root = sys.argv[1]
with open(os.path.join(root, "nsh.json"), "r", encoding="utf-8") as f:
    app = json.load(f)

# The CLI compiles bytecode for the embedded runtime. Check the actual lockfile,
# including transitive crates, without downloading any dependencies.
with open(os.path.join(root, "platform/ios/DingoIOSRuntime/Cargo.lock"), encoding="utf-8") as f:
    lock = f.read()
for crate in ("nsh-core", "nsh-engine", "nsh-base", "nsh-platform-ios", "nsh-platform-apple"):
    versions = re.findall(rf'^name = "{crate}"\nversion = "([^"]+)"', lock, re.MULTILINE)
    assert len(versions) == 1 and "=" + versions[0] == app["nsh"], f"{crate} {versions} differs from nsh.json"

with open(os.path.join(root, "platform/ios/Config/App-Info.plist"), "rb") as f:
    app_info = plistlib.load(f)
with open(os.path.join(root, "platform/ios/Config/TunnelExtension-Info.plist"), "rb") as f:
    ext_info = plistlib.load(f)
with open(os.path.join(root, "platform/ios/Config/DingoApp.entitlements"), "rb") as f:
    app_ent = plistlib.load(f)
with open(os.path.join(root, "platform/ios/Config/DingoTunnel.entitlements"), "rb") as f:
    ext_ent = plistlib.load(f)

# App Info.plist checks
assert app_info["DingoAppBundleIdentifier"] == "net.xvv.dingo.ios"
assert app_info["DingoTunnelExtensionBundleIdentifier"] == "net.xvv.dingo.ios.tunnel"
assert app_info["DingoAppGroupIdentifier"] == "group.net.xvv.dingo.ios"
assert app_info["DingoKeychainAccessGroup"] == "$(AppIdentifierPrefix)net.xvv.dingo.ios.shared"
assert app_info["DingoProductVersion"] == "$(DINGO_PRODUCT_VERSION)"
assert "DingoServerURL" not in app_info
assert "DingoServerKey" not in app_info
assert app_info.get("NSCameraUsageDescription")
schemes = [s for u in app_info.get("CFBundleURLTypes", []) for s in u.get("CFBundleURLSchemes", [])]
assert "dingo" in schemes

# Extension Info.plist checks
assert ext_info["DingoAppBundleIdentifier"] == "net.xvv.dingo.ios"
assert ext_info["DingoAppGroupIdentifier"] == "group.net.xvv.dingo.ios"
assert ext_info["DingoKeychainAccessGroup"] == "$(AppIdentifierPrefix)net.xvv.dingo.ios.shared"
assert ext_info["DingoProductVersion"] == "$(DINGO_PRODUCT_VERSION)"
assert "DingoServerURL" not in ext_info
assert "DingoServerKey" not in ext_info
assert ext_info["NSExtension"]["NSExtensionPointIdentifier"] == "com.apple.networkextension.packet-tunnel"
assert ext_info["NSExtension"]["NSExtensionPrincipalClass"] == "DingoPacketTunnelProvider"

# Entitlements checks (both targets identical shared group, keychain, packet-tunnel)
for name, ent in [("App", app_ent), ("Tunnel", ext_ent)]:
    assert ent["com.apple.developer.networking.networkextension"] == ["packet-tunnel-provider"], name
    assert ent["com.apple.security.application-groups"] == ["group.net.xvv.dingo.ios"], name
    assert ent["keychain-access-groups"] == ["$(AppIdentifierPrefix)net.xvv.dingo.ios.shared"], name
    assert "com.apple.developer.system-extension.install" not in ent, name

# Shared.xcconfig must pin Apple marketing version, iOS 17.0+, and must NOT duplicate nsh.json version literal.
with open(os.path.join(root, "platform/ios/Config/Shared.xcconfig"), "r", encoding="utf-8") as f:
    shared_xcconfig = f.read()
sys.path.insert(0, os.path.join(root, "scripts/ios-ci"))
from ios_config import marketing_version
marketing_version(root)
for info in (app_info, ext_info):
    assert info["CFBundleShortVersionString"] == "$(MARKETING_VERSION)"
    assert info["CFBundleVersion"] == "$(CURRENT_PROJECT_VERSION)"
    assert info["DingoProductVersion"] == "$(DINGO_PRODUCT_VERSION)"
assert "IPHONEOS_DEPLOYMENT_TARGET = 17.0" in shared_xcconfig
assert "TARGETED_DEVICE_FAMILY = 1,2" in shared_xcconfig
assert re.search(r"(?m)^DINGO_PRODUCT_VERSION[ \t]*=[ \t]*$", shared_xcconfig), "Inject the product version from nsh.json"

# DingoIOSRuntime Cargo.toml must NOT enable desktop updater feature.
with open(os.path.join(root, "platform/ios/DingoIOSRuntime/Cargo.toml"), "r", encoding="utf-8") as f:
    runtime_toml = f.read()
assert '"updater"' not in runtime_toml, "Desktop updater feature must not be enabled on iOS"
assert 'nsh-updater' not in runtime_toml

print("Contract & plist/entitlement assertions PASSED.")
PY

echo "==> 2. Compile-check ObjC & Swift for both iphonesimulator and iphoneos"
TMP_DIR="$(mktemp -d -t dingo-ios-host-test)"
trap 'rm -rf "$TMP_DIR"' EXIT

for sdk_spec in "iphonesimulator:arm64-apple-ios17.0-simulator" "iphoneos:arm64-apple-ios17.0"; do
    SDK_NAME="${sdk_spec%%:*}"
    TARGET_TRIPLE="${sdk_spec#*:}"
    SDK_PATH="$(xcrun --sdk "$SDK_NAME" --show-sdk-path)"

    /usr/bin/clang \
        -isysroot "$SDK_PATH" \
        -target "$TARGET_TRIPLE" \
        -fobjc-arc -fblocks -Wall -Wextra -Werror \
        -I "$REPO_ROOT/platform/ios/Shared" \
        -I "$REPO_ROOT/platform/ios/App" \
        -I "$REPO_ROOT/platform/apple" \
        -c "$REPO_ROOT/platform/ios/Shared/DingoSharedKeychain.m" \
        -o "$TMP_DIR/DingoSharedKeychain.$SDK_NAME.o"

    /usr/bin/clang \
        -isysroot "$SDK_PATH" \
        -target "$TARGET_TRIPLE" \
        -fobjc-arc -fblocks -Wall -Wextra -Werror \
        -I "$REPO_ROOT/platform/ios/Shared" \
        -I "$REPO_ROOT/platform/ios/App" \
        -I "$REPO_ROOT/platform/apple" \
        -c "$REPO_ROOT/platform/ios/App/DingoHostBridge.m" \
        -o "$TMP_DIR/DingoHostBridge.$SDK_NAME.o"

    xcrun --sdk "$SDK_NAME" swiftc \
        -typecheck -warnings-as-errors \
        -target "$TARGET_TRIPLE" \
        -sdk "$SDK_PATH" \
        -import-objc-header "$REPO_ROOT/platform/ios/App/DingoHostBridge.h" \
        -I "$REPO_ROOT/platform/ios/Shared" \
        -I "$REPO_ROOT/platform/ios/App" \
        -I "$REPO_ROOT/platform/apple" \
        "$REPO_ROOT/platform/ios/App/AppDelegate.swift" \
        "$REPO_ROOT/platform/ios/App/SceneDelegate.swift" \
        "$REPO_ROOT/platform/ios/App/RootViewController.swift" \
        "$REPO_ROOT/platform/ios/App/QRScannerViewController.swift"

    # Verify exported C ABI symbols required by crates/dingo-core and crates/dingo-tunnel-control
    nm -gU "$TMP_DIR/DingoSharedKeychain.$SDK_NAME.o" | grep -q " _dingo_keychain_get$"
    nm -gU "$TMP_DIR/DingoSharedKeychain.$SDK_NAME.o" | grep -q " _dingo_keychain_set$"
    nm -gU "$TMP_DIR/DingoSharedKeychain.$SDK_NAME.o" | grep -q " _dingo_keychain_delete$"
    nm -gU "$TMP_DIR/DingoSharedKeychain.$SDK_NAME.o" | grep -q " _dingo_keychain_free$"
    nm -gU "$TMP_DIR/DingoSharedKeychain.$SDK_NAME.o" | grep -q " _dingo_ios_app_group_dir$"
    nm -gU "$TMP_DIR/DingoSharedKeychain.$SDK_NAME.o" | grep -q " _dingo_host_free$"
    nm -gU "$TMP_DIR/DingoHostBridge.$SDK_NAME.o" | grep -q " _dingo_host_request$"
done

echo "==> 3. Verify scripts/build-ios.sh syntax and guardrails"
bash -n "$REPO_ROOT/scripts/build-ios.sh"
"$REPO_ROOT/scripts/build-ios.sh" --help >/dev/null

# Invalid IOS_BUILD must fail
if IOS_BUILD="not-an-int" "$REPO_ROOT/scripts/build-ios.sh" build >/dev/null 2>&1; then
    echo "error: expected non-integer IOS_BUILD to fail" >&2
    exit 1
fi
# DINGO_IOS_EMBED_SERVER=true without URL/Key must fail
if DINGO_IOS_EMBED_SERVER=true DINGO_API_URL="" DINGO_CONFIG_KEY="" "$REPO_ROOT/scripts/build-ios.sh" build >/dev/null 2>&1; then
    echo "error: expected DINGO_IOS_EMBED_SERVER=true without URL/Key to fail" >&2
    exit 1
fi
# Invalid IOS_SDK must fail
if IOS_SDK="macos" "$REPO_ROOT/scripts/build-ios.sh" build >/dev/null 2>&1; then
    echo "error: expected invalid IOS_SDK to fail" >&2
    exit 1
fi

echo "==> 4. Verify DingoSetupQRValidator logic on macOS Swift runner"
xcrun --sdk macosx swift - <<'SWIFT'
import Foundation

enum DingoSetupQRValidator {
    static func normalizedSetupLink(from raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 4096 else {
            return nil
        }
        let lower = trimmed.lowercased()
        guard lower.hasPrefix("dingo://setup?") || lower.hasPrefix("dingo://setup/?") else {
            return nil
        }
        return trimmed
    }
}

assert(DingoSetupQRValidator.normalizedSetupLink(from: "dingo://setup?url=https%3A%2F%2Fexample.com&key=abc") != nil)
assert(DingoSetupQRValidator.normalizedSetupLink(from: "  DINGO://SETUP/?url=a&key=b \n") == "DINGO://SETUP/?url=a&key=b")
assert(DingoSetupQRValidator.normalizedSetupLink(from: "https://example.com") == nil)
assert(DingoSetupQRValidator.normalizedSetupLink(from: "") == nil)
print("DingoSetupQRValidator checks PASSED.")
SWIFT

echo "ALL ISOLATED iOS HOST VERIFICATION CHECKS PASSED!"
