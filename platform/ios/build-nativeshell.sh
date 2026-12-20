#!/usr/bin/env bash
set -euo pipefail

# Build the official Swift module from the exact crate linked into Dingo.
# The prebuilt XCFramework would bring its own Rust runtime without dingo-native.
ios_dir="$(cd "$(dirname "$0")" && pwd)"
sdk="$1"
out="$2"
case "$sdk" in
    iphoneos) target=aarch64-apple-ios; triple=arm64-apple-ios17.0 ;;
    iphonesimulator) target=aarch64-apple-ios-sim; triple=arm64-apple-ios17.0-simulator ;;
    *) echo "Unsupported iOS SDK: $sdk" >&2; exit 2 ;;
esac

source_dir="$(
    cargo metadata --format-version 1 --locked --filter-platform "$target" \
        --manifest-path "$ios_dir/DingoIOSRuntime/Cargo.toml" |
    python3 -c '
import json, sys
from pathlib import Path
package, = (p for p in json.load(sys.stdin)["packages"] if p["name"] == "nsh-platform-ios")
print(Path(package["manifest_path"]).parent)
'
)"

mkdir -p "$out"
# Keep NativeShellC available when Xcode deserializes NativeShell.swiftmodule.
cp "$source_dir/include/nsh.h" "$source_dir/include/module.modulemap" "$out/"
xcrun --sdk "$sdk" swiftc -swift-version 5 -warnings-as-errors -O \
    -target "$triple" -sdk "$(xcrun --sdk "$sdk" --show-sdk-path)" \
    -module-name NativeShell -I "$out" -emit-module-path "$out/NativeShell.swiftmodule" \
    -emit-library -static -o "$out/libNativeShell.a" "$source_dir/swift/NativeShell.swift"
