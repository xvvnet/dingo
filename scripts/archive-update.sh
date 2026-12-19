#!/bin/bash
# Archive the final signed app, including the extension added after nsh package.
set -euo pipefail

if [[ $# != 3 ]]; then
    echo "Usage: $0 Dingo.app update.secret|--archive-only output-directory" >&2
    exit 2
fi
app=${1%/}
key=$2
out=$3

read_plist() {
    /usr/libexec/PlistBuddy -c "Print :$2" "$1/Contents/Info.plist"
}

extension_id=$(read_plist "$app" DingoTunnelExtensionBundleIdentifier)
version=$(read_plist "$app" CFBundleShortVersionString)
if [[ $(read_plist "$app" CFBundleIdentifier) != "$(plutil -extract id raw nsh.json)" ||
      "$version" != "$(plutil -extract version raw nsh.json)" ]]; then
    echo "The app's bundle ID and version must match nsh.json." >&2
    exit 1
fi
extension="$app/Contents/Library/SystemExtensions/$extension_id.systemextension"
if [[ $(read_plist "$extension" CFBundleIdentifier) != "$extension_id" ]]; then
    echo "Missing or mismatched Packet Tunnel extension in $app" >&2
    exit 1
fi
codesign --verify --strict --deep "$app"
executable="$app/Contents/MacOS/$(read_plist "$app" CFBundleExecutable)"
case $(lipo -archs "$executable") in
    arm64) architecture=aarch64 ;;
    x86_64) architecture=x86_64 ;;
    *) echo "Expected a single-architecture macOS build." >&2; exit 1 ;;
esac

mkdir -p "$out"
staging=$(mktemp -d "$out/.update.XXXXXXXX")
trap 'rm -rf "$staging"' EXIT
archive="$staging/Dingo-$version-macos-$architecture.tar.gz"
COPYFILE_DISABLE=1 tar -czf "$archive" -C "$(dirname "$app")" "$(basename "$app")"
if [[ "$key" == --archive-only ]]; then
    mv "$archive" "$out/"
    exit 0
fi
args=(--key "$key" --out "$staging")
if [[ -n "${GITHUB_REPOSITORY:-}" && "${GITHUB_REF_TYPE:-}" == tag ]]; then
    args+=(--base-url "$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/releases/download/$GITHUB_REF_NAME")
fi
archives=("$archive")
if [[ -n "${DINGO_WINDOWS_ARCHIVE:-}" ]]; then
    test -s "$DINGO_WINDOWS_ARCHIVE"
    archives+=("$DINGO_WINDOWS_ARCHIVE")
fi
nsh update-manifest "${args[@]}" "${archives[@]}"
mv "$archive" "$staging/latest.json.sig" "$staging/latest.json" "$out/"
