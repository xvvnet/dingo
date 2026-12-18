#!/bin/bash
# Package an already notarized client with a locally runnable control service.
set -euo pipefail
cd "$(dirname "$0")/.."
identity=${1:?Developer ID signing identity required}
out=${2:-target/macos}
app=${DINGO_OUTPUT_APP:-target/macos/Dingo.app}
version=$(plutil -extract version raw nsh.json)
[[ "$(plutil -extract CFBundleShortVersionString raw "$app/Contents/Info.plist")" == "$version" ]]
[[ "$(uname -m)" == arm64 ]]
xcrun stapler validate "$app"
codesign --verify --deep --strict "$app"

mkdir -p "$out"
work=$(mktemp -d "$out/.dingo-image.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
root="$work/root"
control="$root/Dingo Control"
mkdir -p "$control"
binary="$control/dingo-server"
install -m 0755 server/target/release/dingo-server "$binary"
"$binary" --version | grep -Fx "dingo-server $version"
if otool -L "$binary" | grep -E '^[[:space:]]+/' | grep -Ev '^[[:space:]]+/(usr/lib/|System/Library/)'; then
    echo "Unexpected non-system library in dingo-server" >&2
    exit 1
fi
codesign --force --options runtime --timestamp --sign "$identity" "$binary"
codesign --verify --strict "$binary"
install -m 0755 scripts/admin.command "$control/admin.command"
install -m 0644 LICENSE "$control/LICENSE"
if [[ -n "${DINGO_SERVER_NOTICES:-}" ]]; then
    install -m 0644 "$DINGO_SERVER_NOTICES" "$control/THIRD_PARTY_NOTICES.txt"
else
    python3 scripts/notices.py server > "$control/THIRD_PARTY_NOTICES.txt"
fi
ditto "$app" "$root/Dingo.app"
ln -s /Applications "$root/Applications"
hdiutil create -format UDZO -volname "Dingo $version" -srcfolder "$root" "$work/image.dmg"
codesign --timestamp --sign "$identity" "$work/image.dmg"
ditto "$work/image.dmg" "$work/staged.dmg"
hdiutil verify "$work/staged.dmg"
codesign --verify --strict "$work/staged.dmg"
dest="$(dirname "$app")/Dingo Control"
mkdir -p "$dest"
for file in "$control"/*; do
    install -m "$(stat -f %Lp "$file")" "$file" "$dest/.${file##*/}.new"
    mv -f "$dest/.${file##*/}.new" "$dest/${file##*/}"
done
mv "$work/staged.dmg" "$out/Dingo-$version-macos-arm64.dmg"

