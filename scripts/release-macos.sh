#!/bin/bash
# Run only on a fresh GitHub-hosted signing runner after the unsigned build.
set -euo pipefail
umask 077
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_OS:-}" == macOS ]]
work=$(mktemp -d "$RUNNER_TEMP/dingo-release.XXXXXXXX")
chain="$work/release.keychain-db"
cleanup() {
    security delete-keychain "$chain" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT

decode() {
    test -n "$1"
    printf '%s' "$1" | base64 -D > "$2"
}
decode "$DINGO_CERT_P12" "$work/cert.p12"
decode "$DINGO_APP_PROFILE" "$work/app.provisionprofile"
decode "$DINGO_EXT_PROFILE" "$work/tunnel.provisionprofile"
decode "$DINGO_NOTARY_KEY" "$work/notary.p8"
unset DINGO_CERT_P12 DINGO_APP_PROFILE DINGO_EXT_PROFILE DINGO_NOTARY_KEY

pass=$(openssl rand -hex 32)
security create-keychain -p "$pass" "$chain"
security set-keychain-settings -lut 7200 "$chain"
security unlock-keychain -p "$pass" "$chain"
security import "$work/cert.p12" -k "$chain" -P "$DINGO_CERT_PASSWORD" -T /usr/bin/codesign
unset DINGO_CERT_PASSWORD
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$pass" "$chain" >/dev/null
security list-keychains -d user -s "$chain"
identity=$(security find-identity -v -p codesigning "$chain" | awk '/Developer ID Application:/ {print $2}')
[[ "$identity" =~ ^[0-9A-Fa-f]{40}$ ]] || { echo "Expected one Developer ID Application identity." >&2; exit 1; }

notarize() {
    xcrun notarytool submit "$1" --wait --timeout 45m --output-format json \
        --key "$work/notary.p8" --key-id "$DINGO_NOTARY_KEY_ID" --issuer "$DINGO_NOTARY_ISSUER" \
        > "$work/result.json"
    cat "$work/result.json"
    test "$(plutil -extract status raw "$work/result.json")" = Accepted
}

if plutil -extract updater json -o - nsh.json >/dev/null 2>&1; then
    decode "$DINGO_UPDATE_SECRET" "$work/update.secret"
fi
unset DINGO_UPDATE_SECRET
umask 022
./scripts/package-macos.sh --app .nsh/out/Dingo.app --skip-engine-build \
    --sign "$identity" --app-profile "$work/app.provisionprofile" --ext-profile "$work/tunnel.provisionprofile"
app=target/macos/Dingo.app
version=$(plutil -extract version raw nsh.json)
out=target/release-feed
mkdir -p "$out"
ditto -c -k --sequesterRsrc --keepParent "$app" "$work/Dingo.zip"
notarize "$work/Dingo.zip"
xcrun stapler staple "$app"
xcrun stapler validate "$app"
spctl --assess --type execute "$app"

./scripts/build-dmg.sh "$identity" "$out"
dmg="$out/Dingo-$version-macos-arm64.dmg"
notarize "$dmg"
xcrun stapler staple "$dmg"
xcrun stapler validate "$dmg"
spctl --assess --type open --context context:primary-signature "$dmg"
codesign --verify --strict "$dmg"
if [[ -s "$work/update.secret" ]]; then
    export DINGO_WINDOWS_ARCHIVE="target/windows-dist/Dingo-$version-windows-x86_64.zip"
    ./scripts/archive-update.sh "$app" "$work/update.secret" "$out"
else
    COPYFILE_DISABLE=1 tar -czf "$out/Dingo-$version-macos-aarch64.tar.gz" -C target/macos Dingo.app
fi
tar -czf "$out/dingo-server-$version-darwin-arm64.tar.gz" -C target/macos 'Dingo Control'

