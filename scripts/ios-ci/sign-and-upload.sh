#!/usr/bin/env bash
# Build, manually sign, export, and upload an iOS TestFlight IPA on a fresh macOS CI runner.
# Exits immediately once Apple accepts the binary transfer (no macOS waiting for ASC processing).
set -euo pipefail
umask 077

[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_OS:-}" == macOS ]] || {
    echo "error: scripts/ios-ci/sign-and-upload.sh must run only on a macOS GitHub Actions runner" >&2
    exit 1
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$ROOT"

work="$(mktemp -d "$RUNNER_TEMP/dingo-ios-release.XXXXXXXX")"
chain="$work/ios-release.keychain-db"
priv_keys_dir="$work/private_keys"
mkdir -p "$priv_keys_dir"
chmod 700 "$priv_keys_dir"

orig_keychains=()
while IFS= read -r line; do
    cleaned="$(echo "$line" | sed -e 's/^[[:space:]]*"//' -e 's/"[[:space:]]*$//')"
    [[ -n "$cleaned" ]] && orig_keychains+=("$cleaned")
done < <(security list-keychains -d user)

installed_profiles=()
cleanup() {
    security delete-keychain "$chain" 2>/dev/null || true
    if [[ ${#orig_keychains[@]} -gt 0 ]]; then
        security list-keychains -d user -s "${orig_keychains[@]}" 2>/dev/null || true
    fi
    for p in "${installed_profiles[@]:-}"; do
        [[ -n "$p" ]] && rm -f "$p"
    done
    rm -rf "$work"
}
trap cleanup EXIT

decode_b64() {
    local raw="$1"
    local dst="$2"
    [[ -n "$raw" ]] || { echo "error: missing required base64 secret for $(basename "$dst")" >&2; exit 1; }
    printf '%s' "$raw" | tr -d '[:space:]' | base64 -D > "$dst"
    test -s "$dst"
}

[[ -n "${ASC_KEY_ID:-}" && -n "${ASC_ISSUER_ID:-}" && -n "${ASC_PRIVATE_KEY:-}" ]] || {
    echo "error: missing App Store Connect API credentials" >&2
    exit 1
}
[[ -n "${IOS_BUILD:-}" && "${IOS_BUILD}" =~ ^[1-9][0-9]*$ ]] || {
    echo "error: IOS_BUILD must be a positive integer" >&2
    exit 1
}
expected_apple_version="${EXPECTED_APPLE_VERSION:-$(python3 "$SCRIPT_DIR/ios_config.py")}"
expected_product_version="${EXPECTED_PRODUCT_VERSION:-}"
embed_server="${DINGO_IOS_EMBED_SERVER:-false}"

decode_b64 "${DINGO_IOS_CERT_P12:-}" "$work/cert.p12"
decode_b64 "${DINGO_IOS_APP_PROFILE:-}" "$work/app.mobileprovision"
decode_b64 "${DINGO_IOS_TUNNEL_PROFILE:-}" "$work/tunnel.mobileprovision"

# Decode ASC .p8 key (accepts raw PEM or base64-encoded PEM) without printing key bytes.
python3 - "$priv_keys_dir/AuthKey_${ASC_KEY_ID}.p8" <<'PY'
import os, sys
from pathlib import Path
sys.path.insert(0, "scripts/ios-ci")
from asc_client import decode_p8_pem

pem = decode_p8_pem(os.environ.get("ASC_PRIVATE_KEY", ""))
out = Path(sys.argv[1])
fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "wb") as handle:
    handle.write(pem)
PY

# Clear raw secret payloads from environment as soon as decoded files are written.
unset DINGO_IOS_CERT_P12 DINGO_IOS_APP_PROFILE DINGO_IOS_TUNNEL_PROFILE ASC_PRIVATE_KEY

# Validate provisioning profiles and extract non-secret metadata (UUID, Name, Team ID).
app_meta="$(python3 "$SCRIPT_DIR/parse-profile.py" "$work/app.mobileprovision" --bundle-id net.xvv.dingo.ios)"
tunnel_meta="$(python3 "$SCRIPT_DIR/parse-profile.py" "$work/tunnel.mobileprovision" --bundle-id net.xvv.dingo.ios.tunnel)"

read -r app_uuid app_team <<< "$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["uuid"], d["team_id"])' "$app_meta")"
read -r tunnel_uuid tunnel_team <<< "$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d["uuid"], d["team_id"])' "$tunnel_meta")"
app_name="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["name"])' "$app_meta")"
tunnel_name="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["name"])' "$tunnel_meta")"

if [[ "$app_team" != "$tunnel_team" ]]; then
    echo "error: app and tunnel provisioning profiles belong to different Apple Teams" >&2
    exit 1
fi
team_id="$app_team"

# Install profiles into both legacy and Xcode 16+ locations for manual xcodebuild signing.
for dir in \
    "$HOME/Library/MobileDevice/Provisioning Profiles" \
    "$HOME/Library/Developer/Xcode/UserData/Provisioning Profiles"; do
    mkdir -p "$dir"
    cp "$work/app.mobileprovision" "$dir/$app_uuid.mobileprovision"
    cp "$work/tunnel.mobileprovision" "$dir/$tunnel_uuid.mobileprovision"
    installed_profiles+=("$dir/$app_uuid.mobileprovision" "$dir/$tunnel_uuid.mobileprovision")
done

# Import Apple Distribution certificate into a temporary isolated keychain.
pass="$(openssl rand -hex 32)"
security create-keychain -p "$pass" "$chain"
security set-keychain-settings -lut 7200 "$chain"
security unlock-keychain -p "$pass" "$chain"
security import "$work/cert.p12" -k "$chain" -P "${DINGO_IOS_CERT_PASSWORD:-}" \
    -T /usr/bin/codesign -T /usr/bin/security
unset DINGO_IOS_CERT_PASSWORD
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$pass" "$chain" >/dev/null
unset pass
security list-keychains -d user -s "$chain" "${orig_keychains[@]}"

mapfile_identities=()
while IFS= read -r sha1; do
    [[ -n "$sha1" ]] && mapfile_identities+=("$sha1")
done < <(security find-identity -v -p codesigning "$chain" | awk '/(Apple|iPhone) Distribution:/ {print $2}')

if [[ ${#mapfile_identities[@]} -ne 1 || ! "${mapfile_identities[0]}" =~ ^[0-9A-Fa-f]{40}$ ]]; then
    echo "error: expected exactly one Apple Distribution signing identity in DINGO_IOS_CERT_P12" >&2
    exit 1
fi
identity="${mapfile_identities[0]}"

# Verify the imported certificate OU matches the provisioning profiles' Team ID.
cert_subject="$(security find-certificate -c "Distribution:" -p "$chain" | openssl x509 -noout -subject -nameopt RFC2253)"
if [[ "$cert_subject" != *"OU=${team_id}"* ]]; then
    echo "error: Apple Distribution certificate Team OU does not match provisioning profiles" >&2
    exit 1
fi

echo "Signing configured: App profile='${app_name}', Tunnel profile='${tunnel_name}', build=${IOS_BUILD}, embed_server=${embed_server}"

# Archive with clean umask and explicit embedded-server isolation (never inherit desktop operator vars).
umask 022
archive_path="$ROOT/target/ios/Dingo.xcarchive"
rm -rf "$archive_path"

if [[ "$embed_server" == "true" ]]; then
    [[ -n "${DINGO_IOS_API_URL:-}" && -n "${DINGO_IOS_CONFIG_KEY:-}" ]] || {
        echo "error: embed_server=true requires DINGO_IOS_API_URL and DINGO_IOS_CONFIG_KEY" >&2
        exit 1
    }
    DINGO_SKIP_ENGINE_BUILD=1 \
    IOS_SDK=iphoneos \
    IOS_BUILD="$IOS_BUILD" \
    DINGO_IOS_EMBED_SERVER=true \
    DINGO_API_URL="$DINGO_IOS_API_URL" \
    DINGO_CONFIG_KEY="$DINGO_IOS_CONFIG_KEY" \
    IOS_TEAM_ID="$team_id" \
    IOS_APP_PROFILE="$app_name" \
    IOS_TUNNEL_PROFILE="$tunnel_name" \
    IOS_CODE_SIGN_IDENTITY="$identity" \
    IOS_KEYCHAIN="$chain" \
    IOS_ARCHIVE_PATH="$archive_path" \
        ./scripts/build-ios.sh archive
else
    DINGO_SKIP_ENGINE_BUILD=1 \
    IOS_SDK=iphoneos \
    IOS_BUILD="$IOS_BUILD" \
    DINGO_IOS_EMBED_SERVER=false \
    IOS_TEAM_ID="$team_id" \
    IOS_APP_PROFILE="$app_name" \
    IOS_TUNNEL_PROFILE="$tunnel_name" \
    IOS_CODE_SIGN_IDENTITY="$identity" \
    IOS_KEYCHAIN="$chain" \
    IOS_ARCHIVE_PATH="$archive_path" \
    env -u DINGO_API_URL -u DINGO_CONFIG_KEY \
        ./scripts/build-ios.sh archive
fi

# Verify archived Info.plist versions, minimum OS, embedded server policy, and signature.
verify_args=(
    --archive "$archive_path"
    --expected-apple-version "$expected_apple_version"
    --expected-build "$IOS_BUILD"
    --embed-server "$embed_server"
    --check-signed
)
if [[ -n "$expected_product_version" ]]; then
    verify_args+=(--expected-product-version "$expected_product_version")
fi
python3 "$SCRIPT_DIR/verify-bundle.py" "${verify_args[@]}"

# Export signed App Store Connect IPA without allowing Xcode to mutate our reserved build number.
umask 077
python3 - "$work/ExportOptions.plist" "$team_id" "$identity" "$app_name" "$tunnel_name" <<'PY'
import plistlib, sys
out, team_id, identity, app_name, tunnel_name = sys.argv[1:6]
options = {
    "destination": "export",
    "method": "app-store-connect",
    "signingStyle": "manual",
    "teamID": team_id,
    "signingCertificate": identity,
    "manageAppVersionAndBuildNumber": False,
    "uploadSymbols": True,
    "stripSwiftSymbols": True,
    "provisioningProfiles": {
        "net.xvv.dingo.ios": app_name,
        "net.xvv.dingo.ios.tunnel": tunnel_name,
    },
}
with open(out, "wb") as handle:
    plistlib.dump(options, handle)
PY

export_dir="$work/export"
mkdir -p "$export_dir"
xcodebuild -exportArchive \
    -archivePath "$archive_path" \
    -exportPath "$export_dir" \
    -exportOptionsPlist "$work/ExportOptions.plist"

ipas=()
while IFS= read -r f; do
    [[ -n "$f" ]] && ipas+=("$f")
done < <(find "$export_dir" -maxdepth 1 -type f -name '*.ipa' | sort)

if [[ ${#ipas[@]} -ne 1 ]]; then
    echo "error: expected exactly one exported .ipa, found ${#ipas[@]}" >&2
    exit 1
fi
ipa="${ipas[0]}"
ipa_sha256="$(shasum -a 256 "$ipa" | awk '{print $1}')"

# Upload IPA to App Store Connect WITHOUT --wait so macOS exits as soon as transfer finishes.
upload_json="$work/upload.json"
set +e
API_PRIVATE_KEYS_DIR="$priv_keys_dir" xcrun altool \
    --upload-package "$ipa" \
    --api-key "$ASC_KEY_ID" \
    --api-issuer "$ASC_ISSUER_ID" \
    --output-format json \
    > "$upload_json" 2> "$work/altool.err"
altool_rc=$?
set -e

delivery_uuid="$(python3 - "$upload_json" "$work/altool.err" "$altool_rc" <<'PY'
import json, sys
from pathlib import Path

json_path, err_path, rc = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3])
data = {}
if json_path.is_file() and json_path.stat().st_size > 0:
    try:
        data = json.loads(json_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        data = {}

errors = data.get("product-errors") if isinstance(data, dict) else None
if rc != 0 or errors:
    if isinstance(errors, list) and errors:
        for item in errors:
            if isinstance(item, dict):
                code = item.get("code", "")
                info = item.get("user-info") or item.get("userInfo") or {}
                msg = item.get("message") or info.get("NSLocalizedDescription", "")
                print(f"altool error {code}: {msg}", file=sys.stderr)
    elif err_path.is_file():
        for line in err_path.read_text(encoding="utf-8", errors="replace").splitlines()[:20]:
            lower = line.lower()
            if any(tok in lower for tok in ("private key", "bearer ", "authkey_", "-----begin")):
                continue
            print(line, file=sys.stderr)
    sys.exit(rc if rc != 0 else 1)

def find_delivery_uuid(obj):
    if isinstance(obj, dict):
        for k, v in obj.items():
            field = k.lower().replace("-", "").replace("_", "")
            if field in ("deliveryuuid", "deliveryid") and isinstance(v, str) and v.strip():
                return v.strip()
            found = find_delivery_uuid(v)
            if found:
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = find_delivery_uuid(item)
            if found:
                return found
    return ""

print(find_delivery_uuid(data))
PY
)"

echo "Uploaded IPA for Apple ${expected_apple_version} (${IOS_BUILD}), sha256=${ipa_sha256}, delivery_uuid=${delivery_uuid:-n/a}"

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    {
        echo "build_number=${IOS_BUILD}"
        echo "ipa_sha256=${ipa_sha256}"
        echo "delivery_uuid=${delivery_uuid}"
    } >> "$GITHUB_OUTPUT"
fi
