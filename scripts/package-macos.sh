#!/usr/bin/env bash
set -euo pipefail

# Package Dingo macOS .app with its real NEPacketTunnelProvider System Extension
# (linked with meow-ios-ffi), patched plists, profile-derived entitlements,
# host+extension otool verification, safe stage-and-replace output handling, and
# optional signing (unsigned local build, ad-hoc local build, or Developer ID).

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

read_nsh_json() {
    local key="$1"
    local fallback="$2"
    if [[ -f "$REPO_ROOT/nsh.json" ]]; then
        python3 - "$REPO_ROOT/nsh.json" "$key" "$fallback" <<'PY'
import json, sys
path, key, fallback = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    val = data.get(key)
    print(fallback if val is None or str(val) == "" else str(val))
except Exception:
    print(fallback)
PY
    else
        echo "$fallback"
    fi
}

DEFAULT_BUNDLE_ID="$(read_nsh_json id net.xvv.dingo)"
APP_INPUT="${DINGO_APP_PATH:-}"
OUTPUT_APP="${DINGO_OUTPUT_APP:-$REPO_ROOT/target/macos/Dingo.app}"
IN_PLACE=0
EXPLICIT_BUNDLE_ID="${DINGO_BUNDLE_ID:-}"
EXPLICIT_EXT_BUNDLE_ID="${DINGO_EXT_BUNDLE_ID:-}"
EXPLICIT_TEAM_ID="${DINGO_TEAM_ID:-}"
EXPLICIT_APP_GROUP="${DINGO_APP_GROUP:-}"
EXPLICIT_NE_MACH_SERVICE_NAME="${DINGO_NE_MACH_SERVICE_NAME:-}"
EXPLICIT_NE_ENTITLEMENT="${DINGO_NE_ENTITLEMENT:-}"
APP_VERSION="${DINGO_APP_VERSION:-$(read_nsh_json version 1.0.0)}"
APP_BUILD="${DINGO_APP_BUILD:-$(read_nsh_json build 1)}"
ARCH="${DINGO_ARCH:-$(uname -m)}"
MIN_MACOS="${DINGO_MIN_MACOS:-14.0}"
ENGINE_DIR="${DINGO_ENGINE_DIR:-$REPO_ROOT/target/engine}"
EXT_BUNDLE_INPUT="${DINGO_EXT_BUNDLE_PATH:-}"
SIGN_IDENTITY="${DINGO_SIGN_IDENTITY:-${CODESIGN_IDENTITY:-}}"
SIGN_MODE="${DINGO_SIGN_MODE:-}"
APP_PROFILE="${DINGO_APP_PROVISIONING_PROFILE:-}"
EXT_PROFILE="${DINGO_EXT_PROVISIONING_PROFILE:-}"
WITH_RESTRICTED_ENTITLEMENTS="${DINGO_WITH_RESTRICTED_ENTITLEMENTS:-0}"
VALIDATE_PROFILES_ONLY=0
SKIP_ENGINE_BUILD=0
VERIFY=1

usage() {
    cat <<'EOF'
Usage: scripts/package-macos.sh [options]

Packages the Dingo macOS .app with its embedded NEPacketTunnelProvider System
Extension (Contents/Library/SystemExtensions/<ext-bundle-id>.systemextension).

Options:
  --app <path>                    Existing unsigned .app bundle built from nsh.json (skips `nsh package --target macos`)
  --output <path>                 Destination Dingo*.app path (default: target/macos/Dingo.app)
  --in-place                      Modify --app in place instead of staging to --output
  --bundle-id <id>                Override app CFBundleIdentifier (default: derived from profile or nsh.json)
  --ext-bundle-id <id>            Override system extension bundle ID (default: derived from profile or <bundle-id>.tunnel)
  --team-id <id>                  Apple Team ID (validated against profiles in developer-id mode)
  --app-group <group>             macOS App Group identifier (default: derived from profiles or <team-id>.<bundle-id>)
  --mach-service-name <name>      NetworkExtension NEMachServiceName (default: <app-group>.DingoTunnel)
  --version <ver>                 Extension CFBundleShortVersionString (default: from nsh.json; the host's comes from nsh.json)
  --build <num>                   Extension CFBundleVersion (default: from nsh.json; the host's comes from nsh.json)
  --arch <arch>                   Extension target arch (default: current machine arch)
  --min-macos <ver>               Minimum macOS version for extension (default: 14.0; host preserves >= 14.0)
  --engine-dir <dir>              Directory with libmeow_core.a & meow_core.h (default: target/engine)
  --extension-bundle <path>       Use prebuilt .systemextension instead of compiling one
  --skip-engine-build             Do not auto-run scripts/build-engine.sh
  --sign <identity>               Codesign identity ("Developer ID Application: ..." or "-")
  --sign-mode <mode>              One of: unsigned, adhoc, developer-id (default: inferred from --sign, else unsigned)
  --unsigned                      Shortcut for --sign-mode unsigned
  --app-profile <path>            Provisioning profile for host .app (required with --ext-profile for developer-id)
  --ext-profile <path>            Provisioning profile for .systemextension (required with --app-profile for developer-id)
  --ne-entitlement <value>        NetworkExtension entitlement value
                                  (default: derived from profiles, or packet-tunnel-provider-systemextension)
  --with-restricted-entitlements  Include com.apple.developer.* entitlements when ad-hoc signing
                                  (only for AMFI/SIP-disabled development machines)
  --validate-profiles             Validate both provisioning profiles, print derived JSON metadata, and exit
  --no-verify                     Skip post-package validation
  -h, --help                      Show this help

Environment overrides:
  DINGO_APP_PATH, DINGO_OUTPUT_APP, DINGO_BUNDLE_ID, DINGO_EXT_BUNDLE_ID,
  DINGO_TEAM_ID, DINGO_APP_GROUP, DINGO_NE_MACH_SERVICE_NAME,
  DINGO_APP_VERSION, DINGO_APP_BUILD, DINGO_ARCH, DINGO_MIN_MACOS,
  DINGO_ENGINE_DIR, DINGO_SIGN_IDENTITY / CODESIGN_IDENTITY, DINGO_SIGN_MODE,
  DINGO_APP_PROVISIONING_PROFILE, DINGO_EXT_PROVISIONING_PROFILE,
  DINGO_NE_ENTITLEMENT, DINGO_WITH_RESTRICTED_ENTITLEMENTS
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --app)                          APP_INPUT="$2"; shift 2 ;;
        --output)                       OUTPUT_APP="$2"; shift 2 ;;
        --in-place)                     IN_PLACE=1; shift ;;
        --bundle-id)                    EXPLICIT_BUNDLE_ID="$2"; shift 2 ;;
        --ext-bundle-id)                EXPLICIT_EXT_BUNDLE_ID="$2"; shift 2 ;;
        --team-id)                      EXPLICIT_TEAM_ID="$2"; shift 2 ;;
        --app-group)                    EXPLICIT_APP_GROUP="$2"; shift 2 ;;
        --mach-service-name)            EXPLICIT_NE_MACH_SERVICE_NAME="$2"; shift 2 ;;
        --version)                      APP_VERSION="$2"; shift 2 ;;
        --build)                        APP_BUILD="$2"; shift 2 ;;
        --arch)                         ARCH="$2"; shift 2 ;;
        --min-macos)                    MIN_MACOS="$2"; shift 2 ;;
        --engine-dir)                   ENGINE_DIR="$2"; shift 2 ;;
        --extension-bundle)             EXT_BUNDLE_INPUT="$2"; shift 2 ;;
        --skip-engine-build)            SKIP_ENGINE_BUILD=1; shift ;;
        --sign)                         SIGN_IDENTITY="$2"; shift 2 ;;
        --sign-mode)                    SIGN_MODE="$2"; shift 2 ;;
        --unsigned)                     SIGN_MODE="unsigned"; SIGN_IDENTITY=""; shift ;;
        --app-profile)                  APP_PROFILE="$2"; shift 2 ;;
        --ext-profile)                  EXT_PROFILE="$2"; shift 2 ;;
        --ne-entitlement)               EXPLICIT_NE_ENTITLEMENT="$2"; shift 2 ;;
        --with-restricted-entitlements) WITH_RESTRICTED_ENTITLEMENTS=1; shift ;;
        --validate-profiles)            VALIDATE_PROFILES_ONLY=1; shift ;;
        --no-verify)                    VERIFY=0; shift ;;
        -h|--help)                      usage; exit 0 ;;
        *) echo "error: unknown argument: $1" >&2; usage >&2; exit 2 ;;
    esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
    echo "error: package-macos.sh must be run on macOS" >&2
    exit 1
fi

# Scrub non-Apple linker/include search paths (e.g. Nix/Homebrew) before nsh or clang.
unset IPHONEOS_DEPLOYMENT_TARGET TVOS_DEPLOYMENT_TARGET \
      LIBRARY_PATH CPATH C_INCLUDE_PATH CPLUS_INCLUDE_PATH OBJC_INCLUDE_PATH \
      DYLD_LIBRARY_PATH DYLD_FALLBACK_LIBRARY_PATH \
      NIX_LDFLAGS NIX_CFLAGS_COMPILE

# Resolve signing mode.
if [[ -z "$SIGN_MODE" ]]; then
    if [[ -n "$SIGN_IDENTITY" && "$SIGN_IDENTITY" != "-" ]]; then
        SIGN_MODE="developer-id"
    elif [[ "$SIGN_IDENTITY" == "-" ]]; then
        SIGN_MODE="adhoc"
    else
        SIGN_MODE="unsigned"
    fi
fi

case "$SIGN_MODE" in
    unsigned|adhoc|developer-id) ;;
    *)
        echo "error: invalid --sign-mode '$SIGN_MODE' (expected unsigned, adhoc, or developer-id)" >&2
        exit 2
        ;;
esac

if [[ "$VALIDATE_PROFILES_ONLY" -eq 0 && "$SIGN_MODE" == "developer-id" && ( -z "$SIGN_IDENTITY" || "$SIGN_IDENTITY" == "-" ) ]]; then
    echo "error: --sign-mode developer-id requires --sign \"Developer ID Application: ...\"" >&2
    exit 2
fi

if [[ -n "$APP_PROFILE" && -z "$EXT_PROFILE" ]] || [[ -z "$APP_PROFILE" && -n "$EXT_PROFILE" ]]; then
    echo "error: --app-profile and --ext-profile must be provided together" >&2
    exit 2
fi

if [[ "$SIGN_MODE" == "developer-id" || "$VALIDATE_PROFILES_ONLY" -eq 1 ]]; then
    if [[ -z "$APP_PROFILE" || -z "$EXT_PROFILE" ]]; then
        echo "error: Developer ID signing / profile validation requires both --app-profile and --ext-profile" >&2
        exit 2
    fi
fi

WORK_DIR="$(mktemp -d -t dingo-pkg)"
STAGE_SIBLING=""
cleanup() {
    if [[ -n "$STAGE_SIBLING" && -d "$STAGE_SIBLING" ]]; then
        rm -rf "$STAGE_SIBLING"
    fi
    if [[ -n "$WORK_DIR" && -d "$WORK_DIR" ]]; then
        rm -rf "$WORK_DIR"
    fi
}
trap cleanup EXIT

APP_ENTITLEMENTS_OUT="$WORK_DIR/DingoApp.entitlements.plist"
EXT_ENTITLEMENTS_OUT="$WORK_DIR/DingoTunnel.entitlements.plist"
DERIVED_META_JSON="$WORK_DIR/derived-meta.json"

# Step 0: Validate provisioning profiles (when provided) and derive Team ID,
# bundle/application IDs, App Group, NEMachServiceName, and entitlements BEFORE
# invoking nsh, building, mutating files, or signing.
python3 - \
    "$REPO_ROOT" \
    "$SIGN_MODE" \
    "$WITH_RESTRICTED_ENTITLEMENTS" \
    "$VALIDATE_PROFILES_ONLY" \
    "$APP_PROFILE" \
    "$EXT_PROFILE" \
    "$DEFAULT_BUNDLE_ID" \
    "$EXPLICIT_BUNDLE_ID" \
    "$EXPLICIT_EXT_BUNDLE_ID" \
    "$EXPLICIT_TEAM_ID" \
    "$EXPLICIT_APP_GROUP" \
    "$EXPLICIT_NE_MACH_SERVICE_NAME" \
    "$EXPLICIT_NE_ENTITLEMENT" \
    "$APP_ENTITLEMENTS_OUT" \
    "$EXT_ENTITLEMENTS_OUT" \
    "$DERIVED_META_JSON" <<'PY'
import datetime
import fnmatch
import json
import os
import plistlib
import re
import subprocess
import sys

(
    repo_root,
    sign_mode,
    with_restricted_str,
    validate_only_str,
    app_profile_path,
    ext_profile_path,
    default_bundle_id,
    explicit_bundle_id,
    explicit_ext_bundle_id,
    explicit_team_id,
    explicit_app_group,
    explicit_mach_name,
    explicit_ne_ent,
    app_ent_out,
    ext_ent_out,
    meta_out,
) = sys.argv[1:17]

with_restricted = with_restricted_str == "1"
validate_only = validate_only_str == "1"
has_profiles = bool(app_profile_path or ext_profile_path)
effective_dev_id = (sign_mode == "developer-id") or (validate_only and has_profiles)

BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z0-9-]+$")
TEAM_ID_RE = re.compile(r"^[A-Z0-9]{6,20}$")


def fail(msg: str) -> None:
    raise SystemExit(f"error: {msg}")


def matches_apple_pattern(value: str, pattern: str) -> bool:
    if "*" not in pattern:
        return value == pattern
    if pattern == "*":
        return True
    if pattern.endswith(".*"):
        prefix = pattern[:-1]
        return value.startswith(prefix) and len(value) > len(prefix)
    return fnmatch.fnmatchcase(value, pattern)


def decode_profile(path: str, label: str) -> dict:
    if not os.path.isfile(path):
        fail(f"{label} provisioning profile not found: {path}")
    proc = subprocess.run(
        ["security", "cms", "-D", "-i", path],
        capture_output=True,
    )
    if proc.returncode != 0 or not proc.stdout:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        fail(f"failed to decode {label} provisioning profile '{path}' via security cms: {stderr or f'exit {proc.returncode}'}")
    try:
        data = plistlib.loads(proc.stdout)
    except Exception as exc:
        fail(f"{label} provisioning profile '{path}' does not contain a valid plist: {exc}")
    if not isinstance(data, dict):
        fail(f"{label} provisioning profile '{path}' plist root is not a dictionary")

    exp = data.get("ExpirationDate")
    if isinstance(exp, datetime.datetime):
        if exp.tzinfo is None:
            exp_utc = exp.replace(tzinfo=datetime.timezone.utc)
        else:
            exp_utc = exp.astimezone(datetime.timezone.utc)
        now_utc = datetime.datetime.now(datetime.timezone.utc)
        if exp_utc <= now_utc:
            fail(f"{label} provisioning profile '{path}' expired at {exp_utc.isoformat()}")

    platforms = data.get("Platform")
    if platforms is not None:
        if not isinstance(platforms, list) or not any(
            isinstance(p, str) and p.lower() in ("osx", "macos") for p in platforms
        ):
            fail(f"{label} provisioning profile '{path}' does not target macOS (Platform={platforms!r})")

    ent = data.get("Entitlements")
    if not isinstance(ent, dict):
        fail(f"{label} provisioning profile '{path}' missing Entitlements dictionary")

    team_ids = data.get("TeamIdentifier")
    if not isinstance(team_ids, list) or not team_ids or not isinstance(team_ids[0], str) or not team_ids[0].strip():
        fail(f"{label} provisioning profile '{path}' missing TeamIdentifier")
    team_id = team_ids[0].strip()
    if not TEAM_ID_RE.match(team_id):
        fail(f"{label} provisioning profile '{path}' has invalid TeamIdentifier: {team_id!r}")

    ent_team = ent.get("com.apple.developer.team-identifier")
    if ent_team is not None and ent_team != team_id:
        fail(
            f"{label} provisioning profile '{path}' team ID mismatch: "
            f"TeamIdentifier={team_id!r} vs Entitlements.com.apple.developer.team-identifier={ent_team!r}"
        )

    app_id = ent.get("com.apple.application-identifier")
    if not isinstance(app_id, str) or not app_id:
        if "application-identifier" in ent:
            fail(
                f"{label} provisioning profile '{path}' uses iOS 'application-identifier' "
                f"instead of macOS 'com.apple.application-identifier'"
            )
        fail(f"{label} provisioning profile '{path}' missing Entitlements.com.apple.application-identifier")

    expected_prefix = f"{team_id}."
    if not app_id.startswith(expected_prefix) or len(app_id) <= len(expected_prefix):
        fail(
            f"{label} provisioning profile '{path}' com.apple.application-identifier "
            f"({app_id!r}) does not start with TeamIdentifier prefix {expected_prefix!r}"
        )

    return {
        "team_id": team_id,
        "app_id_full": app_id,
        "bundle_pattern": app_id[len(expected_prefix):],
        "entitlements": ent,
        "name": data.get("Name", ""),
        "uuid": data.get("UUID", ""),
    }


def check_no_placeholders(obj, context: str) -> None:
    if isinstance(obj, str):
        if "$(" in obj or re.search(r"@[A-Z0-9_]+@", obj):
            fail(f"unresolved placeholder in {context}: {obj!r}")
    elif isinstance(obj, list):
        for item in obj:
            check_no_placeholders(item, context)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            check_no_placeholders(k, context)
            check_no_placeholders(v, context)


def validate_mach_name(name: str, required_prefix: str = "") -> None:
    if not name or any(c.isspace() for c in name):
        fail(f"invalid NEMachServiceName: {name!r}")
    if "$(" in name or "@" in name:
        fail(f"unresolved placeholder in NEMachServiceName: {name!r}")
    if len(name.encode("utf-8")) > 128:
        fail(f"NEMachServiceName exceeds 128-byte Mach limit: {name!r}")
    if required_prefix and (not name.startswith(required_prefix) or len(name) <= len(required_prefix)):
        fail(
            f"NEMachServiceName ({name!r}) must be prefixed by App Group '{required_prefix}' "
            f"(sandbox requires '<app-group>.<service>')"
        )


def group_allowed(group: str, profile_groups) -> bool:
    if profile_groups is None:
        return True
    if not isinstance(profile_groups, list):
        return False
    return any(isinstance(pat, str) and matches_apple_pattern(group, pat) for pat in profile_groups)


def validate_entitlements_against_profile(ent_dict: dict, profile_ent: dict, label: str) -> None:
    for key, val in ent_dict.items():
        if key == "com.apple.application-identifier":
            pat = profile_ent.get(key)
            if not isinstance(pat, str) or not matches_apple_pattern(val, pat):
                fail(f"{label} entitlement {key}={val!r} is not authorized by profile ({pat!r})")
        elif key == "com.apple.developer.team-identifier":
            prof_team = profile_ent.get(key)
            if prof_team is not None and prof_team != val:
                fail(f"{label} entitlement {key}={val!r} does not match profile ({prof_team!r})")
        elif key == "com.apple.developer.system-extension.install":
            if val is True and profile_ent.get(key) is not True:
                fail(f"{label} entitlement {key}=true is not authorized by profile")
        elif key == "com.apple.developer.networking.networkextension":
            prof_vals = profile_ent.get(key)
            if not isinstance(prof_vals, list) or not all(v in prof_vals for v in val):
                fail(f"{label} entitlement {key}={val!r} is not authorized by profile ({prof_vals!r})")
        elif key == "com.apple.security.application-groups":
            prof_groups = profile_ent.get(key)
            if prof_groups is not None:
                if not isinstance(prof_groups, list) or not all(group_allowed(g, prof_groups) for g in val):
                    fail(f"{label} entitlement {key}={val!r} is not authorized by profile ({prof_groups!r})")


team_id = explicit_team_id
bundle_id = explicit_bundle_id or default_bundle_id
ext_bundle_id = explicit_ext_bundle_id or f"{bundle_id}.tunnel"
ne_entitlement = explicit_ne_ent or "packet-tunnel-provider-systemextension"
app_group = explicit_app_group
ne_mach_service_name = explicit_mach_name
app_application_id = ""
ext_application_id = ""
app_prof = None
ext_prof = None

if has_profiles:
    app_prof = decode_profile(app_profile_path, "app")
    ext_prof = decode_profile(ext_profile_path, "extension")

    if app_prof["team_id"] != ext_prof["team_id"]:
        fail(
            f"app and extension provisioning profiles belong to different teams: "
            f"app={app_prof['team_id']!r}, ext={ext_prof['team_id']!r}"
        )
    team_id = app_prof["team_id"]
    if explicit_team_id and explicit_team_id != team_id:
        fail(f"--team-id ({explicit_team_id!r}) does not match provisioning profiles ({team_id!r})")

    app_pat = app_prof["bundle_pattern"]
    ext_pat = ext_prof["bundle_pattern"]

    if "*" not in app_pat:
        if explicit_bundle_id and explicit_bundle_id != app_pat:
            fail(
                f"--bundle-id ({explicit_bundle_id!r}) does not match app provisioning profile "
                f"com.apple.application-identifier ({app_prof['app_id_full']!r})"
            )
        bundle_id = app_pat
    else:
        bundle_id = explicit_bundle_id or default_bundle_id
        if not matches_apple_pattern(bundle_id, app_pat):
            fail(
                f"app bundle ID ({bundle_id!r}) does not match app provisioning profile "
                f"pattern ({app_prof['app_id_full']!r})"
            )

    if "*" not in ext_pat:
        if explicit_ext_bundle_id and explicit_ext_bundle_id != ext_pat:
            fail(
                f"--ext-bundle-id ({explicit_ext_bundle_id!r}) does not match extension provisioning profile "
                f"com.apple.application-identifier ({ext_prof['app_id_full']!r})"
            )
        ext_bundle_id = ext_pat
    else:
        ext_bundle_id = explicit_ext_bundle_id or f"{bundle_id}.tunnel"
        if not matches_apple_pattern(ext_bundle_id, ext_pat):
            fail(
                f"extension bundle ID ({ext_bundle_id!r}) does not match extension provisioning profile "
                f"pattern ({ext_prof['app_id_full']!r})"
            )

    if not BUNDLE_ID_RE.match(bundle_id):
        fail(f"invalid derived app bundle ID: {bundle_id!r}")
    if not BUNDLE_ID_RE.match(ext_bundle_id):
        fail(f"invalid derived extension bundle ID: {ext_bundle_id!r}")
    if ext_bundle_id == bundle_id:
        fail(f"app and extension provisioning profiles cannot share the same bundle ID: {bundle_id!r}")
    if not ext_bundle_id.startswith(f"{bundle_id}."):
        fail(
            f"extension bundle ID ({ext_bundle_id!r}) must be prefixed by host app bundle ID "
            f"'{bundle_id}.' (check whether --app-profile and --ext-profile were swapped)"
        )

    app_application_id = f"{team_id}.{bundle_id}"
    ext_application_id = f"{team_id}.{ext_bundle_id}"

    app_ent = app_prof["entitlements"]
    ext_ent = ext_prof["entitlements"]

    if app_ent.get("com.apple.developer.system-extension.install") is not True:
        fail(
            "app provisioning profile must grant com.apple.developer.system-extension.install = true "
            "(check whether --app-profile and --ext-profile were swapped)"
        )

    app_ne = app_ent.get("com.apple.developer.networking.networkextension")
    ext_ne = ext_ent.get("com.apple.developer.networking.networkextension")
    if not isinstance(app_ne, list) or not app_ne:
        fail("app provisioning profile missing com.apple.developer.networking.networkextension")
    if not isinstance(ext_ne, list) or not ext_ne:
        fail("extension provisioning profile missing com.apple.developer.networking.networkextension")
    common_ne = [v for v in app_ne if isinstance(v, str) and v in ext_ne]

    allowed_packet_tunnel = ("packet-tunnel-provider-systemextension", "packet-tunnel-provider")
    if explicit_ne_ent:
        if explicit_ne_ent not in allowed_packet_tunnel:
            fail(f"--ne-entitlement must be one of {allowed_packet_tunnel}, got {explicit_ne_ent!r}")
        if explicit_ne_ent not in common_ne:
            fail(
                f"requested --ne-entitlement ({explicit_ne_ent!r}) is not granted by both profiles "
                f"(app={app_ne!r}, ext={ext_ne!r})"
            )
        ne_entitlement = explicit_ne_ent
    else:
        if "packet-tunnel-provider-systemextension" in common_ne:
            ne_entitlement = "packet-tunnel-provider-systemextension"
        elif not effective_dev_id and "packet-tunnel-provider" in common_ne:
            ne_entitlement = "packet-tunnel-provider"
        else:
            fail(
                "both app and extension provisioning profiles must grant "
                "'packet-tunnel-provider-systemextension' in com.apple.developer.networking.networkextension "
                f"(app={app_ne!r}, ext={ext_ne!r})"
            )

    app_groups_prof = app_ent.get("com.apple.security.application-groups")
    ext_groups_prof = ext_ent.get("com.apple.security.application-groups")
    team_prefix = f"{team_id}."
    default_group = f"{team_prefix}{bundle_id}"

    if explicit_app_group:
        if not explicit_app_group.startswith(team_prefix) or len(explicit_app_group) <= len(team_prefix):
            fail(f"--app-group ({explicit_app_group!r}) must start with TeamIdentifier prefix {team_prefix!r}")
        if not group_allowed(explicit_app_group, app_groups_prof):
            fail(f"--app-group ({explicit_app_group!r}) not permitted by app profile ({app_groups_prof!r})")
        if not group_allowed(explicit_app_group, ext_groups_prof):
            fail(f"--app-group ({explicit_app_group!r}) not permitted by extension profile ({ext_groups_prof!r})")
        app_group = explicit_app_group
    else:
        concrete_candidates = []
        for prof_groups, other_groups in ((app_groups_prof, ext_groups_prof), (ext_groups_prof, app_groups_prof)):
            if isinstance(prof_groups, list):
                for g in prof_groups:
                    if (
                        isinstance(g, str)
                        and "*" not in g
                        and g.startswith(team_prefix)
                        and len(g) > len(team_prefix)
                        and group_allowed(g, other_groups)
                        and g not in concrete_candidates
                    ):
                        concrete_candidates.append(g)

        if default_group in concrete_candidates:
            app_group = default_group
        elif concrete_candidates:
            app_group = concrete_candidates[0]
        elif group_allowed(default_group, app_groups_prof) and group_allowed(default_group, ext_groups_prof):
            app_group = default_group
        else:
            fail(
                "no compatible macOS App Group found across app and extension provisioning profiles "
                f"(app={app_groups_prof!r}, ext={ext_groups_prof!r})"
            )

    if explicit_mach_name:
        validate_mach_name(explicit_mach_name, required_prefix=f"{app_group}.")
        ne_mach_service_name = explicit_mach_name
    else:
        ne_mach_service_name = f"{app_group}.DingoTunnel"
        validate_mach_name(ne_mach_service_name, required_prefix=f"{app_group}.")
else:
    if team_id and not TEAM_ID_RE.match(team_id):
        fail(f"invalid --team-id: {team_id!r}")
    if not BUNDLE_ID_RE.match(bundle_id):
        fail(f"invalid --bundle-id: {bundle_id!r}")
    if not BUNDLE_ID_RE.match(ext_bundle_id):
        fail(f"invalid --ext-bundle-id: {ext_bundle_id!r}")
    if ext_bundle_id == bundle_id:
        fail(f"app and extension bundle IDs must differ: {bundle_id!r}")
    if not app_group:
        app_group = f"{team_id}.{bundle_id}" if team_id else bundle_id
    if not ne_mach_service_name:
        ne_mach_service_name = f"{app_group}.DingoTunnel"
    validate_mach_name(ne_mach_service_name)
    if team_id:
        app_application_id = f"{team_id}.{bundle_id}"
        ext_application_id = f"{team_id}.{ext_bundle_id}"

# Build tailored entitlements plists.
app_tpl = os.path.join(repo_root, "platform", "macos", "DingoApp.entitlements.plist")
ext_tpl = os.path.join(repo_root, "platform", "macos", "TunnelExtension", "DingoTunnel.entitlements.plist")
app_adhoc_tpl = os.path.join(repo_root, "platform", "macos", "DingoApp.adhoc.entitlements.plist")
ext_adhoc_tpl = os.path.join(repo_root, "platform", "macos", "TunnelExtension", "DingoTunnel.adhoc.entitlements.plist")

use_restricted = effective_dev_id or with_restricted or (has_profiles and validate_only)

if use_restricted:
    with open(app_tpl, "rb") as f:
        app_ent_dict = plistlib.load(f)
    with open(ext_tpl, "rb") as f:
        ext_ent_dict = plistlib.load(f)

    app_ent_dict["com.apple.developer.system-extension.install"] = True
    app_ent_dict["com.apple.developer.networking.networkextension"] = [ne_entitlement]
    app_ent_dict["com.apple.security.application-groups"] = [app_group]

    ext_ent_dict["com.apple.developer.networking.networkextension"] = [ne_entitlement]
    ext_ent_dict["com.apple.security.application-groups"] = [app_group]

    if team_id:
        app_ent_dict["com.apple.developer.team-identifier"] = team_id
        app_ent_dict["com.apple.application-identifier"] = app_application_id
        ext_ent_dict["com.apple.developer.team-identifier"] = team_id
        ext_ent_dict["com.apple.application-identifier"] = ext_application_id
    else:
        app_ent_dict.pop("com.apple.developer.team-identifier", None)
        app_ent_dict.pop("com.apple.application-identifier", None)
        ext_ent_dict.pop("com.apple.developer.team-identifier", None)
        ext_ent_dict.pop("com.apple.application-identifier", None)

    check_no_placeholders(app_ent_dict, "DingoApp entitlements")
    check_no_placeholders(ext_ent_dict, "DingoTunnel entitlements")

    if has_profiles:
        validate_entitlements_against_profile(app_ent_dict, app_prof["entitlements"], "app")
        validate_entitlements_against_profile(ext_ent_dict, ext_prof["entitlements"], "extension")
else:
    with open(app_adhoc_tpl, "rb") as f:
        app_ent_dict = plistlib.load(f)
    with open(ext_adhoc_tpl, "rb") as f:
        ext_ent_dict = plistlib.load(f)
    check_no_placeholders(app_ent_dict, "DingoApp adhoc entitlements")
    check_no_placeholders(ext_ent_dict, "DingoTunnel adhoc entitlements")

with open(app_ent_out, "wb") as f:
    plistlib.dump(app_ent_dict, f, fmt=plistlib.FMT_XML, sort_keys=True)
with open(ext_ent_out, "wb") as f:
    plistlib.dump(ext_ent_dict, f, fmt=plistlib.FMT_XML, sort_keys=True)

meta = {
    "teamId": team_id,
    "bundleId": bundle_id,
    "extBundleId": ext_bundle_id,
    "appApplicationId": app_application_id,
    "extApplicationId": ext_application_id,
    "neEntitlement": ne_entitlement,
    "appGroup": app_group,
    "neMachServiceName": ne_mach_service_name,
    "appEntitlements": app_ent_dict,
    "extEntitlements": ext_ent_dict,
}
with open(meta_out, "w", encoding="utf-8") as f:
    json.dump(meta, f, indent=2, sort_keys=True)
PY

plutil -lint "$APP_ENTITLEMENTS_OUT" >/dev/null
plutil -lint "$EXT_ENTITLEMENTS_OUT" >/dev/null

# Read derived values back into shell variables safely.
read_meta_field() {
    python3 - "$DERIVED_META_JSON" "$1" <<'PY'
import json, sys
with open(sys.argv[1], "r", encoding="utf-8") as f:
    data = json.load(f)
print(data.get(sys.argv[2], ""))
PY
}

TEAM_ID="$(read_meta_field teamId)"
BUNDLE_ID="$(read_meta_field bundleId)"
EXT_BUNDLE_ID="$(read_meta_field extBundleId)"
NE_ENTITLEMENT="$(read_meta_field neEntitlement)"
APP_GROUP="$(read_meta_field appGroup)"
NE_MACH_SERVICE_NAME="$(read_meta_field neMachServiceName)"

if [[ "$VALIDATE_PROFILES_ONLY" -eq 1 ]]; then
    cat "$DERIVED_META_JSON"
    exit 0
fi

# Step 1: Obtain base host .app (either existing path or `nsh package --target macos`).
if [[ -z "$APP_INPUT" ]]; then
    if ! command -v nsh >/dev/null 2>&1; then
        echo "error: 'nsh' not found in PATH and no --app <path> was supplied" >&2
        exit 1
    fi
    echo "[package-macos] Running: nsh package --target macos (clean LIBRARY_PATH/CPATH)" >&2
    (
        cd "$REPO_ROOT"
        # NSH 0.10 can reuse the last runner without invoking Cargo when only
        # DINGO_API_URL or DINGO_CONFIG_KEY changes. Let Cargo check build.rs
        # on every package, keeping its compiled dependencies cached.
        rm -f .nsh/{rust,rust-describe}/.built/*-macos-app-*.json
        env -u LIBRARY_PATH \
            -u CPATH \
            -u C_INCLUDE_PATH \
            -u CPLUS_INCLUDE_PATH \
            -u OBJC_INCLUDE_PATH \
            -u DYLD_LIBRARY_PATH \
            -u DYLD_FALLBACK_LIBRARY_PATH \
            -u NIX_LDFLAGS \
            -u NIX_CFLAGS_COMPILE \
            -u IPHONEOS_DEPLOYMENT_TARGET \
            -u TVOS_DEPLOYMENT_TARGET \
            nsh package --target macos
    )

    APP_INPUT="$REPO_ROOT/.nsh/out/Dingo.app"
    if [[ ! -d "$APP_INPUT" ]]; then
        echo "error: expected NSH app bundle not found at $APP_INPUT after 'nsh package --target macos'" >&2
        exit 1
    fi
    echo "[package-macos] Using NSH app bundle: $APP_INPUT" >&2
fi

if [[ ! -d "$APP_INPUT" || "$APP_INPUT" != *.app ]]; then
    echo "error: input app bundle does not exist or does not end in .app: $APP_INPUT" >&2
    exit 1
fi
if [[ ! -f "$APP_INPUT/Contents/Info.plist" ]]; then
    echo "error: input app bundle missing Contents/Info.plist: $APP_INPUT" >&2
    exit 1
fi

# Validate input app bundle structure and read its current CFBundleIdentifier.
INPUT_BUNDLE_ID="$(python3 - "$APP_INPUT" <<'PY'
import os, plistlib, sys
app_path = sys.argv[1]
info_path = os.path.join(app_path, "Contents", "Info.plist")
with open(info_path, "rb") as f:
    pl = plistlib.load(f)
if pl.get("CFBundlePackageType") != "APPL":
    raise SystemExit(f"error: input app bundle CFBundlePackageType is not APPL: {app_path}")
exe = pl.get("CFBundleExecutable")
if not isinstance(exe, str) or not exe:
    raise SystemExit(f"error: input app bundle missing CFBundleExecutable: {app_path}")
exe_path = os.path.join(app_path, "Contents", "MacOS", exe)
if not (os.path.isfile(exe_path) and os.access(exe_path, os.X_OK)):
    raise SystemExit(f"error: input app executable missing or not executable: {exe_path}")
print(pl.get("CFBundleIdentifier", ""))
PY
)"

# The host's static metadata is declared by nsh.json (macos.infoPlist and
# macos.infoPlistStrings) and written by `nsh package`; only the bundle IDs and the
# minimum macOS version below vary per package. Refuse a host that lacks it, so a
# stale or foreign --app is never signed with a missing System Extension description.
RES_SRC_DIR="$REPO_ROOT/platform/macos/Resources"
python3 - "$APP_INPUT" "$RES_SRC_DIR" <<'PY'
import os, plistlib, subprocess, sys

app_dir, res_src_dir = sys.argv[1:3]
KEY = "NSSystemExtensionUsageDescription"
LOCALES = ("en", "zh-Hans")


def fail(msg: str) -> None:
    raise SystemExit(f"error: input app bundle {msg}: {app_dir} (declare it in nsh.json macos and rebuild with nsh)")


def load_strings(path: str) -> dict:
    subprocess.run(["plutil", "-lint", "--", path], check=True, stdout=subprocess.DEVNULL)
    return plistlib.loads(subprocess.check_output(["plutil", "-convert", "xml1", "-o", "-", "--", path]))


with open(os.path.join(app_dir, "Contents", "Info.plist"), "rb") as f:
    pl = plistlib.load(f)

for key in ("CFBundleDevelopmentRegion", "CFBundleShortVersionString", "CFBundleVersion"):
    if not pl.get(key):
        fail(f"has no {key}")
locs = pl.get("CFBundleLocalizations")
if not isinstance(locs, list) or not all(loc in locs for loc in LOCALES):
    fail(f"CFBundleLocalizations lacks {', '.join(LOCALES)} ({locs!r})")

expected = {loc: load_strings(os.path.join(res_src_dir, f"{loc}.lproj", "InfoPlist.strings")).get(KEY) for loc in LOCALES}
if not all(isinstance(v, str) and v.strip() for v in expected.values()):
    raise SystemExit(f"error: {res_src_dir} lacks a non-empty {KEY} for each of {', '.join(LOCALES)}")
if pl.get(KEY) != expected["en"]:
    fail(f"{KEY} differs from {res_src_dir}/en.lproj")
for loc in LOCALES:
    path = os.path.join(app_dir, "Contents", "Resources", f"{loc}.lproj", "InfoPlist.strings")
    if os.path.islink(path) or not os.path.isfile(path):
        fail(f"has no {loc}.lproj/InfoPlist.strings")
    if load_strings(path).get(KEY) != expected[loc]:
        fail(f"{loc}.lproj/InfoPlist.strings {KEY} differs from {res_src_dir}/{loc}.lproj")
PY

# Validate output path safety (restrict to expected Dingo app bundle; refuse
# input, ancestors/descendants, symlinks, or arbitrary existing directories).
validate_output_path() {
    python3 - \
        "$OUTPUT_APP" \
        "$APP_INPUT" \
        "$REPO_ROOT" \
        "$ENGINE_DIR" \
        "$EXT_BUNDLE_INPUT" \
        "$APP_PROFILE" \
        "$EXT_PROFILE" \
        "$BUNDLE_ID" \
        "$INPUT_BUNDLE_ID" <<'PY'
import os, plistlib, re, sys

(
    out_raw,
    in_raw,
    repo_root,
    engine_dir,
    ext_in,
    app_prof,
    ext_prof,
    target_bid,
    input_bid,
) = sys.argv[1:10]


def fail(msg: str) -> None:
    raise SystemExit(f"error: unsafe --output path: {msg}")


if not out_raw:
    fail("output path is empty")

out_abs = os.path.abspath(out_raw)
out_name = os.path.basename(out_abs)
if not re.match(r"^Dingo(-[A-Za-z0-9._-]+)?\.app$", out_name):
    fail(f"basename must match Dingo.app or Dingo-*.app (got {out_name!r} for {out_raw!r})")

if os.path.islink(out_abs):
    fail(f"refusing to replace symlink: {out_abs}")

# Canonicalize output by resolving the deepest existing ancestor + remaining tail.
def canonicalize_target(path: str) -> str:
    abs_p = os.path.abspath(path)
    parts = []
    cur = abs_p
    while not os.path.exists(cur) and not os.path.islink(cur):
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        parts.append(os.path.basename(cur))
        cur = parent
    base = os.path.realpath(cur)
    return os.path.normpath(os.path.join(base, *reversed(parts)))


def is_same_or_ancestor(ancestor: str, descendant: str) -> bool:
    try:
        return os.path.commonpath([ancestor, descendant]) == ancestor
    except ValueError:
        return False


out_real = canonicalize_target(out_abs)
in_real = os.path.realpath(in_raw)
repo_real = os.path.realpath(repo_root)
home_real = os.path.realpath(os.path.expanduser("~"))

if out_real == in_real:
    fail(f"output cannot equal input app bundle ({out_real}); use --in-place to modify in place")
if is_same_or_ancestor(out_real, in_real) or is_same_or_ancestor(in_real, out_real):
    fail(f"output ({out_real}) overlaps input app bundle ({in_real})")

protected = [("/", "filesystem root"), (home_real, "HOME"), (repo_real, "repository root")]
if engine_dir:
    protected.append((canonicalize_target(engine_dir), "engine directory"))
if ext_in:
    protected.append((canonicalize_target(ext_in), "extension bundle input"))
if app_prof:
    protected.append((canonicalize_target(app_prof), "app provisioning profile"))
if ext_prof:
    protected.append((canonicalize_target(ext_prof), "extension provisioning profile"))

for p_path, label in protected:
    if is_same_or_ancestor(out_real, p_path):
        fail(f"output ({out_real}) is equal to or an ancestor of {label} ({p_path})")

if os.path.exists(out_abs):
    if not os.path.isdir(out_abs):
        fail(f"refusing to replace existing non-directory: {out_abs}")
    info_path = os.path.join(out_abs, "Contents", "Info.plist")
    if not os.path.isfile(info_path) or os.path.islink(info_path):
        fail(f"refusing to replace existing directory that is not a Dingo .app bundle: {out_abs}")
    try:
        with open(info_path, "rb") as f:
            info = plistlib.load(f)
    except Exception as exc:
        fail(f"refusing to replace existing directory with unreadable Info.plist ({exc}): {out_abs}")
    if info.get("CFBundlePackageType") != "APPL":
        fail(f"refusing to replace existing non-APPL directory: {out_abs}")
    is_dingo_name = (
        info.get("CFBundleExecutable") == "Dingo"
        or info.get("CFBundleName") == "Dingo"
        or info.get("CFBundleDisplayName") == "Dingo"
    )
    existing_bid = info.get("CFBundleIdentifier", "")
    is_dingo_id = (
        existing_bid in (target_bid, input_bid)
        or "DingoTunnelExtensionBundleIdentifier" in info
    )
    if not (is_dingo_name and is_dingo_id):
        fail(
            f"refusing to replace existing bundle that does not look like a Dingo app "
            f"(CFBundleName={info.get('CFBundleName')!r}, CFBundleExecutable={info.get('CFBundleExecutable')!r}, "
            f"CFBundleIdentifier={existing_bid!r}): {out_abs}"
        )
PY
}

if [[ "$IN_PLACE" -eq 0 ]]; then
    validate_output_path
fi

# Helper: validate otool -L for host app (all Mach-O binaries/dylibs) and extension binary.
validate_otool_bundle() {
    local app_dir="$1"
    local ext_bin="$2"
    python3 - "$app_dir" "$ext_bin" <<'PY'
import os, plistlib, subprocess, sys

app_dir, ext_bin = sys.argv[1:3]

def get_dylib_deps(path: str) -> list[str]:
    install_name = None
    try:
        d_out = subprocess.check_output(["otool", "-D", path], text=True, stderr=subprocess.DEVNULL)
        lines = [ln.strip() for ln in d_out.splitlines() if ln.strip() and not ln.endswith(":")]
        if lines:
            install_name = lines[0]
    except subprocess.CalledProcessError:
        pass
    out = subprocess.check_output(["otool", "-L", path], text=True)
    deps = []
    for raw in out.splitlines():
        if not raw.startswith("\t"):
            continue
        lib = raw.strip().split(" (", 1)[0]
        if install_name and lib == install_name:
            continue
        deps.append(lib)
    return deps


def is_macho(path: str) -> bool:
    if not os.path.isfile(path) or os.path.islink(path):
        return False
    try:
        with open(path, "rb") as f:
            magic = f.read(4)
    except OSError:
        return False
    return magic in (
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
        b"\xca\xfe\xba\xbf",
        b"\xbf\xba\xfe\xca",
    )


# 1. Extension binary: ONLY Apple system libraries/frameworks allowed.
ext_bad = [
    lib for lib in get_dylib_deps(ext_bin)
    if not (lib.startswith("/System/Library/") or lib.startswith("/usr/lib/"))
]
if ext_bad:
    raise SystemExit(
        "error: DingoTunnel links non-system dynamic libraries "
        "(incompatible with macOS System Extension sandbox/distribution):\n  "
        + "\n  ".join(ext_bad)
    )

# 2. Host app executable + any Mach-O binaries in Contents/MacOS and Contents/Frameworks.
with open(os.path.join(app_dir, "Contents", "Info.plist"), "rb") as f:
    app_info = plistlib.load(f)
host_exec_name = app_info.get("CFBundleExecutable", "")
host_exec = os.path.join(app_dir, "Contents", "MacOS", host_exec_name)
if not is_macho(host_exec):
    raise SystemExit(f"error: host app executable is not a valid Mach-O binary: {host_exec}")

host_binaries = [host_exec]
for subdir in ("MacOS", "Frameworks"):
    base = os.path.join(app_dir, "Contents", subdir)
    if not os.path.isdir(base):
        continue
    for root, _dirs, files in os.walk(base):
        for fname in files:
            fpath = os.path.join(root, fname)
            if fpath not in host_binaries and is_macho(fpath):
                host_binaries.append(fpath)

allowed_host_prefixes = (
    "/System/Library/",
    "/usr/lib/",
    "@executable_path/",
    "@loader_path/",
    "@rpath/",
)
host_errors = []
for bpath in host_binaries:
    bad = [lib for lib in get_dylib_deps(bpath) if not lib.startswith(allowed_host_prefixes)]
    if bad:
        rel = os.path.relpath(bpath, app_dir)
        host_errors.append(f"{rel}:\n    " + "\n    ".join(bad))

if host_errors:
    raise SystemExit(
        "error: host app links non-system/external dynamic libraries "
        "(ensure LIBRARY_PATH/CPATH are clean when building host):\n  "
        + "\n  ".join(host_errors)
    )
PY
}

# Check the packaged resource before building the extension or modifying --app in place.
CAPABILITIES="$APP_INPUT/Contents/Resources/nsh/capabilities.json"
if [[ ! -f "$CAPABILITIES" ]]; then
    echo "error: missing $CAPABILITIES" >&2
    exit 1
fi
python3 "$REPO_ROOT/scripts/capabilities-ci/verify-capabilities.py" \
    --target macos --nsh-json "$REPO_ROOT/nsh.json" "$CAPABILITIES"

# Step 2: Build (or copy) the real NEPacketTunnelProvider System Extension in WORK_DIR.
if [[ -n "$EXT_BUNDLE_INPUT" ]]; then
    if [[ ! -d "$EXT_BUNDLE_INPUT" ]]; then
        echo "error: --extension-bundle not found: $EXT_BUNDLE_INPUT" >&2
        exit 1
    fi
    BUILT_EXT="$EXT_BUNDLE_INPUT"
else
    BUILD_EXT_ARGS=(
        --bundle-id "$BUNDLE_ID"
        --ext-bundle-id "$EXT_BUNDLE_ID"
        --mach-service-name "$NE_MACH_SERVICE_NAME"
        --version "$APP_VERSION"
        --build "$APP_BUILD"
        --arch "$ARCH"
        --min-macos "$MIN_MACOS"
        --engine-dir "$ENGINE_DIR"
        --output-dir "$WORK_DIR/extensions"
    )
    if [[ -n "$TEAM_ID" ]]; then
        BUILD_EXT_ARGS+=(--team-id "$TEAM_ID")
    fi
    if [[ -n "$APP_GROUP" ]]; then
        BUILD_EXT_ARGS+=(--app-group "$APP_GROUP")
    fi
    if [[ "$SKIP_ENGINE_BUILD" -eq 1 ]]; then
        BUILD_EXT_ARGS+=(--skip-engine-build)
    fi
    BUILT_EXT="$("$SCRIPT_DIR/build-macos-extension.sh" "${BUILD_EXT_ARGS[@]}")"
fi

# Step 3: Assemble into staging .app bundle (never clobbering OUTPUT_APP before verification succeeds).
if [[ "$IN_PLACE" -eq 1 ]]; then
    # Verify host binary otool before mutating --app in place.
    if [[ "$VERIFY" -eq 1 ]]; then
        validate_otool_bundle "$APP_INPUT" "$BUILT_EXT/Contents/MacOS/DingoTunnel"
    fi
    DEST_APP="$APP_INPUT"
else
    OUT_NAME="$(basename "$OUTPUT_APP")"
    STAGED_APP="$WORK_DIR/stage/$OUT_NAME"
    mkdir -p "$WORK_DIR/stage"
    ditto "$APP_INPUT" "$STAGED_APP"
    DEST_APP="$STAGED_APP"
fi

SYSEXT_DIR="$DEST_APP/Contents/Library/SystemExtensions"
EMBEDDED_EXT="$SYSEXT_DIR/${EXT_BUNDLE_ID}.systemextension"
mkdir -p "$SYSEXT_DIR"
if [[ -e "$EMBEDDED_EXT" || -L "$EMBEDDED_EXT" ]]; then
    # Safe replacement of previously embedded extension inside DEST_APP only.
    if [[ -L "$EMBEDDED_EXT" || ! -f "$EMBEDDED_EXT/Contents/Info.plist" ]]; then
        echo "error: unexpected existing entry at $EMBEDDED_EXT" >&2
        exit 1
    fi
    rm -rf "$EMBEDDED_EXT"
fi
ditto "$BUILT_EXT" "$EMBEDDED_EXT"
mkdir -p "$DEST_APP/Contents/Resources"
install -m 0644 "$REPO_ROOT/engine/THIRD_PARTY_LICENSES.md" "$DEST_APP/Contents/Resources/THIRD_PARTY_LICENSES.md"
install -m 0644 "$REPO_ROOT/LICENSE" "$DEST_APP/Contents/Resources/LICENSE"
if [[ -n "${DINGO_RUST_NOTICES:-}" ]]; then
    install -m 0644 "$DINGO_RUST_NOTICES" "$DEST_APP/Contents/Resources/THIRD_PARTY_NOTICES.txt"
fi

# Step 4: Patch only the host values that vary per package (bundle IDs and the >= 14.0
# minimum macOS version; the rest of the host's metadata comes from nsh.json), and
# install localized InfoPlist.strings into and synchronize the embedded system
# extension Info.plist (including NEMachServiceName), before signing.
APP_INFO_PLIST="$DEST_APP/Contents/Info.plist"
EXT_INFO_PLIST="$EMBEDDED_EXT/Contents/Info.plist"
python3 - \
    "$EMBEDDED_EXT" \
    "$RES_SRC_DIR" \
    "$APP_INFO_PLIST" \
    "$EXT_INFO_PLIST" \
    "$BUNDLE_ID" \
    "$EXT_BUNDLE_ID" \
    "$APP_VERSION" \
    "$APP_BUILD" \
    "$MIN_MACOS" \
    "$NE_MACH_SERVICE_NAME" <<'PY'
import os, plistlib, re, shutil, subprocess, sys, tempfile

(
    embedded_ext,
    res_src_dir,
    app_plist_path,
    ext_plist_path,
    bundle_id,
    ext_id,
    version,
    build,
    min_macos,
    mach_name,
) = sys.argv[1:11]

REQUIRED_LOCALES = ("en", "zh-Hans")
USAGE_DESC_KEY = "NSSystemExtensionUsageDescription"


def load_strings_file(path: str) -> dict:
    try:
        xml_bytes = subprocess.check_output(
            ["plutil", "-convert", "xml1", "-o", "-", "--", path],
            stderr=subprocess.PIPE,
        )
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr.decode("utf-8", errors="replace").strip()
        raise SystemExit(f"error: failed to parse strings/plist file {path}: {detail}")
    data = plistlib.loads(xml_bytes)
    if not isinstance(data, dict):
        raise SystemExit(f"error: expected dictionary in strings file: {path}")
    return data


def escape_strings_token(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
             .replace('"', '\\"')
             .replace("\n", "\\n")
             .replace("\r", "\\r")
             .replace("\t", "\\t")
    )


def write_strings_file(path: str, data: dict) -> None:
    parent = os.path.dirname(path)
    fd, tmp_path = tempfile.mkstemp(prefix=".InfoPlist.", suffix=".strings", dir=parent)
    try:
        if all(isinstance(k, str) and isinstance(v, str) for k, v in data.items()):
            lines = [
                f'"{escape_strings_token(k)}" = "{escape_strings_token(v)}";'
                for k, v in sorted(data.items())
            ]
            content = ("\n".join(lines) + "\n").encode("utf-8")
            with os.fdopen(fd, "wb") as f:
                f.write(content)
        else:
            with os.fdopen(fd, "wb") as f:
                plistlib.dump(data, f, fmt=plistlib.FMT_XML, sort_keys=True)
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, path)
    except Exception:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


def install_bundle_localizations(bundle_dir: str, src_entries: dict[str, tuple[str, dict]]) -> None:
    res_dir = os.path.join(bundle_dir, "Contents", "Resources")
    if os.path.islink(res_dir) or (os.path.exists(res_dir) and not os.path.isdir(res_dir)):
        raise SystemExit(f"error: unexpected non-directory or symlink at {res_dir}")
    os.makedirs(res_dir, mode=0o755, exist_ok=True)

    for loc, (src_path, src_data) in src_entries.items():
        lproj_dir = os.path.join(res_dir, f"{loc}.lproj")
        if os.path.islink(lproj_dir) or (os.path.exists(lproj_dir) and not os.path.isdir(lproj_dir)):
            raise SystemExit(f"error: unexpected non-directory or symlink at {lproj_dir}")
        os.makedirs(lproj_dir, mode=0o755, exist_ok=True)

        dst_path = os.path.join(lproj_dir, "InfoPlist.strings")
        if os.path.islink(dst_path):
            raise SystemExit(f"error: refusing to overwrite symlink at {dst_path}")
        if os.path.exists(dst_path):
            if not os.path.isfile(dst_path):
                raise SystemExit(f"error: unexpected non-file at {dst_path}")
            merged = load_strings_file(dst_path)
            merged.update(src_data)
            write_strings_file(dst_path, merged)
        else:
            fd, tmp_path = tempfile.mkstemp(prefix=".InfoPlist.", suffix=".strings", dir=lproj_dir)
            os.close(fd)
            try:
                shutil.copyfile(src_path, tmp_path)
                os.chmod(tmp_path, 0o644)
                os.replace(tmp_path, dst_path)
            except Exception:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)
                raise

        subprocess.run(["plutil", "-lint", "--", dst_path], check=True, stdout=subprocess.DEVNULL)


def merge_localizations(pl: dict, required: tuple[str, ...], label: str) -> None:
    existing = pl.get("CFBundleLocalizations")
    if existing is None:
        merged = []
    elif isinstance(existing, list):
        merged = []
        for item in existing:
            if not isinstance(item, str) or not item:
                raise SystemExit(f"error: invalid entry {item!r} in {label} CFBundleLocalizations")
            if item not in merged:
                merged.append(item)
    else:
        raise SystemExit(f"error: {label} CFBundleLocalizations must be an array of strings")
    for loc in required:
        if loc not in merged:
            merged.append(loc)
    pl["CFBundleLocalizations"] = merged


src_localizations: dict[str, tuple[str, dict]] = {}
for loc in REQUIRED_LOCALES:
    src_path = os.path.join(res_src_dir, f"{loc}.lproj", "InfoPlist.strings")
    if not os.path.isfile(src_path):
        raise SystemExit(f"error: missing localization resource: {src_path}")
    subprocess.run(["plutil", "-lint", "--", src_path], check=True, stdout=subprocess.DEVNULL)
    data = load_strings_file(src_path)
    desc = data.get(USAGE_DESC_KEY)
    if not isinstance(desc, str) or not desc.strip():
        raise SystemExit(f"error: {src_path} missing non-empty {USAGE_DESC_KEY}")
    src_localizations[loc] = (src_path, {USAGE_DESC_KEY: desc})

en_usage_desc = src_localizations["en"][1][USAGE_DESC_KEY]
install_bundle_localizations(embedded_ext, src_localizations)


def parse_ver(v: str) -> tuple[int, ...]:
    parts = []
    for tok in str(v).strip().split("."):
        if not tok.isdigit():
            raise SystemExit(f"error: invalid macOS version string: {v!r}")
        parts.append(int(tok))
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def max_ver(*versions: str) -> str:
    best = None
    best_tuple = None
    for v in versions:
        if not v:
            continue
        t = parse_ver(v)
        if best_tuple is None or t > best_tuple:
            best_tuple = t
            best = str(v).strip()
    return best or "14.0"


with open(app_plist_path, "rb") as f:
    app_pl = plistlib.load(f)

existing_host_min = app_pl.get("LSMinimumSystemVersion")
effective_host_min = max_ver(existing_host_min or "", "14.0", min_macos)

app_pl["CFBundleIdentifier"] = bundle_id
app_pl["DingoTunnelExtensionBundleIdentifier"] = ext_id
app_pl["LSMinimumSystemVersion"] = effective_host_min

with open(app_plist_path, "wb") as f:
    plistlib.dump(app_pl, f, fmt=plistlib.FMT_XML, sort_keys=True)

with open(ext_plist_path, "rb") as f:
    ext_pl = plistlib.load(f)

if not ext_pl.get("CFBundleDevelopmentRegion"):
    ext_pl["CFBundleDevelopmentRegion"] = "en"
merge_localizations(ext_pl, REQUIRED_LOCALES, "extension")
ext_pl["CFBundleIdentifier"] = ext_id
ext_pl["CFBundleShortVersionString"] = ext_pl.get("CFBundleShortVersionString") or version
ext_pl["CFBundleVersion"] = ext_pl.get("CFBundleVersion") or build
ext_pl["LSMinimumSystemVersion"] = ext_pl.get("LSMinimumSystemVersion") or min_macos
ext_pl[USAGE_DESC_KEY] = en_usage_desc
ne = ext_pl.get("NetworkExtension")
if not isinstance(ne, dict):
    ne = {}
ne["NEMachServiceName"] = mach_name
providers = ne.get("NEProviderClasses")
if not isinstance(providers, dict):
    providers = {}
providers["com.apple.networkextension.packet-tunnel"] = "DingoPacketTunnelProvider"
ne["NEProviderClasses"] = providers
ext_pl["NetworkExtension"] = ne

with open(ext_plist_path, "wb") as f:
    plistlib.dump(ext_pl, f, fmt=plistlib.FMT_XML, sort_keys=True)

for path in (app_plist_path, ext_plist_path):
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    leftover = re.findall(r"@[A-Z0-9_]+@|\$\([^)]+\)", text)
    if leftover:
        raise SystemExit(f"error: unresolved template placeholder(s) {leftover} in {path}")
PY

plutil -lint "$APP_INFO_PLIST" >/dev/null
plutil -lint "$EXT_INFO_PLIST" >/dev/null

# Step 5: Embed provisioning profiles when signing with Developer ID (or restricted ad-hoc).
if [[ "$SIGN_MODE" == "developer-id" || ( "$WITH_RESTRICTED_ENTITLEMENTS" -eq 1 && -n "$APP_PROFILE" && -n "$EXT_PROFILE" ) ]]; then
    cp "$EXT_PROFILE" "$EMBEDDED_EXT/Contents/embedded.provisionprofile"
    cp "$APP_PROFILE" "$DEST_APP/Contents/embedded.provisionprofile"
fi

# Step 6: Inside-out signing (or explicit unsigned mode).
if [[ "$SIGN_MODE" == "developer-id" ]]; then
    echo "[package-macos] Signing with Developer ID identity: $SIGN_IDENTITY (team=$TEAM_ID)" >&2
    # Sign nested frameworks / dylibs if present.
    if [[ -d "$DEST_APP/Contents/Frameworks" ]]; then
        while IFS= read -r -d '' item; do
            codesign --force --options runtime --timestamp --sign "$SIGN_IDENTITY" "$item"
        done < <(find "$DEST_APP/Contents/Frameworks" -maxdepth 2 \( -name "*.dylib" -o -name "*.framework" \) -print0)
    fi

    # Sign System Extension first (inside-out).
    codesign --force --options runtime --timestamp \
        --entitlements "$EXT_ENTITLEMENTS_OUT" \
        --sign "$SIGN_IDENTITY" \
        "$EMBEDDED_EXT"

    # Sign host .app last.
    codesign --force --options runtime --timestamp \
        --entitlements "$APP_ENTITLEMENTS_OUT" \
        --sign "$SIGN_IDENTITY" \
        "$DEST_APP"

elif [[ "$SIGN_MODE" == "adhoc" ]]; then
    echo "[package-macos] Ad-hoc signing bundle (restricted entitlements=$WITH_RESTRICTED_ENTITLEMENTS)" >&2
    codesign --force --sign - \
        --entitlements "$EXT_ENTITLEMENTS_OUT" \
        "$EMBEDDED_EXT"
    codesign --force --sign - \
        --entitlements "$APP_ENTITLEMENTS_OUT" \
        "$DEST_APP"

else
    echo "[package-macos] Unsigned local build (skipping codesign)" >&2
    # Strip any stale signature from copied input app so Info.plist edits don't leave a broken seal.
    codesign --remove-signature "$DEST_APP" 2>/dev/null || true
    codesign --remove-signature "$EMBEDDED_EXT" 2>/dev/null || true
fi

# Step 7: Post-package verification on staged bundle BEFORE replacing OUTPUT_APP.
if [[ "$VERIFY" -eq 1 ]]; then
    echo "[package-macos] Verifying bundle layout, plists, NEMachServiceName, host min version, and otool..." >&2
    test -x "$EMBEDDED_EXT/Contents/MacOS/DingoTunnel"
    plutil -lint "$APP_INFO_PLIST" >/dev/null
    plutil -lint "$EXT_INFO_PLIST" >/dev/null

    python3 - "$EMBEDDED_EXT" "$RES_SRC_DIR" "$APP_INFO_PLIST" "$EXT_INFO_PLIST" "$BUNDLE_ID" "$EXT_BUNDLE_ID" "$NE_MACH_SERVICE_NAME" <<'PY'
import os, plistlib, subprocess, sys
embedded_ext, res_src_dir, app_p, ext_p, bid, ext_id, mach_name = sys.argv[1:8]
with open(app_p, "rb") as f:
    app_pl = plistlib.load(f)
with open(ext_p, "rb") as f:
    ext_pl = plistlib.load(f)

if app_pl.get("CFBundleIdentifier") != bid:
    raise SystemExit("error: host CFBundleIdentifier mismatch after packaging")
if app_pl.get("DingoTunnelExtensionBundleIdentifier") != ext_id:
    raise SystemExit("error: host DingoTunnelExtensionBundleIdentifier mismatch after packaging")

host_min = str(app_pl.get("LSMinimumSystemVersion", ""))
parts = [int(x) for x in host_min.split(".") if x.isdigit()]
while len(parts) < 2:
    parts.append(0)
if tuple(parts[:2]) < (14, 0):
    raise SystemExit(f"error: host LSMinimumSystemVersion ({host_min!r}) dropped below required 14.0")

if ext_pl.get("CFBundleIdentifier") != ext_id:
    raise SystemExit("error: extension CFBundleIdentifier mismatch after packaging")
ne = ext_pl.get("NetworkExtension") or {}
if ne.get("NEMachServiceName") != mach_name or not mach_name:
    raise SystemExit(f"error: extension NetworkExtension.NEMachServiceName mismatch: {ne.get('NEMachServiceName')!r}")
providers = ne.get("NEProviderClasses") or {}
if providers.get("com.apple.networkextension.packet-tunnel") != "DingoPacketTunnelProvider":
    raise SystemExit("error: extension NEProviderClasses missing DingoPacketTunnelProvider")

def load_strings(path: str) -> dict:
    subprocess.run(["plutil", "-lint", "--", path], check=True, stdout=subprocess.DEVNULL)
    raw = subprocess.check_output(["plutil", "-convert", "xml1", "-o", "-", "--", path])
    return plistlib.loads(raw)

expected = {}
for loc in ("en", "zh-Hans"):
    expected[loc] = load_strings(os.path.join(res_src_dir, f"{loc}.lproj", "InfoPlist.strings"))["NSSystemExtensionUsageDescription"]

# The host's own copies were checked against the same sources before packaging.
if not ext_pl.get("CFBundleDevelopmentRegion"):
    raise SystemExit("error: extension CFBundleDevelopmentRegion missing after packaging")
locs = ext_pl.get("CFBundleLocalizations")
if not isinstance(locs, list) or "en" not in locs or "zh-Hans" not in locs:
    raise SystemExit(f"error: extension CFBundleLocalizations missing en/zh-Hans: {locs!r}")
if ext_pl.get("NSSystemExtensionUsageDescription") != expected["en"]:
    raise SystemExit("error: extension Info.plist NSSystemExtensionUsageDescription mismatch")
for loc in ("en", "zh-Hans"):
    sp = os.path.join(embedded_ext, "Contents", "Resources", f"{loc}.lproj", "InfoPlist.strings")
    if not os.path.isfile(sp) or os.path.islink(sp):
        raise SystemExit(f"error: extension missing localized {sp}")
    got = load_strings(sp).get("NSSystemExtensionUsageDescription")
    if got != expected[loc]:
        raise SystemExit(f"error: extension {loc} InfoPlist.strings NSSystemExtensionUsageDescription mismatch")
PY

    validate_otool_bundle "$DEST_APP" "$EMBEDDED_EXT/Contents/MacOS/DingoTunnel"

    if [[ "$SIGN_MODE" == "developer-id" || "$SIGN_MODE" == "adhoc" ]]; then
        codesign --verify --strict --verbose=2 "$EMBEDDED_EXT"
        codesign --verify --deep --strict --verbose=2 "$DEST_APP"
    fi
fi

# Step 8: Stage into destination parent and atomically replace OUTPUT_APP on success.
if [[ "$IN_PLACE" -eq 0 ]]; then
    OUT_PARENT="$(dirname "$OUTPUT_APP")"
    OUT_NAME="$(basename "$OUTPUT_APP")"
    mkdir -p "$OUT_PARENT"
    validate_output_path

    STAGE_SIBLING="$(mktemp -d "$OUT_PARENT/.dingo-stage.XXXXXX")"
    ditto "$STAGED_APP" "$STAGE_SIBLING/$OUT_NAME"

    if [[ -e "$OUTPUT_APP" ]]; then
        mv "$OUTPUT_APP" "$STAGE_SIBLING/previous.app"
        if ! mv "$STAGE_SIBLING/$OUT_NAME" "$OUTPUT_APP"; then
            mv "$STAGE_SIBLING/previous.app" "$OUTPUT_APP" || true
            echo "error: failed to move staged bundle into place at $OUTPUT_APP" >&2
            exit 1
        fi
    else
        mv "$STAGE_SIBLING/$OUT_NAME" "$OUTPUT_APP"
    fi

    rm -rf "$STAGE_SIBLING"
    STAGE_SIBLING=""
    FINAL_APP="$OUTPUT_APP"
else
    FINAL_APP="$DEST_APP"
fi

echo "[package-macos] Packaged: $FINAL_APP (mode=$SIGN_MODE, ext=$EXT_BUNDLE_ID, mach=$NE_MACH_SERVICE_NAME)" >&2
echo "$FINAL_APP"
