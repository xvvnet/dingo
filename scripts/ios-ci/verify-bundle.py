#!/usr/bin/env python3
"""Verify built iOS .app or .xcarchive metadata, versions, minimum OS, privacy manifests, notices, and embedded-server policy."""

import argparse
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import xml.parsers.expat

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ios_config import marketing_version, pinned_engine_config, pinned_nsh_version, verify_ios_capabilities


EXPECTED_APP_ID = "net.xvv.dingo.ios"
EXPECTED_EXT_ID = "net.xvv.dingo.ios.tunnel"
EXPECTED_APP_GROUP = "group.net.xvv.dingo.ios"
EXPECTED_URL_SCHEME = "dingo"
EXPECTED_EXT_POINT = "com.apple.networkextension.packet-tunnel"
EXPECTED_EXT_PRINCIPAL = "DingoPacketTunnelProvider"

REQUIRED_MAIN_BUNDLE_NOTICES = (
    "LICENSE",
    "ThirdPartyNotices.txt",
    "EngineNotices.txt",
)

NOTICE_MARKERS = {
    "LICENSE": ("Apache License",),
    "ThirdPartyNotices.txt": ("nsh-platform-ios",),
    "EngineNotices.txt": ("boring-sys", "meow-ios"),
}

FORBIDDEN_MANIFEST_KEYS = ("updater", "window", "application", "tray")

# Neither Dingo.app nor DingoTunnel.appex declares NSPrivacyAccessedAPICategoryUserDefaults;
# fail verification if any compiled Mach-O executable retains UserDefaults/CFPreferences references.
FORBIDDEN_USER_DEFAULTS_TOKENS = (
    b"AppleICUDateFormatStrings",
    b"standardUserDefaults",
    b"NSUserDefaults",
    b"CFPreferences",
)

# Authoritative Apple PrivacyInfo.xcprivacy schema (matches Xcode DVTCorePlistStructDefs).
PRIVACY_TOP_LEVEL_KEYS = frozenset(
    {
        "NSPrivacyTracking",
        "NSPrivacyTrackingDomains",
        "NSPrivacyAccessedAPITypes",
        "NSPrivacyCollectedDataTypes",
    }
)

PRIVACY_API_ENTRY_KEYS = frozenset(
    {
        "NSPrivacyAccessedAPIType",
        "NSPrivacyAccessedAPITypeReasons",
    }
)

PRIVACY_API_ALLOWED_REASONS = {
    "NSPrivacyAccessedAPICategoryFileTimestamp": frozenset({"0A2A.1", "3B52.1", "C617.1", "DDA9.1"}),
    "NSPrivacyAccessedAPICategorySystemBootTime": frozenset({"35F9.1", "3D61.1", "8FFB.1"}),
    "NSPrivacyAccessedAPICategoryDiskSpace": frozenset({"7D9E.1", "85F4.1", "B728.1", "E174.1"}),
    "NSPrivacyAccessedAPICategoryActiveKeyboards": frozenset({"3EC4.1", "54BD.1"}),
    "NSPrivacyAccessedAPICategoryUserDefaults": frozenset({"1C8F.1", "AC6B.1", "C56D.1", "CA92.1"}),
}

PRIVACY_DATA_ENTRY_KEYS = frozenset(
    {
        "NSPrivacyCollectedDataType",
        "NSPrivacyCollectedDataTypeLinked",
        "NSPrivacyCollectedDataTypeTracking",
        "NSPrivacyCollectedDataTypePurposes",
    }
)

PRIVACY_ALLOWED_DATA_TYPES = frozenset(
    {
        "NSPrivacyCollectedDataTypeAdvertisingData",
        "NSPrivacyCollectedDataTypeAudioData",
        "NSPrivacyCollectedDataTypeBrowsingHistory",
        "NSPrivacyCollectedDataTypeCoarseLocation",
        "NSPrivacyCollectedDataTypeContacts",
        "NSPrivacyCollectedDataTypeCrashData",
        "NSPrivacyCollectedDataTypeCreditInfo",
        "NSPrivacyCollectedDataTypeCustomerSupport",
        "NSPrivacyCollectedDataTypeDeviceID",
        "NSPrivacyCollectedDataTypeEmailAddress",
        "NSPrivacyCollectedDataTypeEmailsOrTextMessages",
        "NSPrivacyCollectedDataTypeEnvironmentScanning",
        "NSPrivacyCollectedDataTypeFitness",
        "NSPrivacyCollectedDataTypeGameplayContent",
        "NSPrivacyCollectedDataTypeHands",
        "NSPrivacyCollectedDataTypeHead",
        "NSPrivacyCollectedDataTypeHealth",
        "NSPrivacyCollectedDataTypeName",
        "NSPrivacyCollectedDataTypeOtherDataTypes",
        "NSPrivacyCollectedDataTypeOtherDiagnosticData",
        "NSPrivacyCollectedDataTypeOtherFinancialInfo",
        "NSPrivacyCollectedDataTypeOtherUsageData",
        "NSPrivacyCollectedDataTypeOtherUserContactInfo",
        "NSPrivacyCollectedDataTypeOtherUserContent",
        "NSPrivacyCollectedDataTypePaymentInfo",
        "NSPrivacyCollectedDataTypePerformanceData",
        "NSPrivacyCollectedDataTypePhoneNumber",
        "NSPrivacyCollectedDataTypePhotosorVideos",
        "NSPrivacyCollectedDataTypePhysicalAddress",
        "NSPrivacyCollectedDataTypePreciseLocation",
        "NSPrivacyCollectedDataTypeProductInteraction",
        "NSPrivacyCollectedDataTypePurchaseHistory",
        "NSPrivacyCollectedDataTypeSearchHistory",
        "NSPrivacyCollectedDataTypeSensitiveInfo",
        "NSPrivacyCollectedDataTypeUserID",
    }
)

PRIVACY_ALLOWED_PURPOSES = frozenset(
    {
        "NSPrivacyCollectedDataTypePurposeAnalytics",
        "NSPrivacyCollectedDataTypePurposeAppFunctionality",
        "NSPrivacyCollectedDataTypePurposeDeveloperAdvertising",
        "NSPrivacyCollectedDataTypePurposeOther",
        "NSPrivacyCollectedDataTypePurposeProductPersonalization",
        "NSPrivacyCollectedDataTypePurposeThirdPartyAdvertising",
    }
)

EXPECTED_APP_API_REASONS = {
    "NSPrivacyAccessedAPICategoryFileTimestamp": frozenset({"C617.1"}),
    "NSPrivacyAccessedAPICategorySystemBootTime": frozenset({"35F9.1", "8FFB.1"}),
}

EXPECTED_EXT_API_REASONS = {
    "NSPrivacyAccessedAPICategoryFileTimestamp": frozenset({"C617.1"}),
    "NSPrivacyAccessedAPICategorySystemBootTime": frozenset({"35F9.1"}),
}

EXPECTED_APP_COLLECTED_DATA_TYPES = frozenset(
    {
        "NSPrivacyCollectedDataTypeEmailAddress",
        "NSPrivacyCollectedDataTypeDeviceID",
        "NSPrivacyCollectedDataTypeOtherUsageData",
    }
)

EXPECTED_EXT_COLLECTED_DATA_TYPES = frozenset(
    {
        "NSPrivacyCollectedDataTypeDeviceID",
        "NSPrivacyCollectedDataTypeOtherUsageData",
    }
)


def parse_version_tuple(version_str):
    parts = (version_str or "").strip().split(".")
    if not parts or any(not p.isdigit() for p in parts):
        raise ValueError(f"Invalid MinimumOSVersion '{version_str}'")
    return tuple(int(p) for p in parts)


def locate_app_bundle(*, archive=None, app=None, search_root=None, sdk="iphoneos"):
    if app:
        path = Path(app)
        if not path.is_dir():
            raise FileNotFoundError(f"App bundle not found: {path}")
        return path
    if archive:
        apps_dir = Path(archive) / "Products" / "Applications"
        candidates = sorted(p for p in apps_dir.glob("*.app") if p.is_dir()) if apps_dir.is_dir() else []
        if len(candidates) != 1:
            raise FileNotFoundError(
                f"Expected exactly 1 .app under {apps_dir}, found {len(candidates)}"
            )
        return candidates[0]
    if search_root:
        root = Path(search_root)
        candidates = [
            p for p in sorted(root.rglob("Dingo.app"))
            if p.is_dir() and (p / "Info.plist").is_file()
        ]
        if sdk:
            sdk_matches = [p for p in candidates if f"-{sdk}" in p.as_posix() or f"/{sdk}/" in p.as_posix()]
            if sdk_matches:
                candidates = sdk_matches
        if len(candidates) != 1:
            names = ", ".join(str(p) for p in candidates) or "none"
            raise FileNotFoundError(
                f"Expected exactly 1 Dingo.app under {root} for sdk '{sdk}', found {len(candidates)} ({names})"
            )
        return candidates[0]
    raise ValueError("Provide one of --archive, --app, or --search-root")


def read_plist(path):
    with open(path, "rb") as handle:
        return plistlib.load(handle)


def verify_privacy_manifest(
    bundle_path,
    label,
    *,
    expected_api_reasons,
    expected_collected_data_types,
):
    """Validate PrivacyInfo.xcprivacy schema, Apple categories/reasons, and expected declarations."""
    errors = []
    manifest_path = Path(bundle_path) / "PrivacyInfo.xcprivacy"
    if not manifest_path.is_file() or manifest_path.stat().st_size == 0:
        return [f"{label} missing non-empty PrivacyInfo.xcprivacy at {manifest_path}"]

    try:
        manifest = read_plist(manifest_path)
    except (plistlib.InvalidFileException, xml.parsers.expat.ExpatError, ValueError, OSError) as exc:
        return [f"{label} PrivacyInfo.xcprivacy is not a valid plist: {exc}"]

    if not isinstance(manifest, dict):
        return [f"{label} PrivacyInfo.xcprivacy root must be a dictionary"]

    unknown_top = sorted(set(manifest.keys()) - PRIVACY_TOP_LEVEL_KEYS)
    if unknown_top:
        errors.append(f"{label} PrivacyInfo.xcprivacy has unknown top-level keys: {unknown_top}")

    tracking = manifest.get("NSPrivacyTracking")
    if not isinstance(tracking, bool) or tracking is not False:
        errors.append(f"{label} PrivacyInfo.xcprivacy NSPrivacyTracking must be false, got {tracking!r}")

    tracking_domains = manifest.get("NSPrivacyTrackingDomains")
    if not isinstance(tracking_domains, list) or len(tracking_domains) != 0:
        errors.append(
            f"{label} PrivacyInfo.xcprivacy NSPrivacyTrackingDomains must be an empty array, got {tracking_domains!r}"
        )

    # Validate NSPrivacyAccessedAPITypes against Apple's exact category/reason schema.
    api_types = manifest.get("NSPrivacyAccessedAPITypes")
    if not isinstance(api_types, list):
        errors.append(f"{label} PrivacyInfo.xcprivacy NSPrivacyAccessedAPITypes must be an array")
    else:
        seen_api_reasons = {}
        api_schema_invalid = False
        for idx, entry in enumerate(api_types):
            if not isinstance(entry, dict):
                errors.append(f"{label} NSPrivacyAccessedAPITypes[{idx}] must be a dictionary")
                api_schema_invalid = True
                continue
            unknown_entry_keys = sorted(set(entry.keys()) - PRIVACY_API_ENTRY_KEYS)
            missing_entry_keys = sorted(PRIVACY_API_ENTRY_KEYS - set(entry.keys()))
            if unknown_entry_keys:
                errors.append(
                    f"{label} NSPrivacyAccessedAPITypes[{idx}] has unknown keys: {unknown_entry_keys}"
                )
                api_schema_invalid = True
            if missing_entry_keys:
                errors.append(
                    f"{label} NSPrivacyAccessedAPITypes[{idx}] missing required keys: {missing_entry_keys}"
                )
                api_schema_invalid = True
                continue

            category = entry.get("NSPrivacyAccessedAPIType")
            reasons = entry.get("NSPrivacyAccessedAPITypeReasons")
            if not isinstance(category, str) or category not in PRIVACY_API_ALLOWED_REASONS:
                errors.append(
                    f"{label} NSPrivacyAccessedAPITypes[{idx}] has unsupported Apple category {category!r}"
                )
                api_schema_invalid = True
                continue
            if category in seen_api_reasons:
                errors.append(f"{label} PrivacyInfo.xcprivacy duplicates API category {category!r}")
                api_schema_invalid = True
                continue
            if not isinstance(reasons, list) or not reasons or any(not isinstance(r, str) for r in reasons):
                errors.append(
                    f"{label} NSPrivacyAccessedAPITypes[{idx}] ({category}) reasons must be a non-empty string array"
                )
                api_schema_invalid = True
                continue
            if len(reasons) != len(set(reasons)):
                errors.append(f"{label} NSPrivacyAccessedAPITypes[{idx}] ({category}) has duplicate reason codes")
                api_schema_invalid = True
            allowed = PRIVACY_API_ALLOWED_REASONS[category]
            invalid_reasons = sorted(set(reasons) - allowed)
            if invalid_reasons:
                errors.append(
                    f"{label} NSPrivacyAccessedAPITypes[{idx}] ({category}) has invalid Apple reason codes: {invalid_reasons}"
                )
                api_schema_invalid = True
                continue
            seen_api_reasons[category] = frozenset(reasons)

        if not api_schema_invalid:
            for category, expected_reasons in sorted(expected_api_reasons.items()):
                actual_reasons = seen_api_reasons.get(category)
                if actual_reasons != expected_reasons:
                    errors.append(
                        f"{label} PrivacyInfo.xcprivacy {category}: expected reasons "
                        f"{sorted(expected_reasons)!r}, got {sorted(actual_reasons) if actual_reasons is not None else None!r}"
                    )
            extra_categories = sorted(set(seen_api_reasons.keys()) - set(expected_api_reasons.keys()))
            if extra_categories:
                errors.append(
                    f"{label} PrivacyInfo.xcprivacy declares unexpected API categories: {extra_categories}"
                )

    # Validate NSPrivacyCollectedDataTypes against Apple's exact data-type/purpose schema.
    collected = manifest.get("NSPrivacyCollectedDataTypes")
    if not isinstance(collected, list):
        errors.append(f"{label} PrivacyInfo.xcprivacy NSPrivacyCollectedDataTypes must be an array")
    else:
        seen_data_types = set()
        for idx, entry in enumerate(collected):
            if not isinstance(entry, dict):
                errors.append(f"{label} NSPrivacyCollectedDataTypes[{idx}] must be a dictionary")
                continue
            unknown_entry_keys = sorted(set(entry.keys()) - PRIVACY_DATA_ENTRY_KEYS)
            missing_entry_keys = sorted(PRIVACY_DATA_ENTRY_KEYS - set(entry.keys()))
            if unknown_entry_keys:
                errors.append(
                    f"{label} NSPrivacyCollectedDataTypes[{idx}] has unknown keys: {unknown_entry_keys}"
                )
            if missing_entry_keys:
                errors.append(
                    f"{label} NSPrivacyCollectedDataTypes[{idx}] missing required keys: {missing_entry_keys}"
                )
                continue

            data_type = entry.get("NSPrivacyCollectedDataType")
            linked = entry.get("NSPrivacyCollectedDataTypeLinked")
            used_for_tracking = entry.get("NSPrivacyCollectedDataTypeTracking")
            purposes = entry.get("NSPrivacyCollectedDataTypePurposes")

            if not isinstance(data_type, str) or data_type not in PRIVACY_ALLOWED_DATA_TYPES:
                errors.append(
                    f"{label} NSPrivacyCollectedDataTypes[{idx}] has unsupported Apple data type {data_type!r}"
                )
                continue
            if data_type in seen_data_types:
                errors.append(f"{label} PrivacyInfo.xcprivacy duplicates collected data type {data_type!r}")
                continue
            seen_data_types.add(data_type)

            if not isinstance(linked, bool):
                errors.append(
                    f"{label} NSPrivacyCollectedDataTypes[{idx}] ({data_type}) Linked must be boolean"
                )
            if not isinstance(used_for_tracking, bool) or used_for_tracking is not False:
                errors.append(
                    f"{label} NSPrivacyCollectedDataTypes[{idx}] ({data_type}) Tracking must be false"
                )
            if not isinstance(purposes, list) or not purposes or any(not isinstance(p, str) for p in purposes):
                errors.append(
                    f"{label} NSPrivacyCollectedDataTypes[{idx}] ({data_type}) Purposes must be a non-empty string array"
                )
                continue
            invalid_purposes = sorted(set(purposes) - PRIVACY_ALLOWED_PURPOSES)
            if invalid_purposes:
                errors.append(
                    f"{label} NSPrivacyCollectedDataTypes[{idx}] ({data_type}) has invalid Apple purposes: {invalid_purposes}"
                )

        if seen_data_types != expected_collected_data_types:
            errors.append(
                f"{label} PrivacyInfo.xcprivacy collected data types mismatch: "
                f"expected {sorted(expected_collected_data_types)!r}, got {sorted(seen_data_types)!r}"
            )

    return errors


def verify_no_user_defaults_binary(bundle_path, plist_data, label):
    """Verify compiled bundle executable (when present) contains zero UserDefaults/CFPreferences references."""
    exe_name = (plist_data or {}).get("CFBundleExecutable")
    if not isinstance(exe_name, str) or not exe_name.strip():
        return []
    exe_path = Path(bundle_path) / exe_name.strip()
    if not exe_path.is_file():
        return []
    raw = exe_path.read_bytes()
    hits = [tok.decode("ascii") for tok in FORBIDDEN_USER_DEFAULTS_TOKENS if tok in raw]
    if hits:
        return [
            f"{label} executable ({exe_path.name}) references undeclared UserDefaults/CFPreferences APIs: {hits}"
        ]
    return []


def verify_bundle(
    app_path,
    *,
    expected_apple_version=None,
    expected_build="1",
    expected_product_version=None,
    min_ios=(17, 0),
    embed_server=False,
    expected_server_url="",
    expected_server_key="",
    check_signed=False,
    repo_root=".",
):
    app_path = Path(app_path)
    if expected_apple_version is None:
        expected_apple_version = marketing_version(repo_root)
    if expected_product_version is None:
        expected_product_version = json.loads(
            (Path(repo_root) / "nsh.json").read_text(encoding="utf-8")
        )["version"]
    expected_nsh_version = pinned_nsh_version(repo_root)

    if not re.fullmatch(r"[1-9][0-9]*", str(expected_build)):
        raise ValueError(f"Expected build must be a positive integer, got '{expected_build}'")

    app_plist_path = app_path / "Info.plist"
    if not app_plist_path.is_file():
        raise FileNotFoundError(f"Missing App Info.plist at {app_plist_path}")
    app_info = read_plist(app_plist_path)

    errors = []

    def expect_eq(label, actual, expected):
        if actual != expected:
            errors.append(f"{label}: expected {expected!r}, got {actual!r}")

    expect_eq("App CFBundleIdentifier", app_info.get("CFBundleIdentifier"), EXPECTED_APP_ID)
    expect_eq("App CFBundleShortVersionString", app_info.get("CFBundleShortVersionString"), expected_apple_version)
    expect_eq("App CFBundleVersion", str(app_info.get("CFBundleVersion", "")), str(expected_build))
    expect_eq("App DingoProductVersion", app_info.get("DingoProductVersion"), expected_product_version)
    expect_eq("App DingoAppGroupIdentifier", app_info.get("DingoAppGroupIdentifier"), EXPECTED_APP_GROUP)
    expect_eq(
        "App DingoTunnelExtensionBundleIdentifier",
        app_info.get("DingoTunnelExtensionBundleIdentifier"),
        EXPECTED_EXT_ID,
    )

    try:
        app_min = parse_version_tuple(app_info.get("MinimumOSVersion", ""))
        if app_min < min_ios:
            errors.append(f"App MinimumOSVersion {app_min} is below required {min_ios}")
    except ValueError as exc:
        errors.append(f"App {exc}")

    schemes = set()
    for url_type in app_info.get("CFBundleURLTypes") or []:
        if isinstance(url_type, dict):
            schemes.update(url_type.get("CFBundleURLSchemes") or [])
    if EXPECTED_URL_SCHEME not in schemes:
        errors.append(f"App CFBundleURLTypes missing required scheme '{EXPECTED_URL_SCHEME}'")
    if not app_info.get("NSCameraUsageDescription"):
        errors.append("App Info.plist missing NSCameraUsageDescription for the NSH QR scanner")

    verify_ios_capabilities(app_path / "nsh", repo_root)
    # Verify full NSH bytecode bundle is embedded (not a stub).
    for rel in ("nsh/bundle.nshc", "nsh/app.json"):
        target = app_path / rel
        if not target.is_file() or target.stat().st_size == 0:
            errors.append(f"App missing non-empty NSH bundle file: {rel}")
    if (app_path / "nsh/bundle.js.map").exists():
        errors.append("App must not ship nsh/bundle.js.map source map")

    # NSH's release compiler retains imported module names as bytecode atoms.
    bytecode_path = app_path / "nsh/bundle.nshc"
    if bytecode_path.is_file():
        bytecode = bytecode_path.read_bytes()
        for module in ("nsh/updater", "nsh/desktop", "nsh-updater"):
            if module.encode("ascii") in bytecode:
                errors.append(f"iOS bytecode contains forbidden desktop/updater token {module}")
    for updater_asset in sorted((app_path / "nsh").rglob("nsh-updater.json")) if (app_path / "nsh").is_dir() else []:
        errors.append(f"iOS bundle contains desktop updater settings: {updater_asset}")

    manifest_path = app_path / "nsh/app.json"
    if manifest_path.is_file():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict):
            raise ValueError("Expected an object in nsh/app.json")
        expect_eq("NSH app ID", manifest.get("id"), app_info.get("CFBundleIdentifier"))
        expect_eq("NSH schemes", manifest.get("schemes"), [EXPECTED_URL_SCHEME])
        expect_eq("NSH display name", manifest.get("name"), app_info.get("CFBundleDisplayName"))
        expect_eq("NSH app version", manifest.get("version"), expected_product_version)
        raw_manifest_build = manifest.get("build")
        if isinstance(raw_manifest_build, bool) or not isinstance(raw_manifest_build, int):
            errors.append(
                f"NSH app build must be a positive integer matching CFBundleVersion, got {raw_manifest_build!r}"
            )
        else:
            expect_eq("NSH app build", raw_manifest_build, int(expected_build))
        expect_eq("NSH pinned version", manifest.get("nsh"), expected_nsh_version)
        for key in FORBIDDEN_MANIFEST_KEYS:
            if key in manifest:
                errors.append(f"iOS nsh/app.json contains forbidden desktop/updater key {key!r}")

    # Verify required license and third-party notices in the main app bundle.
    try:
        engine_pins = pinned_engine_config(repo_root)
    except ValueError as exc:
        errors.append(str(exc))
        engine_pins = None
    for notice_file in REQUIRED_MAIN_BUNDLE_NOTICES:
        notice_path = app_path / notice_file
        if not notice_path.is_file() or notice_path.stat().st_size == 0:
            errors.append(f"App missing non-empty notice file: {notice_file}")
            continue
        notice_text = notice_path.read_text(encoding="utf-8", errors="replace")
        for marker in NOTICE_MARKERS[notice_file]:
            if marker not in notice_text:
                errors.append(f"App {notice_file} missing expected attribution marker {marker!r}")
        if notice_file == "EngineNotices.txt" and engine_pins is not None:
            expected_commit = engine_pins["MEOW_RS_COMMIT"]
            expected_version = engine_pins["MEOW_RS_VERSION"]
            expected_repo = engine_pins["MEOW_RS_REPO"].rstrip("/")
            if f"meow-tunnel {expected_version}" not in notice_text or f"#{expected_commit}" not in notice_text:
                errors.append(
                    f"App EngineNotices.txt does not match pinned meow-rs {expected_version} ({expected_commit})"
                )
            for line in notice_text.splitlines():
                if f"git+{expected_repo}" in line and not line.rstrip().endswith(f"#{expected_commit}"):
                    errors.append(
                        f"App EngineNotices.txt references stale meow-rs revision: {line.strip()}"
                    )

    # Verify App PrivacyInfo.xcprivacy manifest.
    errors.extend(
        verify_privacy_manifest(
            app_path,
            "App",
            expected_api_reasons=EXPECTED_APP_API_REASONS,
            expected_collected_data_types=EXPECTED_APP_COLLECTED_DATA_TYPES,
        )
    )
    errors.extend(verify_no_user_defaults_binary(app_path, app_info, "App"))

    # Locate and verify Packet Tunnel Extension inside PlugIns/.
    plugins_dir = app_path / "PlugIns"
    appex_list = sorted(p for p in plugins_dir.glob("*.appex") if p.is_dir()) if plugins_dir.is_dir() else []
    if len(appex_list) != 1:
        errors.append(f"Expected exactly 1 .appex under {plugins_dir}, found {len(appex_list)}")
        ext_path = None
        ext_info = {}
    else:
        ext_path = appex_list[0]
        errors.extend(
            verify_privacy_manifest(
                ext_path,
                "Extension",
                expected_api_reasons=EXPECTED_EXT_API_REASONS,
                expected_collected_data_types=EXPECTED_EXT_COLLECTED_DATA_TYPES,
            )
        )
        ext_plist = ext_path / "Info.plist"
        if not ext_plist.is_file():
            errors.append(f"Missing Extension Info.plist at {ext_plist}")
            ext_info = {}
        else:
            ext_info = read_plist(ext_plist)
            expect_eq("Extension CFBundleIdentifier", ext_info.get("CFBundleIdentifier"), EXPECTED_EXT_ID)
            expect_eq(
                "Extension CFBundleShortVersionString",
                ext_info.get("CFBundleShortVersionString"),
                expected_apple_version,
            )
            expect_eq("Extension CFBundleVersion", str(ext_info.get("CFBundleVersion", "")), str(expected_build))
            expect_eq("Extension DingoProductVersion", ext_info.get("DingoProductVersion"), expected_product_version)
            expect_eq("Extension DingoAppGroupIdentifier", ext_info.get("DingoAppGroupIdentifier"), EXPECTED_APP_GROUP)
            ns_ext = ext_info.get("NSExtension") or {}
            expect_eq(
                "Extension NSExtensionPointIdentifier",
                ns_ext.get("NSExtensionPointIdentifier"),
                EXPECTED_EXT_POINT,
            )
            expect_eq(
                "Extension NSExtensionPrincipalClass",
                ns_ext.get("NSExtensionPrincipalClass"),
                EXPECTED_EXT_PRINCIPAL,
            )
            try:
                ext_min = parse_version_tuple(ext_info.get("MinimumOSVersion", ""))
                if ext_min < min_ios:
                    errors.append(f"Extension MinimumOSVersion {ext_min} is below required {min_ios}")
            except ValueError as exc:
                errors.append(f"Extension {exc}")
            errors.extend(verify_no_user_defaults_binary(ext_path, ext_info, "Extension"))

    # Verify embedded server config policy on BOTH App and Extension Info.plists.
    for label, plist_data in (("App", app_info), ("Extension", ext_info)):
        if not plist_data:
            continue
        actual_url = (plist_data.get("DingoServerURL") or "").strip()
        actual_key = (plist_data.get("DingoServerKey") or "").strip()
        if not embed_server:
            if actual_url or actual_key:
                errors.append(
                    f"{label} Info.plist must NOT contain DingoServerURL/DingoServerKey when embed_server=false"
                )
        else:
            if actual_url != expected_server_url:
                errors.append(f"{label} DingoServerURL does not match configured DINGO_IOS_API_URL")
            if actual_key != expected_server_key:
                errors.append(f"{label} DingoServerKey does not match configured DINGO_IOS_CONFIG_KEY")

    if check_signed:
        for label, bundle in (("App", app_path), ("Extension", ext_path)):
            if bundle is None:
                continue
            prof = bundle / "embedded.mobileprovision"
            if not prof.is_file() or prof.stat().st_size == 0:
                errors.append(f"{label} missing embedded.mobileprovision")
        proc = subprocess.run(
            ["codesign", "--verify", "--deep", "--strict", str(app_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            errors.append(f"codesign --verify failed: {proc.stderr.strip() or proc.stdout.strip()}")

    if errors:
        raise ValueError("iOS bundle verification failed:\n  - " + "\n  - ".join(errors))

    return {
        "app_path": str(app_path),
        "app_id": app_info.get("CFBundleIdentifier"),
        "ext_id": ext_info.get("CFBundleIdentifier"),
        "apple_version": app_info.get("CFBundleShortVersionString"),
        "build": str(app_info.get("CFBundleVersion")),
        "product_version": app_info.get("DingoProductVersion"),
        "nsh_version": expected_nsh_version,
        "min_os": app_info.get("MinimumOSVersion"),
        "embed_server": embed_server,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", help="Path to .xcarchive")
    parser.add_argument("--app", help="Path to Dingo.app")
    parser.add_argument("--search-root", help="Directory to search for built Dingo.app")
    parser.add_argument("--sdk", default="iphoneos", help="SDK filter when using --search-root")
    parser.add_argument("--expected-apple-version")
    parser.add_argument("--expected-build", required=True)
    parser.add_argument("--expected-product-version", default=None)
    parser.add_argument("--embed-server", choices=("true", "false"), default="false")
    parser.add_argument("--check-signed", action="store_true")
    parser.add_argument("--repo-root", default=".")
    args = parser.parse_args(argv)

    embed = args.embed_server == "true"
    app_path = locate_app_bundle(
        archive=args.archive, app=args.app, search_root=args.search_root, sdk=args.sdk
    )
    summary = verify_bundle(
        app_path,
        expected_apple_version=args.expected_apple_version,
        expected_build=args.expected_build,
        expected_product_version=args.expected_product_version,
        embed_server=embed,
        expected_server_url=os.environ.get("DINGO_IOS_API_URL", "").strip() if embed else "",
        expected_server_key=os.environ.get("DINGO_IOS_CONFIG_KEY", "").strip() if embed else "",
        check_signed=args.check_signed,
        repo_root=args.repo_root,
    )
    print(
        f"Verified {summary['app_id']} + {summary['ext_id']} "
        f"(Apple {summary['apple_version']} build {summary['build']}, "
        f"product {summary['product_version']}, iOS >= {summary['min_os']}, "
        f"embed_server={summary['embed_server']})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
