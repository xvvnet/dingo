#!/usr/bin/env python3
"""Verify built iOS .app or .xcarchive metadata, versions, minimum OS, and embedded-server policy."""

import argparse
import json
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys


EXPECTED_APP_ID = "net.xvv.dingo.ios"
EXPECTED_EXT_ID = "net.xvv.dingo.ios.tunnel"
EXPECTED_APP_GROUP = "group.net.xvv.dingo.ios"
EXPECTED_URL_SCHEME = "dingo"
EXPECTED_EXT_POINT = "com.apple.networkextension.packet-tunnel"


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


def verify_bundle(
    app_path,
    *,
    expected_apple_version="0.1.0",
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
    if expected_product_version is None:
        expected_product_version = json.loads(
            (Path(repo_root) / "nsh.json").read_text(encoding="utf-8")
        )["version"]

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

    # Verify full NSH bytecode bundle is embedded (not a stub).
    for rel in ("nsh/bundle.nshc", "nsh/app.json"):
        target = app_path / rel
        if not target.is_file() or target.stat().st_size == 0:
            errors.append(f"App missing non-empty NSH bundle file: {rel}")

    # Locate and verify Packet Tunnel Extension inside PlugIns/.
    plugins_dir = app_path / "PlugIns"
    appex_list = sorted(p for p in plugins_dir.glob("*.appex") if p.is_dir()) if plugins_dir.is_dir() else []
    if len(appex_list) != 1:
        errors.append(f"Expected exactly 1 .appex under {plugins_dir}, found {len(appex_list)}")
        ext_path = None
        ext_info = {}
    else:
        ext_path = appex_list[0]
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
            try:
                ext_min = parse_version_tuple(ext_info.get("MinimumOSVersion", ""))
                if ext_min < min_ios:
                    errors.append(f"Extension MinimumOSVersion {ext_min} is below required {min_ios}")
            except ValueError as exc:
                errors.append(f"Extension {exc}")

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
        "min_os": app_info.get("MinimumOSVersion"),
        "embed_server": embed_server,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", help="Path to .xcarchive")
    parser.add_argument("--app", help="Path to Dingo.app")
    parser.add_argument("--search-root", help="Directory to search for built Dingo.app")
    parser.add_argument("--sdk", default="iphoneos", help="SDK filter when using --search-root")
    parser.add_argument("--expected-apple-version", default="0.1.0")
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
