#!/usr/bin/env python3
"""Decode and validate an Apple App Store .mobileprovision profile without printing secret content."""

import argparse
from datetime import datetime, timezone
import json
import plistlib
import re
import subprocess
import sys


EXPECTED_APP_GROUP = "group.net.xvv.dingo.ios"
EXPECTED_KEYCHAIN_SUFFIX = ".net.xvv.dingo.ios.shared"
EXPECTED_NE_CAPABILITY = "packet-tunnel-provider"


def decode_mobileprovision(path):
    proc = subprocess.run(
        ["security", "cms", "-D", "-i", str(path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        raise ValueError(f"Failed to decode provisioning profile via security cms (exit {proc.returncode})")
    return plistlib.loads(proc.stdout)


def validate_profile(
    plist_data,
    *,
    expected_bundle_id,
    require_app_store=True,
    now=None,
):
    uuid = (plist_data.get("UUID") or "").strip()
    name = (plist_data.get("Name") or "").strip()
    team_ids = plist_data.get("TeamIdentifier") or []
    team_id = (team_ids[0] if team_ids else "").strip()
    if not uuid:
        raise ValueError("Provisioning profile missing UUID")
    if not name:
        raise ValueError("Provisioning profile missing Name")
    if not re.fullmatch(r"[A-Z0-9]{10}", team_id):
        raise ValueError("Provisioning profile missing valid 10-character TeamIdentifier")

    exp = plist_data.get("ExpirationDate")
    if not isinstance(exp, datetime):
        raise ValueError("Provisioning profile missing ExpirationDate")
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    current = now if now is not None else datetime.now(timezone.utc)
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    if exp <= current:
        raise ValueError(f"Provisioning profile '{name}' expired on {exp.isoformat()}")

    ent = plist_data.get("Entitlements") or {}
    expected_app_id = f"{team_id}.{expected_bundle_id}"
    actual_app_id = ent.get("application-identifier")
    if actual_app_id != expected_app_id:
        raise ValueError(
            f"Provisioning profile '{name}' application-identifier mismatch: "
            f"expected '{expected_app_id}', got '{actual_app_id}'"
        )

    groups = ent.get("com.apple.security.application-groups") or []
    if EXPECTED_APP_GROUP not in groups:
        raise ValueError(
            f"Provisioning profile '{name}' missing App Group '{EXPECTED_APP_GROUP}'"
        )

    keychain_groups = ent.get("keychain-access-groups") or []
    expected_kc = f"{team_id}{EXPECTED_KEYCHAIN_SUFFIX}"
    if expected_kc not in keychain_groups and f"{team_id}.*" not in keychain_groups:
        raise ValueError(
            f"Provisioning profile '{name}' missing Keychain access group '{expected_kc}'"
        )

    ne_caps = ent.get("com.apple.developer.networking.networkextension") or []
    if EXPECTED_NE_CAPABILITY not in ne_caps:
        raise ValueError(
            f"Provisioning profile '{name}' missing NetworkExtension capability '{EXPECTED_NE_CAPABILITY}'"
        )

    if require_app_store:
        if ent.get("get-task-allow"):
            raise ValueError(
                f"Provisioning profile '{name}' has get-task-allow=true (not an App Store profile)"
            )
        if plist_data.get("ProvisionedDevices"):
            raise ValueError(
                f"Provisioning profile '{name}' lists ProvisionedDevices (Ad Hoc/Development, not App Store)"
            )
        if plist_data.get("ProvisionsAllDevices"):
            raise ValueError(
                f"Provisioning profile '{name}' has ProvisionsAllDevices=true (Enterprise, not App Store)"
            )

    return {
        "uuid": uuid,
        "name": name,
        "team_id": team_id,
        "bundle_id": expected_bundle_id,
        "expires_at": exp.strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", help="Path to .mobileprovision file")
    parser.add_argument("--bundle-id", required=True, help="Expected bundle identifier")
    parser.add_argument("--raw-plist", action="store_true", help="Read raw XML/binary plist (for tests)")
    parser.add_argument("--allow-non-app-store", action="store_true")
    args = parser.parse_args(argv)

    if args.raw_plist:
        with open(args.profile, "rb") as handle:
            plist_data = plistlib.load(handle)
    else:
        plist_data = decode_mobileprovision(args.profile)

    info = validate_profile(
        plist_data,
        expected_bundle_id=args.bundle_id,
        require_app_store=not args.allow_non_app_store,
    )
    print(json.dumps(info, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
