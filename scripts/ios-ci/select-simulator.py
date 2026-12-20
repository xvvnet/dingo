#!/usr/bin/env python3
"""Select an available iOS Simulator destination compatible with the deployment target."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys


IOS_RUNTIME_RE = re.compile(
    r"(?:^|\.)iOS[- ]([0-9]+)(?:[-.]([0-9]+))?(?:[-.]([0-9]+))?$",
)
MODEL_GEN_RE = re.compile(r"\biPhone\s+([0-9]+)\b", re.IGNORECASE)


def parse_version(text):
    parts = [p for p in str(text).strip().split(".") if p != ""]
    if not parts or any(not p.isdigit() for p in parts):
        raise ValueError(f"Invalid iOS version: {text!r}")
    nums = [int(p) for p in parts]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums[:3])


def parse_ios_runtime_version(runtime_key):
    """Return (major, minor, patch) for an iOS simulator runtime key, or None for non-iOS runtimes."""
    match = IOS_RUNTIME_RE.search(str(runtime_key or "").strip())
    if not match:
        return None
    major = int(match.group(1))
    minor = int(match.group(2) or 0)
    patch = int(match.group(3) or 0)
    return (major, minor, patch)


def _device_rank(ios_version, name, udid):
    lower = name.lower()
    is_not_se = 0 if "se" in lower.split() else 1
    gen_match = MODEL_GEN_RE.search(name)
    generation = int(gen_match.group(1)) if gen_match else 0
    is_standard = 1 if ("pro" not in lower and "plus" not in lower and "mini" not in lower and "air" not in lower) else 0
    return (ios_version, is_not_se, generation, is_standard, -len(name), name, udid)


def select_simulator(payload, *, min_ios="17.0", family="iPhone"):
    """Select the highest compatible available iOS simulator device from `simctl list devices available -j` JSON."""
    if not isinstance(payload, dict) or not isinstance(payload.get("devices"), dict):
        raise ValueError("Invalid simctl JSON payload: missing top-level 'devices' object")

    min_version = parse_version(min_ios)
    family_prefix = str(family or "iPhone").strip().lower()
    candidates = []

    for runtime_key, devices in payload["devices"].items():
        ios_version = parse_ios_runtime_version(runtime_key)
        if ios_version is None or ios_version < min_version:
            continue
        if not isinstance(devices, list):
            continue
        for dev in devices:
            if not isinstance(dev, dict):
                continue
            if dev.get("isAvailable") is not True:
                continue
            udid = str(dev.get("udid") or "").strip()
            name = str(dev.get("name") or "").strip()
            if not udid or not name:
                continue
            if family_prefix and not name.lower().startswith(family_prefix):
                continue
            candidates.append(
                (
                    _device_rank(ios_version, name, udid),
                    {
                        "udid": udid,
                        "name": name,
                        "runtime": str(runtime_key),
                        "ios_version": ".".join(str(x) for x in ios_version[:2]),
                        "destination": f"platform=iOS Simulator,id={udid}",
                    },
                )
            )

    if not candidates:
        raise ValueError(
            f"No available iOS >= {min_ios} simulator found for family '{family}'."
        )

    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def load_simctl_devices(input_path=None):
    if input_path:
        raw = Path(input_path).read_text(encoding="utf-8")
    else:
        raw = subprocess.check_output(
            ["xcrun", "simctl", "list", "devices", "available", "-j"],
            text=True,
        )
    return json.loads(raw)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--min-ios", default="17.0", help="Minimum iOS runtime version (default: 17.0)")
    parser.add_argument("--family", default="iPhone", help="Preferred device name prefix (default: iPhone)")
    parser.add_argument("--input", help="Optional path to cached `simctl list devices available -j` JSON")
    parser.add_argument("--destination", action="store_true", help="Print xcodebuild -destination string")
    parser.add_argument("--json", action="store_true", help="Print selected simulator details as JSON")
    args = parser.parse_args(argv)

    try:
        payload = load_simctl_devices(args.input)
        selected = select_simulator(payload, min_ios=args.min_ios, family=args.family)
    except (OSError, subprocess.SubprocessError, ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(selected, indent=2, sort_keys=True))
    elif args.destination:
        print(selected["destination"])
    else:
        print(selected["udid"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
