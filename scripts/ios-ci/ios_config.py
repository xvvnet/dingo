"""Read and cross-check Dingo/NSH version sources for iOS CI and builds."""

import json
from pathlib import Path
import plistlib
import re
import runpy


def verify_ios_capabilities(nsh_dir, repo_root):
    # Resolve the verifier from this script, even when checking a fixture repo.
    verifier = Path(__file__).resolve().parents[1] / "capabilities-ci/verify-capabilities.py"
    verify = runpy.run_path(str(verifier))["verify_capabilities"]
    path = Path(nsh_dir) / "capabilities.json"
    if not path.is_file():
        raise ValueError(f"Missing capabilities.json: {path}")
    verify(path, target="ios", nsh_json=Path(repo_root) / "nsh.json")


def _repo_root(repo_root):
    return Path(repo_root or Path(__file__).resolve().parents[2])


def load_nsh_config(repo_root=Path(__file__).resolve().parents[2]):
    path = _repo_root(repo_root) / "nsh.json"
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"Unable to read {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Expected a JSON object in {path}")
    return data


def pinned_nsh_version(repo_root=Path(__file__).resolve().parents[2]):
    """Return the exact NSH CLI version from nsh.json's `"nsh": "=X.Y.Z"` pin."""
    data = load_nsh_config(repo_root)
    pin = data.get("nsh")
    if not isinstance(pin, str) or not re.fullmatch(r"=[0-9]+\.[0-9]+\.[0-9]+", pin):
        raise ValueError(
            f"nsh.json must pin an exact NSH CLI version ('=X.Y.Z'), got {pin!r}"
        )
    return pin[1:]


def product_version(repo_root=Path(__file__).resolve().parents[2]):
    data = load_nsh_config(repo_root)
    version = str(data.get("version", "")).strip()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError(f"Invalid product version in nsh.json: {version!r}")
    return version


def product_build(repo_root=Path(__file__).resolve().parents[2]):
    data = load_nsh_config(repo_root)
    build = data.get("build")
    if isinstance(build, bool) or not isinstance(build, int) or build <= 0:
        raise ValueError(f"Invalid build number in nsh.json: {build!r}")
    return build


def pinned_engine_config(repo_root=Path(__file__).resolve().parents[2]):
    """Read immutable upstream meow-ios / meow-rs pins from engine/pin.env."""
    path = _repo_root(repo_root) / "engine/pin.env"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"Unable to read {path}: {exc}") from exc
    pins = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        pins[key.strip()] = val.strip().strip('"').strip("'")
    for key in ("MEOW_IOS_REPO", "MEOW_IOS_COMMIT", "MEOW_RS_REPO", "MEOW_RS_TAG", "MEOW_RS_COMMIT"):
        if not pins.get(key):
            raise ValueError(f"Missing required pin {key!r} in {path}")
    for key in ("MEOW_IOS_COMMIT", "MEOW_RS_COMMIT"):
        if not re.fullmatch(r"[0-9a-f]{40}", pins[key]):
            raise ValueError(f"Invalid commit SHA for {key} in {path}: {pins[key]!r}")
    if not re.fullmatch(r"v?[0-9]+\.[0-9]+\.[0-9]+", pins["MEOW_RS_TAG"]):
        raise ValueError(f"Invalid MEOW_RS_TAG in {path}: {pins['MEOW_RS_TAG']!r}")
    pins["MEOW_RS_VERSION"] = pins["MEOW_RS_TAG"].lstrip("v")
    return pins


def marketing_version(repo_root=Path(__file__).resolve().parents[2]):
    config = _repo_root(repo_root) / "platform/ios/Config/Shared.xcconfig"
    values = re.findall(r"(?m)^[ \t]*MARKETING_VERSION[ \t]*=(.*)$", config.read_text(encoding="utf-8"))
    if len(values) != 1:
        raise ValueError(f"Expected one MARKETING_VERSION in {config}")
    version = values[0].split("//", 1)[0].strip()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError(f"Invalid MARKETING_VERSION in {config}")
    return version


def build_app_manifest(
    repo_root,
    info_plist,
    *,
    build=None,
    product_version_override=None,
):
    """Build the canonical iOS NSH app.json from tracked Xcode metadata and nsh.json.

    `version` tracks the locked product version in nsh.json, `build` the iOS
    CFBundleVersion, and `nsh` the exact pinned NSH CLI version. This keeps the
    generated mobile app manifest consistent with the NSH runtime lock.
    """
    root = _repo_root(repo_root)
    locked_version = pinned_nsh_version(root)
    canonical_product_version = product_version(root)
    if product_version_override is not None and str(product_version_override) != canonical_product_version:
        raise ValueError(
            f"Product version {product_version_override!r} does not match nsh.json version "
            f"{canonical_product_version!r}"
        )
    build_number = product_build(root) if build is None else build
    if isinstance(build_number, bool):
        raise ValueError(f"Invalid iOS build number: {build_number!r}")
    try:
        build_number = int(str(build_number))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid iOS build number: {build_number!r}") from exc
    if build_number <= 0:
        raise ValueError(f"Invalid iOS build number: {build_number!r}")

    with open(info_plist, "rb") as handle:
        info = plistlib.load(handle)

    schemes = [
        scheme
        for item in info.get("CFBundleURLTypes", [])
        for scheme in item.get("CFBundleURLSchemes", [])
    ]
    return {
        "id": info["DingoAppBundleIdentifier"],
        "name": info["CFBundleDisplayName"],
        "schemes": schemes,
        "version": canonical_product_version,
        "build": build_number,
        "nsh": locked_version,
    }


if __name__ == "__main__":
    print(marketing_version())
