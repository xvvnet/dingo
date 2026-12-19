#!/usr/bin/env python3
"""Validate TestFlight manual dispatch inputs, main-only branch guard, versions, and runner."""

import base64
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit


APPLE_VERSION = "0.1.0"
VALID_DISTRIBUTIONS = ("upload-only", "internal-only", "external-group")


def parse_bool(value, name):
    raw = ("" if value is None else str(value)).strip().lower()
    if raw in ("", "false", "0", "no"):
        return False
    if raw in ("true", "1", "yes"):
        return True
    raise ValueError(f"Invalid boolean for {name}: expected true or false")


def validate_embedded_server(url, key):
    """Validate explicit iOS-only DINGO_IOS_API_URL / DINGO_IOS_CONFIG_KEY pair."""
    url = (url or "").strip()
    key = (key or "")
    if not url or not key:
        raise ValueError(
            "embed_server=true requires both DINGO_IOS_API_URL and DINGO_IOS_CONFIG_KEY "
            "in the ios-testflight environment (desktop operator defaults are never inherited)"
        )
    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.query
        or parsed.fragment
        or url.endswith("/")
        or any(ch.isspace() for ch in url)
        or parsed.port == 0
    ):
        raise ValueError("DINGO_IOS_API_URL must be a public HTTPS URL with no trailing slash")
    if key.strip() != key:
        raise ValueError("DINGO_IOS_CONFIG_KEY must not contain leading or trailing whitespace")
    try:
        decoded = base64.b64decode(key, validate=True)
    except Exception as exc:
        raise ValueError("DINGO_IOS_CONFIG_KEY must be valid standard base64") from exc
    if len(decoded) != 32:
        raise ValueError("DINGO_IOS_CONFIG_KEY must decode to a 32-byte Ed25519 public key")


def load_changes_module(repo_root):
    changes_path = Path(repo_root) / ".github" / "changes.py"
    spec = importlib.util.spec_from_file_location("dingo_ci_changes", changes_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_xcconfig_marketing_version(repo_root):
    xcconfig = Path(repo_root) / "platform" / "ios" / "Config" / "Shared.xcconfig"
    if not xcconfig.is_file():
        return
    match = re.search(r"(?m)^\s*MARKETING_VERSION\s*=\s*([^\s/]+)", xcconfig.read_text(encoding="utf-8"))
    if not match:
        raise ValueError(f"MARKETING_VERSION missing from {xcconfig}")
    if match.group(1) != APPLE_VERSION:
        raise ValueError(
            f"Shared.xcconfig MARKETING_VERSION is '{match.group(1)}', expected '{APPLE_VERSION}'"
        )


def validate_dispatch(env, repo_root="."):
    event = (env.get("GITHUB_EVENT_NAME") or "").strip()
    ref = (env.get("GITHUB_REF") or "").strip()
    ref_type = (env.get("GITHUB_REF_TYPE") or "").strip()
    if event != "workflow_dispatch":
        raise ValueError(f"TestFlight workflow is manual workflow_dispatch only (got '{event}')")
    if ref != "refs/heads/main" or ref_type != "branch":
        raise ValueError(
            f"TestFlight workflow may only run from refs/heads/main (got ref='{ref}', type='{ref_type}')"
        )

    nsh_path = Path(repo_root) / "nsh.json"
    product_version = json.loads(nsh_path.read_text(encoding="utf-8")).get("version", "")
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", product_version):
        raise ValueError(f"Invalid product version in nsh.json: '{product_version}'")

    check_xcconfig_marketing_version(repo_root)

    distribution = (env.get("INPUT_DISTRIBUTION") or "upload-only").strip()
    if distribution not in VALID_DISTRIBUTIONS:
        raise ValueError(
            f"Unsupported distribution '{distribution}'; expected one of {', '.join(VALID_DISTRIBUTIONS)}"
        )

    external_group = (env.get("INPUT_EXTERNAL_GROUP") or "").strip()
    submit_external_review = parse_bool(env.get("INPUT_SUBMIT_EXTERNAL_REVIEW", "false"), "submit_external_review")
    auto_notify_external = parse_bool(env.get("INPUT_AUTO_NOTIFY_EXTERNAL", "false"), "auto_notify_external")
    embed_server = parse_bool(env.get("INPUT_EMBED_SERVER", "false"), "embed_server")

    if distribution == "external-group":
        if not external_group:
            raise ValueError("external_group is required when distribution is 'external-group'")
    else:
        if external_group:
            raise ValueError(
                f"external_group must be empty when distribution is '{distribution}' "
                "(choose distribution='external-group' explicitly to target external testers)"
            )
        if submit_external_review:
            raise ValueError(
                f"submit_external_review cannot be true when distribution is '{distribution}'"
            )
        if auto_notify_external:
            raise ValueError(
                f"auto_notify_external cannot be true when distribution is '{distribution}'"
            )

    if embed_server:
        # Read ONLY iOS-specific environment variables; never inherit desktop DINGO_API_URL / DINGO_CONFIG_KEY.
        validate_embedded_server(
            env.get("DINGO_IOS_API_URL", ""),
            env.get("DINGO_IOS_CONFIG_KEY", ""),
        )

    changes = load_changes_module(repo_root)
    ios_runner = changes.runners(env)["ios_runner"]
    run_attempt = (env.get("GITHUB_RUN_ATTEMPT") or "1").strip()
    if not re.fullmatch(r"[1-9][0-9]*", run_attempt):
        raise ValueError(f"Invalid GITHUB_RUN_ATTEMPT: '{run_attempt}'")

    return {
        "apple_version": APPLE_VERSION,
        "product_version": product_version,
        "ios_runner": ios_runner,
        "run_attempt": run_attempt,
        "distribution": distribution,
        "external_group": external_group,
        "submit_external_review": str(submit_external_review).lower(),
        "auto_notify_external": str(auto_notify_external).lower(),
        "embed_server": str(embed_server).lower(),
    }


def main():
    result = validate_dispatch(os.environ, repo_root=".")
    output_path = os.environ.get("GITHUB_OUTPUT")
    if output_path:
        with open(output_path, "a", encoding="utf-8") as output:
            for key, value in result.items():
                print(f"{key}={value}", file=output)
    else:
        print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
