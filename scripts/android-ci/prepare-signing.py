#!/usr/bin/env python3
"""Validate and materialize Android release signing material for tag releases.

Fail-closed by design: if any signing secret is missing or malformed, this script
exits non-zero so CI never falls back to publishing an unsigned release APK.
"""

import argparse
import base64
import binascii
import os
from pathlib import Path
import shutil
import subprocess
import sys


REQUIRED_SECRETS = (
    "DINGO_ANDROID_KEYSTORE_BASE64",
    "DINGO_ANDROID_STORE_PASSWORD",
    "DINGO_ANDROID_KEY_ALIAS",
    "DINGO_ANDROID_KEY_PASSWORD",
)


def decode_keystore_base64(raw_b64):
    cleaned = "".join((raw_b64 or "").split())
    if not cleaned:
        raise ValueError("DINGO_ANDROID_KEYSTORE_BASE64 is empty")
    try:
        data = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"DINGO_ANDROID_KEYSTORE_BASE64 is not valid base64: {exc}") from exc
    if not data:
        raise ValueError("DINGO_ANDROID_KEYSTORE_BASE64 decoded to 0 bytes")
    return data


def validate_signing_env(env):
    missing = [name for name in REQUIRED_SECRETS if not (env.get(name) or "").strip()]
    if missing:
        raise ValueError(
            "Android release signing material is incomplete in the protected tag environment; "
            f"missing: {', '.join(missing)}. Refusing to build or publish an unsigned APK."
        )
    alias = env["DINGO_ANDROID_KEY_ALIAS"]
    if alias.strip() != alias or any(ch.isspace() for ch in alias):
        raise ValueError("DINGO_ANDROID_KEY_ALIAS must not contain leading/trailing or embedded whitespace")
    keystore_bytes = decode_keystore_base64(env["DINGO_ANDROID_KEYSTORE_BASE64"])
    return keystore_bytes, alias


def verify_keystore_with_keytool(keystore_path, alias, env, *, keytool_bin="keytool"):
    cmd = [
        keytool_bin,
        "-list",
        "-keystore",
        str(keystore_path),
        "-alias",
        alias,
        "-storepass:env",
        "DINGO_ANDROID_STORE_PASSWORD",
    ]
    sub_env = dict(env)
    proc = subprocess.run(
        cmd,
        env=sub_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise ValueError(
            "Android release keystore validation failed (check keystore format, store password, "
            f"and alias '{alias}')"
        )


def materialize_keystore(env, output_path, *, verify_keytool=True, keytool_bin=None):
    keystore_bytes, alias = validate_signing_env(env)
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    if out.exists():
        out.unlink()

    fd = os.open(str(out), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(keystore_bytes)
    except Exception:
        if out.exists():
            out.unlink()
        raise

    if verify_keytool:
        resolved_keytool = keytool_bin or shutil.which("keytool")
        if not resolved_keytool:
            out.unlink(missing_ok=True)
            raise ValueError("keytool not found on PATH; cannot verify Android release keystore")
        try:
            verify_keystore_with_keytool(out, alias, env, keytool_bin=resolved_keytool)
        except Exception:
            out.unlink(missing_ok=True)
            raise

    return str(out.resolve())


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        required=True,
        help="Destination file path for the decoded release keystore (mode 0600)",
    )
    parser.add_argument(
        "--skip-keytool-check",
        action="store_true",
        help="Skip keytool -list verification after decoding",
    )
    args = parser.parse_args(argv)

    try:
        resolved = materialize_keystore(
            os.environ,
            args.out,
            verify_keytool=not args.skip_keytool_check,
        )
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    output_file = os.environ.get("GITHUB_OUTPUT")
    if output_file:
        with open(output_file, "a", encoding="utf-8") as handle:
            print(f"keystore_path={resolved}", file=handle)
    else:
        print(resolved)
    return 0


if __name__ == "__main__":
    sys.exit(main())
