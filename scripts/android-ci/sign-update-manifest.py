#!/usr/bin/env python3
"""Enrich an NSH-generated latest.json with Android APK sha256/size and re-sign it.

Why this helper exists:
  `nsh update-manifest` (NSH 0.10.0) only accepts `.tar.gz` and `.zip` positional
  archives; passing `--link android=<url>` writes `platforms.android.url` without
  `sha256` or `size`, while passing an `.apk` directly is rejected.

Signing compatibility:
  Exact match with `nsh-updater 0.10.0` (`nsh_updater::sign` / `nsh_updater::verify`):
    - Secret key file: base64-encoded 32-byte Ed25519 seed (`nsh keygen`'s `.secret`)
    - Public key: base64-encoded 32-byte raw Ed25519 verifying key (`nsh.json` `updater.publicKey`)
    - Signed payload: `b"nsh-updater-manifest\\0" + manifest_bytes`
    - Signature file (`latest.json.sig`): standard base64 of the 64-byte Ed25519 signature + `\\n`

Uses Python `cryptography` (or OpenSSL 3+ `pkeyutl -sign -rawin` as fallback) so
zero third-party downloads or Cargo builds are needed in the release `updates` job.
"""

import argparse
import base64
import binascii
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


MANIFEST_CONTEXT = b"nsh-updater-manifest\0"

# ASN.1 DER prefixes for raw 32-byte Ed25519 keys (RFC 8410).
_PKCS8_ED25519_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
_SPKI_ED25519_PREFIX = bytes.fromhex("302a300506032b6570032100")


def sha256_file(path):
    digest = hashlib.sha256()
    total = 0
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
    return digest.hexdigest(), total


def decode_key32(text, label):
    try:
        raw = base64.b64decode(text.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{label} is not valid base64: {exc}") from exc
    if len(raw) != 32:
        raise ValueError(f"{label} must decode to 32 bytes (got {len(raw)})")
    return raw


def _pem(der_bytes, label):
    b64 = base64.encodebytes(der_bytes).decode("ascii")
    return f"-----BEGIN {label}-----\n{b64}-----END {label}-----\n".encode("ascii")


def _try_cryptography_sign_and_derive(seed, framed_message):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    except ImportError:
        return None
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    sig_raw = priv.sign(framed_message)
    return pub_raw, sig_raw


def _try_cryptography_verify(pub_raw, framed_message, sig_raw):
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return None
    pub = Ed25519PublicKey.from_public_bytes(pub_raw)
    try:
        pub.verify(sig_raw, framed_message)
        return True
    except InvalidSignature:
        return False


def _openssl_sign_and_derive(seed, framed_message, openssl_bin="openssl"):
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        priv_pem = td_path / "key.pem"
        pub_der = td_path / "pub.der"
        msg_path = td_path / "msg.bin"
        sig_path = td_path / "sig.bin"

        fd = os.open(str(priv_pem), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(_pem(_PKCS8_ED25519_PREFIX + seed, "PRIVATE KEY"))
        msg_path.write_bytes(framed_message)

        pub_proc = subprocess.run(
            [openssl_bin, "pkey", "-in", str(priv_pem), "-pubout", "-outform", "DER", "-out", str(pub_der)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if pub_proc.returncode != 0:
            raise RuntimeError(f"openssl pkey failed: {pub_proc.stderr.strip()}")
        spki = pub_der.read_bytes()
        if not spki.startswith(_SPKI_ED25519_PREFIX) or len(spki) != len(_SPKI_ED25519_PREFIX) + 32:
            raise RuntimeError("openssl produced unexpected Ed25519 public key DER")
        pub_raw = spki[len(_SPKI_ED25519_PREFIX) :]

        sign_proc = subprocess.run(
            [
                openssl_bin,
                "pkeyutl",
                "-sign",
                "-inkey",
                str(priv_pem),
                "-rawin",
                "-in",
                str(msg_path),
                "-out",
                str(sig_path),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if sign_proc.returncode != 0:
            raise RuntimeError(f"openssl pkeyutl -sign failed: {sign_proc.stderr.strip()}")
        sig_raw = sig_path.read_bytes()
        if len(sig_raw) != 64:
            raise RuntimeError(f"openssl produced {len(sig_raw)}-byte Ed25519 signature (expected 64)")
        return pub_raw, sig_raw


def _openssl_verify(pub_raw, framed_message, sig_raw, openssl_bin="openssl"):
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        pub_pem = td_path / "pub.pem"
        msg_path = td_path / "msg.bin"
        sig_path = td_path / "sig.bin"
        pub_pem.write_bytes(_pem(_SPKI_ED25519_PREFIX + pub_raw, "PUBLIC KEY"))
        msg_path.write_bytes(framed_message)
        sig_path.write_bytes(sig_raw)
        proc = subprocess.run(
            [
                openssl_bin,
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(pub_pem),
                "-rawin",
                "-in",
                str(msg_path),
                "-sigfile",
                str(sig_path),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        return proc.returncode == 0


def sign_manifest_bytes(secret_key_b64, manifest_bytes, *, expected_public_key_b64=None):
    seed = decode_key32(secret_key_b64, "secret key")
    framed = MANIFEST_CONTEXT + manifest_bytes

    result = _try_cryptography_sign_and_derive(seed, framed)
    if result is None:
        openssl_bin = shutil.which("openssl")
        if not openssl_bin:
            raise RuntimeError("Neither Python cryptography nor OpenSSL 3 is available to sign Ed25519 manifests")
        result = _openssl_sign_and_derive(seed, framed, openssl_bin=openssl_bin)

    pub_raw, sig_raw = result
    derived_pub_b64 = base64.b64encode(pub_raw).decode("ascii")
    if expected_public_key_b64 is not None:
        expected_raw = decode_key32(expected_public_key_b64, "updater.publicKey")
        if pub_raw != expected_raw:
            raise ValueError(
                "Signing secret key does not match nsh.json updater.publicKey "
                f"(derived {derived_pub_b64}, expected {expected_public_key_b64.strip()})"
            )
    if not verify_manifest_bytes(derived_pub_b64, manifest_bytes, base64.b64encode(sig_raw).decode("ascii")):
        raise RuntimeError("Self-verification of generated Ed25519 manifest signature failed")
    return base64.b64encode(sig_raw).decode("ascii") + "\n"


def verify_manifest_bytes(public_key_b64, manifest_bytes, signature_b64):
    pub_raw = decode_key32(public_key_b64, "public key")
    try:
        sig_raw = base64.b64decode(signature_b64.strip(), validate=True)
    except (binascii.Error, ValueError):
        return False
    if len(sig_raw) != 64:
        return False
    framed = MANIFEST_CONTEXT + manifest_bytes
    res = _try_cryptography_verify(pub_raw, framed, sig_raw)
    if res is not None:
        return res
    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        raise RuntimeError("Neither Python cryptography nor OpenSSL 3 is available to verify Ed25519 signatures")
    return _openssl_verify(pub_raw, framed, sig_raw, openssl_bin=openssl_bin)


def add_android_apk_and_resign(
    manifest_path,
    sig_path,
    apk_path,
    *,
    base_url,
    key_path,
    nsh_json_path="nsh.json",
    platform_key="android",
):
    manifest_file = Path(manifest_path)
    sig_file = Path(sig_path)
    apk_file = Path(apk_path)
    key_file = Path(key_path)

    if not manifest_file.is_file():
        raise FileNotFoundError(f"Manifest not found: {manifest_file}")
    if not apk_file.is_file() or apk_file.stat().st_size == 0:
        raise FileNotFoundError(f"Android APK not found or empty: {apk_file}")
    if not key_file.is_file() or key_file.stat().st_size == 0:
        raise FileNotFoundError(f"Signing key file not found or empty: {key_file}")

    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict) or not isinstance(manifest.get("platforms"), dict):
        raise ValueError("Invalid latest.json structure: missing 'platforms' object")

    version = manifest.get("version")
    expected_apk_name = f"Dingo-{version}-android-arm64-v8a.apk"
    if apk_file.name != expected_apk_name:
        raise ValueError(
            f"Android APK filename mismatch: expected {expected_apk_name!r}, got {apk_file.name!r}"
        )

    base = base_url.rstrip("/")
    if not base.startswith("https://"):
        raise ValueError(f"--base-url must be an https:// URL, got {base_url!r}")

    apk_sha256, apk_size = sha256_file(apk_file)
    apk_url = f"{base}/{apk_file.name}"

    platforms = dict(manifest["platforms"])
    platforms[platform_key] = {
        "url": apk_url,
        "sha256": apk_sha256,
        "size": apk_size,
    }
    # Keep deterministic sorted platform key order (matches Rust BTreeMap / nsh update-manifest).
    manifest["platforms"] = {k: platforms[k] for k in sorted(platforms)}

    expected_pub = None
    nsh_cfg_file = Path(nsh_json_path)
    if nsh_cfg_file.is_file():
        nsh_cfg = json.loads(nsh_cfg_file.read_text(encoding="utf-8"))
        updater_cfg = nsh_cfg.get("updater") if isinstance(nsh_cfg, dict) else None
        if isinstance(updater_cfg, dict) and updater_cfg.get("publicKey"):
            expected_pub = str(updater_cfg["publicKey"])

    # Match serde_json::to_string_pretty formatting used by `nsh update-manifest` (2-space indent, no trailing newline).
    manifest_bytes = json.dumps(manifest, indent=2, ensure_ascii=False).encode("utf-8")
    secret_key_b64 = key_file.read_text(encoding="utf-8")
    signature_text = sign_manifest_bytes(
        secret_key_b64,
        manifest_bytes,
        expected_public_key_b64=expected_pub,
    )

    manifest_file.write_bytes(manifest_bytes)
    sig_file.write_text(signature_text, encoding="utf-8")
    return {
        "platform": platform_key,
        "url": apk_url,
        "sha256": apk_sha256,
        "size": apk_size,
        "manifest": str(manifest_file),
        "signature": str(sig_file),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    enrich = sub.add_parser("add-apk", help="Add platforms.android APK entry (url, sha256, size) and re-sign")
    enrich.add_argument("--manifest", required=True, help="Path to latest.json")
    enrich.add_argument("--sig", help="Path to latest.json.sig (default: <manifest>.sig)")
    enrich.add_argument("--apk", required=True, help="Path to Dingo-<version>-android-arm64-v8a.apk")
    enrich.add_argument("--base-url", required=True, help="Release download base URL")
    enrich.add_argument("--key", required=True, help="Path to Ed25519 .secret key file")
    enrich.add_argument("--nsh-json", default="nsh.json", help="Path to nsh.json for publicKey cross-check")
    enrich.add_argument("--platform", default="android", help="Platform key in latest.json (default: android)")

    ver = sub.add_parser("verify", help="Verify latest.json against latest.json.sig and public key")
    ver.add_argument("--manifest", required=True, help="Path to latest.json")
    ver.add_argument("--sig", help="Path to latest.json.sig (default: <manifest>.sig)")
    ver.add_argument("--public-key", help="Base64 Ed25519 public key (default: read from --nsh-json)")
    ver.add_argument("--nsh-json", default="nsh.json", help="Path to nsh.json")
    ver.add_argument(
        "--require-platform",
        action="append",
        dest="required_platforms",
        help="Require platform key with url, sha256, and positive size (repeatable)",
    )

    args = parser.parse_args(argv)

    try:
        if args.command == "add-apk":
            sig_path = args.sig or (args.manifest + ".sig")
            summary = add_android_apk_and_resign(
                args.manifest,
                sig_path,
                args.apk,
                base_url=args.base_url,
                key_path=args.key,
                nsh_json_path=args.nsh_json,
                platform_key=args.platform,
            )
            print(
                f"Updated {summary['manifest']} with platforms.{summary['platform']} "
                f"(size={summary['size']}, sha256={summary['sha256'][:12]}...) and re-signed {summary['signature']}"
            )
            return 0

        if args.command == "verify":
            sig_path = Path(args.sig or (args.manifest + ".sig"))
            manifest_bytes = Path(args.manifest).read_bytes()
            sig_text = sig_path.read_text(encoding="utf-8")
            pub = args.public_key
            if not pub:
                cfg = json.loads(Path(args.nsh_json).read_text(encoding="utf-8"))
                pub = (cfg.get("updater") or {}).get("publicKey")
            if not pub:
                raise ValueError("No public key supplied via --public-key or nsh.json updater.publicKey")
            if not verify_manifest_bytes(pub, manifest_bytes, sig_text):
                raise ValueError("Manifest Ed25519 signature verification failed")
            parsed = json.loads(manifest_bytes.decode("utf-8"))
            platforms = parsed.get("platforms") or {}
            for plat in args.required_platforms or []:
                entry = platforms.get(plat)
                if not isinstance(entry, dict):
                    raise ValueError(f"Manifest missing required platform '{plat}'")
                if not str(entry.get("url") or "").startswith("https://"):
                    raise ValueError(f"Manifest platforms.{plat}.url must be https://")
                sha = str(entry.get("sha256") or "")
                if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha.lower()):
                    raise ValueError(f"Manifest platforms.{plat}.sha256 is missing or invalid")
                size = entry.get("size")
                if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
                    raise ValueError(f"Manifest platforms.{plat}.size must be a positive integer")
            print(
                f"Verified {args.manifest} signature and platforms={sorted(platforms.keys())}"
            )
            return 0
    except (FileNotFoundError, ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
