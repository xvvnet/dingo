#!/usr/bin/env python3
"""Verify built Android APKs for ABI, 16KB page alignment, signing, and manifest metadata.

Performs pure-Python checks on the APK ZIP structure, ELF64 PT_LOAD alignment,
uncompressed .so 16KB ZIP alignment, and APK Signing Block presence, and also
runs Android SDK build-tools (`aapt2`, `apksigner`, `zipalign`) when available or
explicitly required.
"""

import argparse
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import zipfile


CAPABILITIES_SCRIPT = Path(__file__).resolve().parents[1] / "capabilities-ci" / "verify-capabilities.py"
_CAPABILITIES_MODULE = None


def _capabilities_module():
    global _CAPABILITIES_MODULE
    if _CAPABILITIES_MODULE is None:
        spec = importlib.util.spec_from_file_location("verify_capabilities", CAPABILITIES_SCRIPT)
        if spec is None or spec.loader is None:
            raise ValueError(f"Capabilities verifier not found: {CAPABILITIES_SCRIPT}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _CAPABILITIES_MODULE = module
    return _CAPABILITIES_MODULE


EXPECTED_RELEASE_APP_ID = "net.xvv.dingo"
EXPECTED_DEBUG_APP_ID = "net.xvv.dingo.debug"
EXPECTED_MIN_SDK = 29
EXPECTED_TARGET_SDK = 36
REQUIRED_NATIVE_LIB = "libnsh.so"
PAGE_SIZE_16K = 16384

# ELF constants
ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
PT_LOAD = 1
EM_X86_64 = 62
EM_AARCH64 = 183

ABI_ELF_MACHINES = {
    "arm64-v8a": (ELFCLASS64, EM_AARCH64),
    "x86_64": (ELFCLASS64, EM_X86_64),
}

RELEASE_ALLOWED_ABIS = frozenset({"arm64-v8a"})
DEBUG_ALLOWED_ABIS = frozenset({"arm64-v8a", "x86_64"})

# APK Signing Block magic ("APK Sig Block 42") and ZIP end-of-central-directory signature.
APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
ZIP_EOCD_SIG = b"PK\x05\x06"
ZIP_LOCAL_HEADER_SIG = b"PK\x03\x04"

# Known APK Signature Scheme block IDs inside the APK Signing Block.
APK_SIG_SCHEME_V2_ID = 0x7109871A
APK_SIG_SCHEME_V3_ID = 0xF05368C0
APK_SIG_SCHEME_V31_ID = 0x1B93AD61


def _find_build_tool(name, explicit_dir=None):
    if explicit_dir is not None:
        candidate = Path(explicit_dir) / name
        return str(candidate) if candidate.is_file() and os.access(candidate, os.X_OK) else None

    candidates = []
    for env_key in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        sdk_root = (os.environ.get(env_key) or "").strip()
        if not sdk_root:
            continue
        bt_dir = Path(sdk_root) / "build-tools"
        if bt_dir.is_dir():
            # Prefer 36.0.0, then highest version descending.
            preferred = bt_dir / "36.0.0" / name
            if preferred.is_file():
                candidates.append(preferred)
            for ver_dir in sorted(bt_dir.iterdir(), reverse=True):
                if ver_dir.is_dir():
                    tool = ver_dir / name
                    if tool.is_file() and tool not in candidates:
                        candidates.append(tool)
    on_path = shutil.which(name)
    if on_path:
        candidates.append(Path(on_path))
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return None


def inspect_elf_16k(data, label):
    """Parse an ELF binary and verify 64-bit little-endian machine type and 16KB PT_LOAD alignment."""
    errors = []
    if len(data) < 64 or data[:4] != ELF_MAGIC:
        return None, [f"{label}: not a valid ELF binary"]
    ei_class = data[4]
    ei_data = data[5]
    if ei_class != ELFCLASS64:
        return (ei_class, None), [f"{label}: expected 64-bit ELF (ELFCLASS64), got class {ei_class}"]
    if ei_data != ELFDATA2LSB:
        return (ei_class, None), [f"{label}: expected little-endian ELF (ELFDATA2LSB), got data encoding {ei_data}"]

    e_machine = struct.unpack_from("<H", data, 18)[0]
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize = struct.unpack_from("<H", data, 54)[0]
    e_phnum = struct.unpack_from("<H", data, 56)[0]

    if e_phnum == 0 or e_phentsize < 56:
        errors.append(f"{label}: invalid ELF program header table (phnum={e_phnum}, phentsize={e_phentsize})")
        return (ei_class, e_machine), errors
    if e_phoff + e_phnum * e_phentsize > len(data):
        errors.append(f"{label}: truncated ELF program header table")
        return (ei_class, e_machine), errors

    load_count = 0
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        p_type, _p_flags, p_offset, p_vaddr, _p_paddr, _p_filesz, _p_memsz, p_align = struct.unpack_from(
            "<IIQQQQQQ", data, off
        )
        if p_type != PT_LOAD:
            continue
        load_count += 1
        if p_align < PAGE_SIZE_16K or (p_align % PAGE_SIZE_16K) != 0:
            errors.append(
                f"{label}: PT_LOAD[{idx}] p_align={hex(p_align)} is not 16KB-aligned "
                f"(required >= {hex(PAGE_SIZE_16K)} and multiple of {PAGE_SIZE_16K})"
            )
        if (p_offset % PAGE_SIZE_16K) != (p_vaddr % PAGE_SIZE_16K):
            errors.append(
                f"{label}: PT_LOAD[{idx}] p_offset ({hex(p_offset)}) and p_vaddr ({hex(p_vaddr)}) "
                "are not congruent modulo 16KB"
            )
    if load_count == 0:
        errors.append(f"{label}: ELF contains zero PT_LOAD segments")
    return (ei_class, e_machine), errors


def zip_entry_data_offset(apk_file, zinfo):
    """Compute exact byte offset of a ZIP entry's file payload from its local file header."""
    apk_file.seek(zinfo.header_offset)
    header = apk_file.read(30)
    if len(header) != 30 or header[:4] != ZIP_LOCAL_HEADER_SIG:
        raise ValueError(f"{zinfo.filename}: invalid ZIP local file header at {zinfo.header_offset}")
    name_len, extra_len = struct.unpack_from("<HH", header, 26)
    return zinfo.header_offset + 30 + name_len + extra_len


def find_apk_signing_block_ids(apk_path):
    """Locate the APK Signing Block before ZIP Central Directory and return present scheme IDs."""
    raw = Path(apk_path).read_bytes()
    # Locate EOCD (search last 65557 bytes per ZIP spec: 22-byte EOCD + up to 65535-byte comment).
    search_start = max(0, len(raw) - 65557)
    eocd_pos = raw.rfind(ZIP_EOCD_SIG, search_start)
    if eocd_pos < 0 or eocd_pos + 22 > len(raw):
        raise ValueError("Not a valid ZIP/APK: missing End of Central Directory record")
    cd_offset = struct.unpack_from("<I", raw, eocd_pos + 16)[0]
    if cd_offset < 32 or cd_offset > eocd_pos:
        return []
    magic = raw[cd_offset - 16 : cd_offset]
    if magic != APK_SIG_BLOCK_MAGIC:
        return []
    footer_size = struct.unpack_from("<Q", raw, cd_offset - 24)[0]
    block_total_size = footer_size + 8
    block_start = cd_offset - block_total_size
    if block_start < 0:
        raise ValueError("Malformed APK Signing Block: negative start offset")
    header_size = struct.unpack_from("<Q", raw, block_start)[0]
    if header_size != footer_size:
        raise ValueError(
            f"Malformed APK Signing Block: header size {header_size} != footer size {footer_size}"
        )
    pos = block_start + 8
    pairs_end = cd_offset - 24
    scheme_ids = []
    while pos < pairs_end:
        if pos + 8 > pairs_end:
            raise ValueError("Malformed APK Signing Block: truncated pair length")
        pair_len = struct.unpack_from("<Q", raw, pos)[0]
        pos += 8
        if pair_len < 4 or pos + pair_len > pairs_end:
            raise ValueError("Malformed APK Signing Block: invalid pair length")
        pair_id = struct.unpack_from("<I", raw, pos)[0]
        scheme_ids.append(pair_id)
        pos += pair_len
    return scheme_ids


def parse_aapt2_badging(text):
    """Extract package name, versionCode, versionName, sdkVersion, targetSdkVersion, debuggable."""
    info = {}
    pkg_match = re.search(
        r"package:\s+name='([^']+)'\s+versionCode='([^']+)'\s+versionName='([^']*)'",
        text,
    )
    if pkg_match:
        info["package"] = pkg_match.group(1)
        info["version_code"] = pkg_match.group(2)
        info["version_name"] = pkg_match.group(3)
    # aapt2 emits minSdkVersion on current build-tools. Keep sdkVersion as a
    # fallback for older aapt output used by local tooling and fixtures.
    sdk_match = re.search(r"(?:minSdkVersion|sdkVersion):'(\d+)'", text)
    if sdk_match:
        info["min_sdk"] = int(sdk_match.group(1))
    target_match = re.search(r"targetSdkVersion:'(\d+)'", text)
    if target_match:
        info["target_sdk"] = int(target_match.group(1))
    info["debuggable"] = bool(re.search(r"(?m)^application-debuggable\s*$", text))
    return info


def parse_apksigner_output(text):
    """Extract verified scheme booleans and signer certificate DNs from apksigner verify output."""
    schemes = {}
    for scheme_key, label in (
        ("v1", "v1 scheme"),
        ("v2", "v2 scheme"),
        ("v3", "v3 scheme"),
        ("v3.1", "v3.1 scheme"),
        ("v4", "v4 scheme"),
    ):
        m = re.search(rf"Verified using {re.escape(label)}[^:]*:\s*(true|false)", text)
        if m:
            schemes[scheme_key] = m.group(1) == "true"
    signer_dns = re.findall(r"Signer #\d+ certificate DN:\s*(.+)", text)
    return {"schemes": schemes, "signer_dns": [dn.strip() for dn in signer_dns]}


def verify_apk(
    apk_path,
    *,
    mode="release",
    expected_app_id=None,
    expected_version_name=None,
    expected_version_code=None,
    expected_min_sdk=EXPECTED_MIN_SDK,
    expected_target_sdk=EXPECTED_TARGET_SDK,
    required_native_libs=(REQUIRED_NATIVE_LIB,),
    require_nsh_bundle=False,
    build_tools_dir=None,
    require_sdk_tools=False,
    require_v2_signature=None,
    repo_root=".",
):
    if mode not in ("release", "debug"):
        raise ValueError(f"Unsupported mode '{mode}' (expected debug or release)")

    apk = Path(apk_path)
    if not apk.is_file() or apk.stat().st_size == 0:
        raise FileNotFoundError(f"APK file missing or empty: {apk}")

    nsh_json_path = Path(repo_root) / "nsh.json"
    if nsh_json_path.is_file():
        try:
            nsh_cfg = json.loads(nsh_json_path.read_text(encoding="utf-8"))
        except ValueError as exc:
            raise ValueError(f"Invalid nsh.json: {exc}") from exc
        if expected_version_name is None:
            base_ver = str(nsh_cfg["version"])
            expected_version_name = f"{base_ver}-debug" if mode == "debug" else base_ver
        if expected_version_code is None:
            expected_version_code = int(nsh_cfg["build"])

    if expected_app_id is None:
        expected_app_id = EXPECTED_RELEASE_APP_ID if mode == "release" else EXPECTED_DEBUG_APP_ID

    if require_v2_signature is None:
        require_v2_signature = mode == "release"

    errors = []
    allowed_abis = RELEASE_ALLOWED_ABIS if mode == "release" else DEBUG_ALLOWED_ABIS

    # 0. Capabilities declaration gate: enforced when nsh.json declares capabilities,
    # while legacy fixtures without a declaration remain valid.
    capabilities_summary = None
    if nsh_json_path.is_file():
        try:
            capabilities_summary = _capabilities_module().verify_capabilities(
                apk,
                target="android",
                nsh_json=nsh_json_path,
                if_declared=True,
            )
        except ValueError as exc:
            errors.append(str(exc))

    # 1. Inspect ZIP entries, ABIs, ELF 16KB PT_LOAD alignment, and uncompressed .so 16KB zip offset.
    found_abis = set()
    native_libs_by_abi = {}
    has_v1_sig = False
    has_manifest = False
    has_dex = False
    has_nsh_bundle = False
    has_nsh_app_json = False

    try:
        with zipfile.ZipFile(apk, "r") as zf, open(apk, "rb") as raw_handle:
            for zinfo in zf.infolist():
                name = zinfo.filename
                if name == "AndroidManifest.xml":
                    has_manifest = True
                if re.fullmatch(r"classes\d*\.dex", name):
                    has_dex = True
                if name == "assets/nsh/bundle.nshc" and zinfo.file_size > 0:
                    has_nsh_bundle = True
                if name == "assets/nsh/app.json" and zinfo.file_size > 0:
                    has_nsh_app_json = True
                if name.endswith("/nsh-updater.json") or name == "nsh-updater.json":
                    errors.append(f"APK must not ship desktop updater asset: {name}")
                if re.fullmatch(r"META-INF/[^/]+\.(RSA|EC|DSA)", name, re.IGNORECASE):
                    has_v1_sig = True
                if name.startswith("lib/") and name.endswith(".so"):
                    parts = name.split("/")
                    if len(parts) != 3:
                        errors.append(f"Unexpected native library path in APK: {name}")
                        continue
                    abi, lib_name = parts[1], parts[2]
                    found_abis.add(abi)
                    native_libs_by_abi.setdefault(abi, set()).add(lib_name)
                    if abi not in allowed_abis:
                        errors.append(
                            f"Disallowed ABI '{abi}' in {mode} APK ({name}); "
                            f"allowed: {sorted(allowed_abis)}"
                        )
                        continue
                    elf_bytes = zf.read(zinfo)
                    elf_meta, elf_errors = inspect_elf_16k(elf_bytes, name)
                    errors.extend(elf_errors)
                    expected_meta = ABI_ELF_MACHINES.get(abi)
                    if expected_meta and elf_meta and elf_meta != expected_meta:
                        errors.append(
                            f"{name}: ELF class/machine {elf_meta} does not match ABI '{abi}' "
                            f"(expected {expected_meta})"
                        )
                    if zinfo.compress_type == zipfile.ZIP_STORED:
                        data_offset = zip_entry_data_offset(raw_handle, zinfo)
                        if (data_offset % PAGE_SIZE_16K) != 0:
                            errors.append(
                                f"{name}: uncompressed .so ZIP payload offset {hex(data_offset)} "
                                f"is not 16KB-aligned (remainder {data_offset % PAGE_SIZE_16K})"
                            )
    except zipfile.BadZipFile as exc:
        raise ValueError(f"APK is not a valid ZIP archive: {exc}") from exc

    if not has_manifest:
        errors.append("APK is missing AndroidManifest.xml")
    if not has_dex:
        errors.append("APK is missing classes*.dex")
    if require_nsh_bundle:
        if not has_nsh_bundle:
            errors.append("APK is missing non-empty assets/nsh/bundle.nshc")
        if not has_nsh_app_json:
            errors.append("APK is missing non-empty assets/nsh/app.json")

    if not found_abis:
        errors.append("APK contains no native libraries under lib/<abi>/")
    elif mode == "release" and found_abis != {"arm64-v8a"}:
        errors.append(
            f"Release APK must contain exactly ABI ['arm64-v8a'], found {sorted(found_abis)}"
        )

    for abi in sorted(found_abis & allowed_abis):
        libs = native_libs_by_abi.get(abi, set())
        for req_lib in required_native_libs:
            if req_lib not in libs:
                errors.append(f"APK ABI '{abi}' missing required native library {req_lib}")

    # 2. Pure-Python APK Signing Block (v2/v3) check.
    try:
        sig_block_ids = find_apk_signing_block_ids(apk)
    except ValueError as exc:
        sig_block_ids = []
        errors.append(str(exc))

    has_v2_or_v3_block = any(
        sid in (APK_SIG_SCHEME_V2_ID, APK_SIG_SCHEME_V3_ID, APK_SIG_SCHEME_V31_ID)
        for sid in sig_block_ids
    )
    if require_v2_signature and not has_v2_or_v3_block:
        errors.append(
            f"{mode.capitalize()} APK is missing an APK Signature Scheme v2/v3 signing block "
            "(unsigned or v1-only APKs are rejected)"
        )
    if mode == "release" and not (has_v2_or_v3_block or has_v1_sig):
        errors.append("Release APK appears completely unsigned")

    # 3. Android SDK build-tools verification (aapt2, apksigner, zipalign).
    tools_used = {}
    badging = {}
    apksigner_info = {}

    aapt2 = _find_build_tool("aapt2", build_tools_dir)
    if aapt2:
        tools_used["aapt2"] = aapt2
        proc = subprocess.run(
            [aapt2, "dump", "badging", str(apk)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            errors.append(f"aapt2 dump badging failed: {proc.stderr.strip() or proc.stdout.strip()}")
        else:
            badging = parse_aapt2_badging(proc.stdout)
            if badging.get("package") != expected_app_id:
                errors.append(
                    f"APK applicationId mismatch: expected {expected_app_id!r}, got {badging.get('package')!r}"
                )
            if expected_version_name is not None and badging.get("version_name") != str(expected_version_name):
                errors.append(
                    f"APK versionName mismatch: expected {expected_version_name!r}, "
                    f"got {badging.get('version_name')!r}"
                )
            if expected_version_code is not None and str(badging.get("version_code")) != str(expected_version_code):
                errors.append(
                    f"APK versionCode mismatch: expected {expected_version_code!r}, "
                    f"got {badging.get('version_code')!r}"
                )
            min_sdk = badging.get("min_sdk")
            if min_sdk is None or min_sdk < expected_min_sdk:
                errors.append(
                    f"APK minSdkVersion {min_sdk!r} is below required {expected_min_sdk}"
                )
            target_sdk = badging.get("target_sdk")
            if target_sdk != expected_target_sdk:
                errors.append(
                    f"APK targetSdkVersion mismatch: expected {expected_target_sdk}, got {target_sdk!r}"
                )
            if mode == "release" and badging.get("debuggable"):
                errors.append("Release APK must not have android:debuggable='true'")
    elif require_sdk_tools:
        errors.append("Required Android SDK tool 'aapt2' not found")

    apksigner = _find_build_tool("apksigner", build_tools_dir)
    if apksigner:
        tools_used["apksigner"] = apksigner
        proc = subprocess.run(
            [
                apksigner,
                "verify",
                "--verbose",
                "--print-certs",
                "--min-sdk-version",
                str(expected_min_sdk),
                str(apk),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            errors.append(f"apksigner verify failed: {proc.stderr.strip() or proc.stdout.strip()}")
        else:
            apksigner_info = parse_apksigner_output(proc.stdout)
            schemes = apksigner_info["schemes"]
            if require_v2_signature and not (schemes.get("v2") or schemes.get("v3") or schemes.get("v3.1")):
                errors.append(f"apksigner did not confirm v2/v3 signature verification: {schemes}")
            if mode == "release":
                for dn in apksigner_info["signer_dns"]:
                    if "CN=Android Debug" in dn or "O=Android" in dn and "Debug" in dn:
                        errors.append(f"Release APK is signed with an Android Debug certificate: {dn}")
    elif require_sdk_tools:
        errors.append("Required Android SDK tool 'apksigner' not found")

    zipalign = _find_build_tool("zipalign", build_tools_dir)
    if zipalign:
        tools_used["zipalign"] = zipalign
        proc = subprocess.run(
            [zipalign, "-c", "-P", "16", "4", str(apk)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            errors.append(
                f"zipalign -c -P 16 4 failed (16KB page alignment check): "
                f"{proc.stderr.strip() or proc.stdout.strip()}"
            )
    elif require_sdk_tools:
        errors.append("Required Android SDK tool 'zipalign' not found")

    if errors:
        raise ValueError("Android APK verification failed:\n  - " + "\n  - ".join(errors))

    return {
        "apk": str(apk),
        "mode": mode,
        "abis": sorted(found_abis),
        "native_libs": {abi: sorted(libs) for abi, libs in sorted(native_libs_by_abi.items())},
        "v2_or_v3_block": has_v2_or_v3_block,
        "badging": badging,
        "apksigner": apksigner_info,
        "capabilities": capabilities_summary,
        "tools_used": sorted(tools_used.keys()),
    }


def locate_apk(*, apk=None, search_roots=None, mode="release", expected_version_name=None):
    """Locate a single built APK from an explicit path or one or more search roots."""
    if apk:
        path = Path(apk)
        if not path.is_file():
            raise FileNotFoundError(f"APK file not found: {path}")
        return path
    roots = [Path(r) for r in (search_roots or ()) if Path(r).exists()]
    if not roots:
        raise FileNotFoundError(
            f"No APK path supplied and none of the search roots exist: {list(search_roots or ())}"
        )

    candidates = []
    seen = set()
    for root in roots:
        for path in sorted(root.rglob("*.apk")):
            resolved = path.resolve()
            if path.is_file() and resolved not in seen:
                seen.add(resolved)
                candidates.append(path)

    if not candidates:
        raise FileNotFoundError(f"No .apk files found under {[str(r) for r in roots]}")

    if mode == "release" and expected_version_name:
        canonical_name = f"Dingo-{expected_version_name}-android-arm64-v8a.apk"
        canonical = [p for p in candidates if p.name == canonical_name]
        if len(canonical) == 1:
            return canonical[0]

    if mode == "release":
        signed_candidates = [p for p in candidates if "unsigned" not in p.name.lower()]
        if not signed_candidates:
            names = ", ".join(str(p) for p in candidates)
            raise ValueError(
                f"Only unsigned release APK(s) found ({names}); refusing to accept unsigned output"
            )
        release_named = [
            p for p in signed_candidates
            if "release" in p.name.lower() or "arm64-v8a" in p.name.lower()
        ]
        filtered = release_named or signed_candidates
    else:
        debug_named = [p for p in candidates if "debug" in p.name.lower()]
        filtered = debug_named or candidates

    if len(filtered) != 1:
        names = ", ".join(str(p) for p in filtered)
        raise FileNotFoundError(
            f"Expected exactly 1 {mode} APK under {[str(r) for r in roots]}, found {len(filtered)}: {names}"
        )
    return filtered[0]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("apk", nargs="?", help="Path to APK file to verify")
    parser.add_argument(
        "--search-root",
        action="append",
        dest="search_roots",
        help="Directory to search for built APK when positional apk is omitted (repeatable)",
    )
    parser.add_argument("--mode", choices=("debug", "release"), default="release")
    parser.add_argument("--expected-app-id")
    parser.add_argument("--expected-version-name")
    parser.add_argument("--expected-version-code", type=int)
    parser.add_argument("--min-sdk", type=int, default=EXPECTED_MIN_SDK)
    parser.add_argument("--target-sdk", type=int, default=EXPECTED_TARGET_SDK)
    parser.add_argument(
        "--require-lib",
        action="append",
        dest="required_libs",
        help="Native .so filename required in every ABI (repeatable; default: libnsh.so)",
    )
    parser.add_argument(
        "--require-nsh-bundle",
        action="store_true",
        help="Require non-empty assets/nsh/bundle.nshc and assets/nsh/app.json inside APK",
    )
    parser.add_argument("--build-tools-dir", help="Explicit Android build-tools directory")
    parser.add_argument(
        "--require-sdk-tools",
        action="store_true",
        help="Fail if aapt2, apksigner, or zipalign is unavailable",
    )
    parser.add_argument(
        "--stage-to",
        help="Copy verified APK to this canonical output path after all checks pass",
    )
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--json", action="store_true", help="Print verification summary as JSON")
    args = parser.parse_args(argv)

    try:
        version_hint = args.expected_version_name
        if not version_hint:
            nsh_path = Path(args.repo_root) / "nsh.json"
            if nsh_path.is_file():
                version_hint = str(json.loads(nsh_path.read_text(encoding="utf-8"))["version"])
        target_apk = locate_apk(
            apk=args.apk,
            search_roots=args.search_roots,
            mode=args.mode,
            expected_version_name=version_hint,
        )
        summary = verify_apk(
            target_apk,
            mode=args.mode,
            expected_app_id=args.expected_app_id,
            expected_version_name=args.expected_version_name,
            expected_version_code=args.expected_version_code,
            expected_min_sdk=args.min_sdk,
            expected_target_sdk=args.target_sdk,
            required_native_libs=tuple(args.required_libs) if args.required_libs else (REQUIRED_NATIVE_LIB,),
            require_nsh_bundle=args.require_nsh_bundle,
            build_tools_dir=args.build_tools_dir,
            require_sdk_tools=args.require_sdk_tools,
            repo_root=args.repo_root,
        )
        if args.stage_to:
            dest = Path(args.stage_to)
            dest.parent.mkdir(parents=True, exist_ok=True)
            if target_apk.resolve() != dest.resolve():
                shutil.copy2(target_apk, dest)
            summary["staged_to"] = str(dest)
    except (FileNotFoundError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(
            f"Verified {summary['mode']} APK {summary['apk']} "
            f"(abis={','.join(summary['abis'])}, 16K ELF+ZIP OK, "
            f"v2/v3={summary['v2_or_v3_block']}, tools={','.join(summary['tools_used']) or 'pure-python'})"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
