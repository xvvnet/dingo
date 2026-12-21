"""Unit tests for scripts/android-ci/verify-apk.py (ABI, 16KB ELF+ZIP, signing, badging, staging)."""

import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest
import zipfile


SCRIPTS_DIR = Path(__file__).resolve().parents[1]


def load_verify_apk():
    spec = importlib.util.spec_from_file_location("verify_apk", SCRIPTS_DIR / "verify-apk.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_elf64(*, e_machine=183, p_align=16384, p_offset=0x4000, p_vaddr=0x4000, ei_class=2):
    """Synthesize a minimal valid ELF64 binary with one PT_LOAD program header."""
    # 64-byte ELF64 header + 56-byte program header = 120 bytes
    e_ident = bytearray(16)
    e_ident[0:4] = b"\x7fELF"
    e_ident[4] = ei_class
    e_ident[5] = 1  # little-endian
    e_ident[6] = 1  # EV_CURRENT
    ehdr = (
        bytes(e_ident)
        + struct.pack(
            "<HHIQQQIHHHHHH",
            3,       # ET_DYN
            e_machine,
            1,       # EV_CURRENT
            0,       # e_entry
            64,      # e_phoff
            0,       # e_shoff
            0,       # e_flags
            64,      # e_ehsize
            56,      # e_phentsize
            1,       # e_phnum
            0,       # e_shentsize
            0,       # e_shnum
            0,       # e_shstrndx
        )
    )
    phdr = struct.pack(
        "<IIQQQQQQ",
        1,        # PT_LOAD
        5,        # PF_R | PF_X
        p_offset,
        p_vaddr,
        p_vaddr,
        0x100,
        0x100,
        p_align,
    )
    return ehdr + phdr


def append_apk_sig_block(apk_path, scheme_ids=(0x7109871A,)):
    """Inject a structurally valid APK Signing Block immediately before the ZIP Central Directory."""
    raw = bytearray(Path(apk_path).read_bytes())
    eocd_pos = raw.rfind(b"PK\x05\x06")
    cd_offset = struct.unpack_from("<I", raw, eocd_pos + 16)[0]

    pairs = bytearray()
    for sid in scheme_ids:
        payload = b"dummy-sig-bytes"
        pairs += struct.pack("<QI", 4 + len(payload), sid) + payload

    # Block format: uint64 size_of_block | pairs | uint64 size_of_block | "APK Sig Block 42"
    size_of_block = len(pairs) + 8 + 16
    block = struct.pack("<Q", size_of_block) + bytes(pairs) + struct.pack("<Q", size_of_block) + b"APK Sig Block 42"

    new_cd_offset = cd_offset + len(block)
    new_raw = bytes(raw[:cd_offset]) + block + bytes(raw[cd_offset:])
    new_eocd_pos = eocd_pos + len(block)
    patched = bytearray(new_raw)
    struct.pack_into("<I", patched, new_eocd_pos + 16, new_cd_offset)
    Path(apk_path).write_bytes(bytes(patched))


def build_synthetic_apk(
    path,
    *,
    libs,
    align_stored_so_16k=True,
    compress_so=False,
    add_v2_block=True,
    include_manifest=True,
    include_dex=True,
    extra_entries=None,
):
    """Build a synthetic APK ZIP with configurable .so ELF contents, 16KB ZIP alignment, and v2 block."""
    with zipfile.ZipFile(path, "w") as zf:
        if include_manifest:
            zf.writestr("AndroidManifest.xml", b"AXML-stub", compress_type=zipfile.ZIP_DEFLATED)
        if include_dex:
            zf.writestr("classes.dex", b"dex\n039\0", compress_type=zipfile.ZIP_DEFLATED)
        for name, payload in (extra_entries or {}).items():
            zf.writestr(name, payload)
        for rel_name, elf_bytes in libs.items():
            zinfo = zipfile.ZipInfo(rel_name)
            if compress_so:
                zinfo.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(zinfo, elf_bytes)
            else:
                zinfo.compress_type = zipfile.ZIP_STORED
                if align_stored_so_16k:
                    # Pad ZIP extra field so local-header + filename + extra lands on a 16KB boundary.
                    cur = zf.fp.tell()
                    base_data_offset = cur + 30 + len(rel_name.encode("utf-8"))
                    rem = base_data_offset % 16384
                    pad = (16384 - rem) % 16384
                    zinfo.extra = b"\x00" * pad
                zf.writestr(zinfo, elf_bytes)
    if add_v2_block:
        append_apk_sig_block(path)


class VerifyApkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_verify_apk()

    def test_accepts_valid_release_arm64_16k_signed_apk(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "Dingo-1.6.5-android-arm64-v8a.apk"
            build_synthetic_apk(
                apk,
                libs={"lib/arm64-v8a/libnsh.so": make_elf64(e_machine=183, p_align=16384)},
                align_stored_so_16k=True,
                add_v2_block=True,
            )
            summary = self.mod.verify_apk(
                apk,
                mode="release",
                expected_version_name="1.6.5",
                expected_version_code=17,
                build_tools_dir="/nonexistent-tools-dir",
                require_sdk_tools=False,
                repo_root=tmp,
            )
            self.assertEqual(summary["abis"], ["arm64-v8a"])
            self.assertTrue(summary["v2_or_v3_block"])

    def test_rejects_4k_elf_alignment_and_non_congruent_segments(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk_4k = Path(tmp) / "bad-4k.apk"
            build_synthetic_apk(
                apk_4k,
                libs={"lib/arm64-v8a/libnsh.so": make_elf64(e_machine=183, p_align=4096)},
            )
            with self.assertRaisesRegex(ValueError, "not 16KB-aligned"):
                self.mod.verify_apk(apk_4k, mode="release", build_tools_dir="/nonexistent", repo_root=tmp)

            apk_incongruent = Path(tmp) / "bad-congruent.apk"
            build_synthetic_apk(
                apk_incongruent,
                libs={
                    "lib/arm64-v8a/libnsh.so": make_elf64(
                        e_machine=183, p_align=16384, p_offset=0x1000, p_vaddr=0x2000
                    )
                },
            )
            with self.assertRaisesRegex(ValueError, "not congruent modulo 16KB"):
                self.mod.verify_apk(apk_incongruent, mode="release", build_tools_dir="/nonexistent", repo_root=tmp)

    def test_rejects_misaligned_uncompressed_so_in_zip(self):
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "bad-zip-align.apk"
            build_synthetic_apk(
                apk,
                libs={"lib/arm64-v8a/libnsh.so": make_elf64(e_machine=183, p_align=16384)},
                align_stored_so_16k=False,
            )
            with self.assertRaisesRegex(ValueError, "ZIP payload offset .* not 16KB-aligned"):
                self.mod.verify_apk(apk, mode="release", build_tools_dir="/nonexistent", repo_root=tmp)

    def test_rejects_unsigned_release_apk_and_disallowed_abis(self):
        with tempfile.TemporaryDirectory() as tmp:
            unsigned_apk = Path(tmp) / "unsigned.apk"
            build_synthetic_apk(
                unsigned_apk,
                libs={"lib/arm64-v8a/libnsh.so": make_elf64(e_machine=183, p_align=16384)},
                add_v2_block=False,
            )
            with self.assertRaisesRegex(ValueError, "missing an APK Signature Scheme v2/v3"):
                self.mod.verify_apk(unsigned_apk, mode="release", build_tools_dir="/nonexistent", repo_root=tmp)

            # Release APK must not contain x86_64 or armeabi-v7a.
            multi_abi = Path(tmp) / "multi.apk"
            build_synthetic_apk(
                multi_abi,
                libs={
                    "lib/arm64-v8a/libnsh.so": make_elf64(e_machine=183, p_align=16384),
                    "lib/x86_64/libnsh.so": make_elf64(e_machine=62, p_align=16384),
                },
            )
            with self.assertRaisesRegex(ValueError, "Disallowed ABI 'x86_64'"):
                self.mod.verify_apk(multi_abi, mode="release", build_tools_dir="/nonexistent", repo_root=tmp)

            # Debug APK DOES allow both arm64-v8a and x86_64.
            debug_summary = self.mod.verify_apk(
                multi_abi,
                mode="debug",
                build_tools_dir="/nonexistent",
                repo_root=tmp,
            )
            self.assertEqual(debug_summary["abis"], ["arm64-v8a", "x86_64"])

    def test_rejects_wrong_elf_architecture_and_missing_native_lib(self):
        with tempfile.TemporaryDirectory() as tmp:
            wrong_arch = Path(tmp) / "wrong-arch.apk"
            build_synthetic_apk(
                wrong_arch,
                libs={"lib/arm64-v8a/libnsh.so": make_elf64(e_machine=62, p_align=16384)},
            )
            with self.assertRaisesRegex(ValueError, "does not match ABI 'arm64-v8a'"):
                self.mod.verify_apk(wrong_arch, mode="release", build_tools_dir="/nonexistent", repo_root=tmp)

            missing_lib = Path(tmp) / "missing-lib.apk"
            build_synthetic_apk(
                missing_lib,
                libs={"lib/arm64-v8a/libother.so": make_elf64(e_machine=183, p_align=16384)},
            )
            with self.assertRaisesRegex(ValueError, "missing required native library libnsh.so"):
                self.mod.verify_apk(missing_lib, mode="release", build_tools_dir="/nonexistent", repo_root=tmp)

            # Rejects leaked desktop nsh-updater.json and missing NSH bundle when --require-nsh-bundle is set.
            nsh_apk = Path(tmp) / "nsh-check.apk"
            build_synthetic_apk(
                nsh_apk,
                libs={"lib/arm64-v8a/libnsh.so": make_elf64(e_machine=183, p_align=16384)},
            )
            with self.assertRaisesRegex(ValueError, "assets/nsh/bundle.nshc"):
                self.mod.verify_apk(
                    nsh_apk,
                    mode="release",
                    require_nsh_bundle=True,
                    build_tools_dir="/nonexistent",
                    repo_root=tmp,
                )
            with zipfile.ZipFile(nsh_apk, "a") as zf:
                zf.writestr("assets/nsh/assets/nsh-updater.json", b"{}")
            append_apk_sig_block(nsh_apk)
            with self.assertRaisesRegex(ValueError, "desktop updater asset"):
                self.mod.verify_apk(nsh_apk, mode="release", build_tools_dir="/nonexistent", repo_root=tmp)

    def test_sdk_tool_output_parsers_and_debug_cert_rejection(self):
        badging = self.mod.parse_aapt2_badging(
            "package: name='net.xvv.dingo' versionCode='17' versionName='1.6.5'\n"
            "minSdkVersion:'29'\n"
            "targetSdkVersion:'36'\n"
            "application-debuggable\n"
        )
        self.assertEqual(badging["package"], "net.xvv.dingo")
        self.assertEqual(badging["version_code"], "17")
        self.assertEqual(badging["version_name"], "1.6.5")
        self.assertEqual(badging["min_sdk"], 29)
        self.assertEqual(badging["target_sdk"], 36)
        self.assertTrue(badging["debuggable"])

        sig_info = self.mod.parse_apksigner_output(
            "Verifies\n"
            "Verified using v1 scheme (JAR signing): false\n"
            "Verified using v2 scheme (APK Signature Scheme v2): true\n"
            "Verified using v3 scheme (APK Signature Scheme v3): true\n"
            "Signer #1 certificate DN: CN=Dingo Release, O=XVV\n"
        )
        self.assertTrue(sig_info["schemes"]["v2"])
        self.assertEqual(sig_info["signer_dns"], ["CN=Dingo Release, O=XVV"])

        # Mock build-tools directory to test full SDK tool enforcement end-to-end.
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            tools = td / "build-tools"
            tools.mkdir()
            (tools / "aapt2").write_text(
                "#!/usr/bin/env bash\n"
                "echo \"package: name='net.xvv.dingo' versionCode='17' versionName='1.6.5'\"\n"
                "echo \"sdkVersion:'29'\"\n"
                "echo \"targetSdkVersion:'36'\"\n",
                encoding="utf-8",
            )
            (tools / "apksigner").write_text(
                "#!/usr/bin/env bash\n"
                "echo 'Verifies'\n"
                "echo 'Verified using v2 scheme (APK Signature Scheme v2): true'\n"
                "echo 'Signer #1 certificate DN: CN=Android Debug, O=Android, C=US'\n",
                encoding="utf-8",
            )
            (tools / "zipalign").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            for t in ("aapt2", "apksigner", "zipalign"):
                (tools / t).chmod(0o700)

            apk = td / "Dingo-1.6.5-android-arm64-v8a.apk"
            build_synthetic_apk(
                apk,
                libs={"lib/arm64-v8a/libnsh.so": make_elf64(e_machine=183, p_align=16384)},
            )
            with self.assertRaisesRegex(ValueError, "Android Debug certificate"):
                self.mod.verify_apk(
                    apk,
                    mode="release",
                    expected_version_name="1.6.5",
                    expected_version_code=17,
                    build_tools_dir=str(tools),
                    require_sdk_tools=True,
                    repo_root=td,
                )

            # Replace mock apksigner cert with a release DN -> passes completely!
            (tools / "apksigner").write_text(
                "#!/usr/bin/env bash\n"
                "echo 'Verifies'\n"
                "echo 'Verified using v2 scheme (APK Signature Scheme v2): true'\n"
                "echo 'Signer #1 certificate DN: CN=Dingo Release, O=XVV'\n",
                encoding="utf-8",
            )
            (tools / "apksigner").chmod(0o700)
            summary = self.mod.verify_apk(
                apk,
                mode="release",
                expected_version_name="1.6.5",
                expected_version_code=17,
                build_tools_dir=str(tools),
                require_sdk_tools=True,
                repo_root=td,
            )
            self.assertEqual(summary["tools_used"], ["aapt2", "apksigner", "zipalign"])

    def test_capabilities_gate_enforced_when_declared_and_skipped_without_declaration(self):
        declaration = {
            "name": "Dingo",
            "id": "net.xvv.dingo",
            "version": "1.6.5",
            "build": 17,
            "capabilities": {
                "application": True,
                "windows": {
                    "kinds": ["normal", "popup"],
                    "levels": ["floating", "desktopIcon"],
                    "max": 3,
                },
                "openUrl": {"schemes": ["https"]},
                "statusBar": True,
            },
        }
        normalized = {
            "network": {"hosts": [], "http": []},
            "process": {"execute": [], "exit": False, "env": []},
            "fs": {"read": [], "write": []},
            "statusBar": True,
            "clipboard": False,
            "picker": False,
            "application": True,
            "openUrl": {"schemes": ["https"]},
            "windows": {
                "kinds": ["normal", "popup"],
                "levels": ["floating", "desktopIcon"],
                "max": 3,
            },
        }
        libs = {"lib/arm64-v8a/libnsh.so": make_elf64(e_machine=183, p_align=16384)}
        base_entries = {
            "assets/nsh/bundle.nshc": b"NSHC",
            "assets/nsh/app.json": b"{}",
        }

        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            legacy = td / "legacy.apk"
            build_synthetic_apk(legacy, libs=libs, extra_entries=base_entries)
            summary = self.mod.verify_apk(
                legacy,
                mode="release",
                expected_version_name="1.6.5",
                expected_version_code=17,
                require_nsh_bundle=True,
                build_tools_dir="/nonexistent",
                repo_root=td,
            )
            self.assertIsNone(summary["capabilities"])

            # With a declaration, missing capabilities.json fails closed.
            (td / "nsh.json").write_text(json.dumps(declaration), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "APK missing assets/nsh/capabilities.json"):
                self.mod.verify_apk(
                    legacy,
                    mode="release",
                    require_nsh_bundle=True,
                    build_tools_dir="/nonexistent",
                    repo_root=td,
                )

            good = td / "good.apk"
            build_synthetic_apk(
                good,
                libs=libs,
                extra_entries={
                    **base_entries,
                    "assets/nsh/capabilities.json": json.dumps(normalized).encode("utf-8"),
                },
            )
            summary = self.mod.verify_apk(
                good,
                mode="release",
                require_nsh_bundle=True,
                build_tools_dir="/nonexistent",
                repo_root=td,
            )
            self.assertEqual(
                summary["capabilities"]["capabilities_path"], "assets/nsh/capabilities.json"
            )

            malformed = td / "malformed.apk"
            build_synthetic_apk(
                malformed,
                libs=libs,
                extra_entries={
                    **base_entries,
                    "assets/nsh/capabilities.json": b"{not json",
                },
            )
            with self.assertRaisesRegex(ValueError, "Invalid capabilities.json"):
                self.mod.verify_apk(
                    malformed,
                    mode="release",
                    require_nsh_bundle=True,
                    build_tools_dir="/nonexistent",
                    repo_root=td,
                )

            mismatch = td / "mismatch.apk"
            build_synthetic_apk(
                mismatch,
                libs=libs,
                extra_entries={
                    **base_entries,
                    "assets/nsh/capabilities.json": json.dumps(
                        {**normalized, "clipboard": True}
                    ).encode("utf-8"),
                },
            )
            with self.assertRaisesRegex(ValueError, "does not match nsh.json declaration"):
                self.mod.verify_apk(
                    mismatch,
                    mode="release",
                    require_nsh_bundle=True,
                    build_tools_dir="/nonexistent",
                    repo_root=td,
                )

            # A legacy nsh.json without capabilities keeps old fixtures valid.
            legacy_root = td / "legacy-repo"
            legacy_root.mkdir()
            (legacy_root / "nsh.json").write_text(
                json.dumps({"name": "Dingo", "version": "1.6.5", "build": 17}),
                encoding="utf-8",
            )
            summary = self.mod.verify_apk(
                legacy,
                mode="release",
                require_nsh_bundle=True,
                build_tools_dir="/nonexistent",
                repo_root=legacy_root,
            )
            self.assertIsNone(summary["capabilities"])

    def test_locate_apk_rejects_unsigned_only_release_and_stages_canonical_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            out_dir = td / "release"
            out_dir.mkdir()
            (out_dir / "app-release-unsigned.apk").write_bytes(b"stub")
            with self.assertRaisesRegex(ValueError, "Only unsigned release APK"):
                self.mod.locate_apk(search_roots=[out_dir], mode="release", expected_version_name="1.6.5")

            canonical = out_dir / "Dingo-1.6.5-android-arm64-v8a.apk"
            build_synthetic_apk(
                canonical,
                libs={"lib/arm64-v8a/libnsh.so": make_elf64(e_machine=183, p_align=16384)},
            )
            found = self.mod.locate_apk(search_roots=[out_dir], mode="release", expected_version_name="1.6.5")
            self.assertEqual(found, canonical)


if __name__ == "__main__":
    unittest.main()
