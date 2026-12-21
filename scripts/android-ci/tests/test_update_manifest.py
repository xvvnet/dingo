"""Unit tests for scripts/android-ci/sign-update-manifest.py and SHA256SUMS integration."""

import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


SCRIPTS_DIR = Path(__file__).resolve().parents[1]


def load_manifest_tool():
    spec = importlib.util.spec_from_file_location("sign_update_manifest", SCRIPTS_DIR / "sign-update-manifest.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def find_nsh_binary():
    on_path = shutil.which("nsh")
    if on_path:
        return on_path
    home_nsh = Path.home() / ".nsh" / "bin" / "nsh"
    if home_nsh.is_file():
        return str(home_nsh)
    return None


class SignUpdateManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_manifest_tool()
        # Deterministic RFC-style 32-byte test seed (matches nsh-updater unit test vector).
        cls.secret_b64 = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
        # Derive its corresponding public key via the same signing path.
        sig = cls.mod.sign_manifest_bytes(cls.secret_b64, b"{}")
        assert len(base64.b64decode(sig.strip())) == 64

    def _public_b64(self, secret_b64):
        seed = base64.b64decode(secret_b64)
        res = self.mod._try_cryptography_sign_and_derive(seed, b"probe")
        if res is not None:
            return base64.b64encode(res[0]).decode("ascii")
        pub_raw, _ = self.mod._openssl_sign_and_derive(seed, b"probe")
        return base64.b64encode(pub_raw).decode("ascii")

    def test_adds_android_apk_sha256_size_and_signs_verifiably(self):
        pub_b64 = self._public_b64(self.secret_b64)
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            nsh_json = td / "nsh.json"
            nsh_json.write_text(
                json.dumps(
                    {
                        "id": "net.xvv.dingo",
                        "version": "1.6.5",
                        "updater": {
                            "url": "https://github.com/xvvnet/dingo/releases/latest/download/latest.json",
                            "publicKey": pub_b64,
                            "source": "runtime",
                        },
                    }
                ),
                encoding="utf-8",
            )
            key_file = td / "update.secret"
            key_file.write_text(self.secret_b64 + "\n", encoding="utf-8")

            apk_bytes = b"PK\x03\x04synthetic-signed-android-apk-payload"
            apk_file = td / "Dingo-1.6.5-android-arm64-v8a.apk"
            apk_file.write_bytes(apk_bytes)
            expected_sha = hashlib.sha256(apk_bytes).hexdigest()

            manifest = td / "latest.json"
            sig = td / "latest.json.sig"
            manifest.write_text(
                json.dumps(
                    {
                        "id": "net.xvv.dingo",
                        "version": "1.6.5",
                        "platforms": {
                            "macos-aarch64": {
                                "url": "https://github.com/xvvnet/dingo/releases/download/v1.6.5/Dingo-1.6.5-macos-aarch64.tar.gz",
                                "sha256": "a" * 64,
                                "size": 100,
                            },
                            "windows-x86_64": {
                                "url": "https://github.com/xvvnet/dingo/releases/download/v1.6.5/Dingo-1.6.5-windows-x86_64.zip",
                                "sha256": "b" * 64,
                                "size": 200,
                            },
                        },
                    },
                    indent=2,
                ),
                encoding="utf-8",
            )

            rc = self.mod.main(
                [
                    "add-apk",
                    "--manifest",
                    str(manifest),
                    "--sig",
                    str(sig),
                    "--apk",
                    str(apk_file),
                    "--base-url",
                    "https://github.com/xvvnet/dingo/releases/download/v1.6.5",
                    "--key",
                    str(key_file),
                    "--nsh-json",
                    str(nsh_json),
                ]
            )
            self.assertEqual(rc, 0)

            parsed = json.loads(manifest.read_text(encoding="utf-8"))
            self.assertEqual(sorted(parsed["platforms"].keys()), ["android", "macos-aarch64", "windows-x86_64"])
            self.assertEqual(
                parsed["platforms"]["android"],
                {
                    "url": "https://github.com/xvvnet/dingo/releases/download/v1.6.5/Dingo-1.6.5-android-arm64-v8a.apk",
                    "sha256": expected_sha,
                    "size": len(apk_bytes),
                },
            )
            self.assertEqual(parsed["platforms"]["macos-aarch64"]["size"], 100)
            self.assertEqual(parsed["platforms"]["windows-x86_64"]["size"], 200)

            verify_rc = self.mod.main(
                [
                    "verify",
                    "--manifest",
                    str(manifest),
                    "--sig",
                    str(sig),
                    "--nsh-json",
                    str(nsh_json),
                    "--require-platform",
                    "macos-aarch64",
                    "--require-platform",
                    "windows-x86_64",
                    "--require-platform",
                    "android",
                ]
            )
            self.assertEqual(verify_rc, 0)

            # Tampering with manifest invalidates signature.
            manifest.write_bytes(manifest.read_bytes() + b" ")
            self.assertEqual(
                self.mod.main(
                    ["verify", "--manifest", str(manifest), "--sig", str(sig), "--nsh-json", str(nsh_json)]
                ),
                1,
            )

    def test_rejects_mismatched_key_and_wrong_apk_name(self):
        wrong_pub = self._public_b64("AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=")
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            nsh_json = td / "nsh.json"
            nsh_json.write_text(
                json.dumps({"id": "net.xvv.dingo", "version": "1.6.5", "updater": {"publicKey": wrong_pub}}),
                encoding="utf-8",
            )
            key_file = td / "update.secret"
            key_file.write_text(self.secret_b64, encoding="utf-8")
            manifest = td / "latest.json"
            manifest.write_text(json.dumps({"id": "net.xvv.dingo", "version": "1.6.5", "platforms": {}}), encoding="utf-8")

            bad_apk = td / "Dingo-1.6.4-android-arm64-v8a.apk"
            bad_apk.write_bytes(b"apk")
            with self.assertRaisesRegex(ValueError, "filename mismatch"):
                self.mod.add_android_apk_and_resign(
                    manifest,
                    td / "latest.json.sig",
                    bad_apk,
                    base_url="https://github.com/xvvnet/dingo/releases/download/v1.6.5",
                    key_path=key_file,
                    nsh_json_path=nsh_json,
                )

            good_apk = td / "Dingo-1.6.5-android-arm64-v8a.apk"
            good_apk.write_bytes(b"apk")
            with self.assertRaisesRegex(ValueError, "does not match nsh.json updater.publicKey"):
                self.mod.add_android_apk_and_resign(
                    manifest,
                    td / "latest.json.sig",
                    good_apk,
                    base_url="https://github.com/xvvnet/dingo/releases/download/v1.6.5",
                    key_path=key_file,
                    nsh_json_path=nsh_json,
                )

    def test_exact_byte_compatibility_with_nsh_cli_when_installed(self):
        nsh = find_nsh_binary()
        if not nsh:
            self.skipTest("nsh CLI not installed in this environment")
        pub_b64 = self._public_b64(self.secret_b64)
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            (td / "App.tsx").write_text("export default function App() { return null; }\n", encoding="utf-8")
            (td / "nsh.json").write_text(
                json.dumps(
                    {
                        "name": "Dingo",
                        "nsh": "=0.10.0",
                        "id": "net.xvv.dingo",
                        "version": "1.6.5",
                        "build": 17,
                        "updater": {
                            "url": "https://github.com/xvvnet/dingo/releases/latest/download/latest.json",
                            "publicKey": pub_b64,
                            "source": "runtime",
                        },
                    }
                ),
                encoding="utf-8",
            )
            key_file = td / "k.secret"
            key_file.write_text(self.secret_b64 + "\n", encoding="utf-8")
            dist = td / "dist"
            dist.mkdir()
            (dist / "Dingo-1.6.5-macos-aarch64.tar.gz").write_bytes(b"mac-archive")
            (dist / "Dingo-1.6.5-windows-x86_64.zip").write_bytes(b"win-archive")
            out = td / "out"
            out.mkdir()
            subprocess.run(
                [
                    nsh,
                    "update-manifest",
                    "--entry",
                    str(td),
                    "--key",
                    str(key_file),
                    "--out",
                    str(out),
                    "--base-url",
                    "https://github.com/xvvnet/dingo/releases/download/v1.6.5",
                    str(dist / "Dingo-1.6.5-macos-aarch64.tar.gz"),
                    str(dist / "Dingo-1.6.5-windows-x86_64.zip"),
                ],
                check=True,
                capture_output=True,
            )
            nsh_manifest_bytes = (out / "latest.json").read_bytes()
            nsh_sig = (out / "latest.json.sig").read_text(encoding="utf-8")
            our_sig = self.mod.sign_manifest_bytes(
                self.secret_b64,
                nsh_manifest_bytes,
                expected_public_key_b64=pub_b64,
            )
            self.assertEqual(our_sig, nsh_sig)
            self.assertTrue(self.mod.verify_manifest_bytes(pub_b64, nsh_manifest_bytes, nsh_sig))

            # Enrich the real nsh-generated manifest with Android APK + verify SHA256SUMS layout.
            apk_path = dist / "Dingo-1.6.5-android-arm64-v8a.apk"
            apk_path.write_bytes(b"PK\x03\x04android-release-apk")
            self.mod.add_android_apk_and_resign(
                out / "latest.json",
                out / "latest.json.sig",
                apk_path,
                base_url="https://github.com/xvvnet/dingo/releases/download/v1.6.5",
                key_path=key_file,
                nsh_json_path=td / "nsh.json",
            )
            self.assertTrue(
                self.mod.verify_manifest_bytes(
                    pub_b64,
                    (out / "latest.json").read_bytes(),
                    (out / "latest.json.sig").read_text(encoding="utf-8"),
                )
            )
            # Simulate publish job SHA256SUMS generation over dist + feed files.
            stage = td / "publish-dist"
            stage.mkdir()
            for src in (
                dist / "Dingo-1.6.5-macos-aarch64.tar.gz",
                dist / "Dingo-1.6.5-windows-x86_64.zip",
                apk_path,
                out / "latest.json",
                out / "latest.json.sig",
            ):
                shutil.copy2(src, stage / src.name)
            sums = {}
            for item in sorted(stage.iterdir()):
                sums[item.name] = hashlib.sha256(item.read_bytes()).hexdigest()
            manifest_data = json.loads((stage / "latest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest_data["platforms"]["android"]["sha256"], sums[apk_path.name])
            self.assertEqual(manifest_data["platforms"]["android"]["size"], apk_path.stat().st_size)


if __name__ == "__main__":
    unittest.main()
