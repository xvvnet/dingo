"""Unit tests for scripts/capabilities-ci/verify-capabilities.py."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
import zipfile


SCRIPTS_DIR = Path(__file__).resolve().parents[1]


def load_mod():
    spec = importlib.util.spec_from_file_location(
        "verify_capabilities", SCRIPTS_DIR / "verify-capabilities.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


DECLARATION = {
    "name": "Dingo",
    "id": "net.xvv.dingo",
    "version": "1.0.0",
    "build": 1,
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

# What NSH 0.10.0's Capabilities::to_json writes for DECLARATION.
NORMALIZED = {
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


class VerifyCapabilitiesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_mod()

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.nsh_json = self.root / "nsh.json"
        self.nsh_json.write_text(json.dumps(DECLARATION), encoding="utf-8")

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, path, value=NORMALIZED):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def assert_rejected(self, artifact, target, pattern):
        with self.assertRaisesRegex(ValueError, pattern):
            self.mod.verify_capabilities(artifact, target=target, nsh_json=self.nsh_json)

    def test_normalizes_declaration_like_nsh_010(self):
        self.assertEqual(self.mod.expected_capabilities(self.nsh_json), NORMALIZED)

    def test_accepts_all_packaged_layouts(self):
        nsh_dir = self.write(self.root / "nsh-out/capabilities.json").parent
        self.assertEqual(
            self.mod.verify_capabilities(nsh_dir, target="nsh", nsh_json=self.nsh_json)["target"],
            "nsh",
        )

        mac = self.write(
            self.root / "Dingo.app/Contents/Resources/nsh/capabilities.json"
        ).parents[3]
        self.mod.verify_capabilities(mac, target="macos", nsh_json=self.nsh_json)

        ios = self.write(self.root / "Dingo-ios.app/nsh/capabilities.json").parents[1]
        self.mod.verify_capabilities(ios, target="ios", nsh_json=self.nsh_json)

        windows = self.write(self.root / "Dingo/nsh/capabilities.json").parents[1]
        self.mod.verify_capabilities(windows, target="windows", nsh_json=self.nsh_json)

        linux = self.write(self.root / "Dingo-linux/nsh/capabilities.json").parents[1]
        self.mod.verify_capabilities(linux, target="linux", nsh_json=self.nsh_json)

        apk = self.root / "Dingo.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("assets/nsh/capabilities.json", json.dumps(NORMALIZED))
        summary = self.mod.verify_capabilities(apk, target="android", nsh_json=self.nsh_json)
        self.assertEqual(summary["capabilities_path"], "assets/nsh/capabilities.json")

    def test_rejects_missing_capabilities_json(self):
        for target, path in (
            ("nsh", self.root / "out"),
            ("macos", self.root / "Dingo.app"),
            ("ios", self.root / "Dingo-ios.app"),
            ("windows", self.root / "Dingo"),
            ("linux", self.root / "Dingo-linux"),
        ):
            (path / "nsh" if target in ("ios", "windows", "linux") else path).mkdir(
                parents=True, exist_ok=True
            )
            self.assert_rejected(path, target, "Missing capabilities.json")

        apk = self.root / "NoCaps.apk"
        with zipfile.ZipFile(apk, "w") as zf:
            zf.writestr("assets/nsh/bundle.nshc", b"NSHC")
        self.assert_rejected(apk, "android", "APK missing assets/nsh/capabilities.json")

    def test_rejects_undeclared_or_missing_grants(self):
        cases = {
            "extra network": {**NORMALIZED, "network": {"hosts": ["*"], "http": []}},
            "clipboard": {**NORMALIZED, "clipboard": True},
            "windows max": {
                **NORMALIZED,
                "windows": {**NORMALIZED["windows"], "max": 4},
            },
            "openUrl all": {**NORMALIZED, "openUrl": True},
            "missing application": {k: v for k, v in NORMALIZED.items() if k != "application"},
            "extra host": {**NORMALIZED, "host": ["qrScanner"]},
        }
        for label, value in cases.items():
            with self.subTest(label=label):
                artifact = self.write(self.root / f"bad-{label.replace(' ', '-')}/capabilities.json", value)
                self.assert_rejected(artifact, "nsh", "does not match nsh.json declaration")

    def test_rejects_malformed_artifacts_and_declarations(self):
        malformed = self.root / "malformed/capabilities.json"
        malformed.parent.mkdir(parents=True)
        malformed.write_text("{not json", encoding="utf-8")
        self.assert_rejected(malformed, "nsh", "Invalid capabilities.json")

        empty = self.root / "empty/capabilities.json"
        empty.parent.mkdir(parents=True)
        empty.write_text("", encoding="utf-8")
        self.assert_rejected(empty, "nsh", "empty")

        undeclared = self.root / "undeclared.json"
        undeclared.write_text(json.dumps({"name": "Dingo"}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "declares no capabilities"):
            self.mod.expected_capabilities(undeclared)

        typo = self.root / "typo.json"
        typo.write_text(
            json.dumps({"capabilities": {"application": True, "netwrok": {"hosts": []}}}),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "unknown key"):
            self.mod.expected_capabilities(typo)

    def test_if_declared_skips_only_when_declaration_is_absent(self):
        self.assertEqual(self.mod.declared_capabilities(self.nsh_json), NORMALIZED)

        artifact = self.root / "out"
        artifact.mkdir()

        missing_nsh = self.root / "absent.json"
        self.assertIsNone(
            self.mod.verify_capabilities(
                artifact, target="nsh", nsh_json=missing_nsh, if_declared=True
            )
        )

        undeclared = self.root / "plain.json"
        undeclared.write_text(json.dumps({"name": "Dingo"}), encoding="utf-8")
        self.assertIsNone(self.mod.declared_capabilities(undeclared))
        self.assertIsNone(
            self.mod.verify_capabilities(
                artifact, target="nsh", nsh_json=undeclared, if_declared=True
            )
        )

        malformed = self.root / "malformed.json"
        malformed.write_text("{bad json", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "Invalid nsh.json"):
            self.mod.verify_capabilities(
                artifact, target="nsh", nsh_json=malformed, if_declared=True
            )

        malformed_caps = self.root / "malformed-caps.json"
        malformed_caps.write_text(
            json.dumps({"capabilities": {"netwrok": {"hosts": []}}}), encoding="utf-8"
        )
        with self.assertRaisesRegex(ValueError, "unknown key"):
            self.mod.verify_capabilities(
                artifact, target="nsh", nsh_json=malformed_caps, if_declared=True
            )

        # A real declaration still fails closed when the artifact lacks capabilities.json.
        with self.assertRaisesRegex(ValueError, "Missing capabilities.json"):
            self.mod.verify_capabilities(
                artifact, target="nsh", nsh_json=self.nsh_json, if_declared=True
            )

    def test_cli_if_declared_and_standalone_compatibility(self):
        artifact = self.root / "out"
        artifact.mkdir()
        undeclared = self.root / "plain.json"
        undeclared.write_text(json.dumps({"name": "Dingo"}), encoding="utf-8")

        self.assertEqual(
            self.mod.main(
                [str(artifact), "--target", "nsh", "--nsh-json", str(undeclared), "--if-declared"]
            ),
            0,
        )
        self.assertEqual(
            self.mod.main([str(artifact), "--target", "nsh", "--nsh-json", str(undeclared)]),
            1,
        )

        windows = self.root / "Dingo"
        self.write(windows / "nsh/capabilities.json")
        self.assertEqual(
            self.mod.main(
                [str(windows), "--target", "windows", "--nsh-json", str(self.nsh_json), "--if-declared"]
            ),
            0,
        )

    def test_cli_reports_failure_for_missing_file(self):
        missing = self.root / "empty-dir"
        missing.mkdir()
        self.assertEqual(
            self.mod.main([str(missing), "--target", "nsh", "--nsh-json", str(self.nsh_json)]),
            1,
        )


if __name__ == "__main__":
    unittest.main()
