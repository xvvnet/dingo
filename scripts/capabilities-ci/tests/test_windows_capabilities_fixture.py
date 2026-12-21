"""Windows fixture and installer-gate regressions for verify-capabilities.py."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPTS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SCRIPTS_DIR.parent.parent
CAPABILITIES_SCRIPT = SCRIPTS_DIR / "verify-capabilities.py"
BUILD_WINDOWS = REPO_ROOT / "scripts/build-windows.ps1"

DECLARATION = {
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


class WindowsCapabilitiesFixtureTests(unittest.TestCase):
    def run_verifier(self, artifact, nsh_json):
        command = [
            sys.executable,
            str(CAPABILITIES_SCRIPT),
            str(artifact),
            "--target",
            "windows",
            "--nsh-json",
            str(nsh_json),
        ]
        return subprocess.run(command, capture_output=True, text=True, check=False)

    def write_json(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def test_windows_fixture_validates_capabilities_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nsh_json = self.write_json(root / "nsh.json", DECLARATION)
            app = root / "Dingo"
            caps = self.write_json(app / "nsh" / "capabilities.json", NORMALIZED)

            ok = self.run_verifier(app, nsh_json)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn("matches nsh.json declaration", ok.stdout)

            caps.unlink()
            missing = self.run_verifier(app, nsh_json)
            self.assertEqual(missing.returncode, 1)
            self.assertIn("Missing capabilities.json", missing.stderr)

            self.write_json(app / "nsh" / "capabilities.json", {**NORMALIZED, "windows": {}})
            mismatch = self.run_verifier(app, nsh_json)
            self.assertEqual(mismatch.returncode, 1)
            self.assertIn("does not match nsh.json declaration", mismatch.stderr)

            caps.write_text("{not json", encoding="utf-8")
            malformed = self.run_verifier(app, nsh_json)
            self.assertEqual(malformed.returncode, 1)
            self.assertIn("Invalid capabilities.json", malformed.stderr)

            # Missing declaration or nsh.json without capabilities fails closed.
            undeclared = self.write_json(
                root / "plain.json", {"name": "Dingo", "version": "1.6.5", "build": 17}
            )
            missing_decl = self.run_verifier(app, undeclared)
            self.assertEqual(missing_decl.returncode, 1)
            self.assertIn("declares no capabilities", missing_decl.stderr)
            absent_decl = self.run_verifier(app, root / "absent.json")
            self.assertEqual(absent_decl.returncode, 1)
            self.assertIn("nsh.json not found", absent_decl.stderr)

            # Malformed declarations still fail closed.
            broken = root / "broken.json"
            broken.write_text("{bad json", encoding="utf-8")
            malformed_decl = self.run_verifier(app, broken)
            self.assertEqual(malformed_decl.returncode, 1)
            self.assertIn("Invalid nsh.json", malformed_decl.stderr)

    def test_build_windows_gate_runs_before_installer_compilation(self):
        text = BUILD_WINDOWS.read_text(encoding="utf-8")
        self.assertIn("Join-Path $root 'scripts\\capabilities-ci\\verify-capabilities.py'", text)
        self.assertIn("Join-Path $root 'nsh.json'", text)
        self.assertIn("--target windows", text)
        self.assertNotIn("--if-declared", text)

        prepare_pos = text.index("if ($PrepareOnly) {")
        verify_pos = text.index("verify-capabilities.py")
        fail_pos = text.index("if ($LASTEXITCODE) { throw 'Packaged capabilities do not match nsh.json' }")
        iscc_pos = text.index('& "$tools\\inno\\ISCC.exe"')
        self.assertLess(prepare_pos, verify_pos)
        self.assertLess(verify_pos, fail_pos)
        self.assertLess(fail_pos, iscc_pos)


if __name__ == "__main__":
    unittest.main()
