"""Regression tests for capabilities gates in Android and Windows artifact pipelines."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPTS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SCRIPTS_DIR.parent.parent
CAPABILITIES_SCRIPT = REPO_ROOT / "scripts/capabilities-ci/verify-capabilities.py"
BUILD_ANDROID = REPO_ROOT / "scripts/build-android.sh"
VERIFY_APK = REPO_ROOT / "scripts/android-ci/verify-apk.py"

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


class CapabilitiesGateTests(unittest.TestCase):
    def run_verifier(self, artifact, target, nsh_json):
        command = [
            sys.executable,
            str(CAPABILITIES_SCRIPT),
            str(artifact),
            "--target",
            target,
            "--nsh-json",
            str(nsh_json),
        ]
        return subprocess.run(command, capture_output=True, text=True, check=False)

    def write_json(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def test_build_android_gates_bundle_and_apk_using_repo_verifier(self):
        text = BUILD_ANDROID.read_text(encoding="utf-8")
        self.assertIn('"$REPO_ROOT/scripts/capabilities-ci/verify-capabilities.py"', text)
        self.assertNotIn("--if-declared", text)
        self.assertIn('files = ["Mobile.tsx", "nsh.json", "nsh.lock", "tsconfig.json", "package.json"]', text)

        build_pos = text.index('nsh build Mobile.tsx --release --out "$stage/out"')
        verify_pos = text.index('verify_capabilities nsh "$stage/out"')
        copy_pos = text.index('cp "$stage/out/bundle.nshc" "$bundle/bundle.nshc"')
        self.assertLess(build_pos, verify_pos)
        self.assertLess(verify_pos, copy_pos)

        check_pos = text.index("cmd_check_apk() {")
        verify_apk_pos = text.index('verify_capabilities android "$apk"', check_pos)
        zipalign_pos = text.index('"$tools/zipalign" -c -P 16 -v 4 "$apk"', check_pos)
        self.assertLess(check_pos, verify_apk_pos)
        self.assertLess(verify_apk_pos, zipalign_pos)

        syntax = subprocess.run(
            ["bash", "-n", str(BUILD_ANDROID)], capture_output=True, text=True, check=False
        )
        self.assertEqual(syntax.returncode, 0, syntax.stderr)

    def test_android_bundle_fixtures_pass_and_fail_via_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            nsh_json = self.write_json(root / "nsh.json", DECLARATION)
            bundle = root / "out"
            caps = self.write_json(bundle / "capabilities.json", NORMALIZED)

            ok = self.run_verifier(bundle, "nsh", nsh_json)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn("matches nsh.json declaration", ok.stdout)

            undeclared = self.write_json(
                root / "plain.json", {"name": "Dingo", "version": "1.6.5", "build": 17}
            )
            missing_decl = self.run_verifier(bundle, "nsh", undeclared)
            self.assertEqual(missing_decl.returncode, 1)
            self.assertIn("declares no capabilities", missing_decl.stderr)
            absent_decl = self.run_verifier(bundle, "nsh", root / "absent.json")
            self.assertEqual(absent_decl.returncode, 1)
            self.assertIn("nsh.json not found", absent_decl.stderr)

            caps.unlink()
            missing = self.run_verifier(bundle, "nsh", nsh_json)
            self.assertEqual(missing.returncode, 1)
            self.assertIn("Missing capabilities.json", missing.stderr)

            self.write_json(bundle / "capabilities.json", {**NORMALIZED, "clipboard": True})
            mismatch = self.run_verifier(bundle, "nsh", nsh_json)
            self.assertEqual(mismatch.returncode, 1)
            self.assertIn("does not match nsh.json declaration", mismatch.stderr)

            caps.write_text("{not json", encoding="utf-8")
            malformed = self.run_verifier(bundle, "nsh", nsh_json)
            self.assertEqual(malformed.returncode, 1)
            self.assertIn("Invalid capabilities.json", malformed.stderr)

    def test_ci_paths_resolve_verifier_declaration_and_gradle_inputs(self):
        verify_apk_text = VERIFY_APK.read_text(encoding="utf-8")
        self.assertIn(
            'CAPABILITIES_SCRIPT = Path(__file__).resolve().parents[1] / "capabilities-ci" / "verify-capabilities.py"',
            verify_apk_text,
        )
        self.assertIn('nsh_json_path = Path(repo_root) / "nsh.json"', verify_apk_text)
        self.assertNotIn("if_declared", verify_apk_text)

        gradle = (REPO_ROOT / "platform/android/app/build.gradle.kts").read_text(encoding="utf-8")
        self.assertIn('"scripts/capabilities-ci/verify-capabilities.py"', gradle)


if __name__ == "__main__":
    unittest.main()
