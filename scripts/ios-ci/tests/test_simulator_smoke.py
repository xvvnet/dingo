"""Unit tests for iOS Simulator destination selection and XCTest smoke runner guards."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPTS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SCRIPTS_DIR.parent.parent


def load_select_simulator():
    spec = importlib.util.spec_from_file_location("select_simulator", SCRIPTS_DIR / "select-simulator.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class SelectSimulatorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_select_simulator()

    def test_selects_highest_compatible_available_iphone(self):
        payload = {
            "devices": {
                "com.apple.CoreSimulator.SimRuntime.tvOS-26-0": [
                    {"udid": "TV-1", "name": "Apple TV", "isAvailable": True},
                ],
                "com.apple.CoreSimulator.SimRuntime.iOS-16-4": [
                    {"udid": "OLD-1", "name": "iPhone 14", "isAvailable": True},
                ],
                "com.apple.CoreSimulator.SimRuntime.iOS-18-2": [
                    {"udid": "IOS18-IPAD", "name": "iPad Pro 13-inch", "isAvailable": True},
                    {"udid": "IOS18-SE", "name": "iPhone SE (3rd generation)", "isAvailable": True},
                    {"udid": "IOS18-16", "name": "iPhone 16", "isAvailable": True},
                ],
                "com.apple.CoreSimulator.SimRuntime.iOS-26-0": [
                    {"udid": "IOS26-UNAVAIL", "name": "iPhone 17", "isAvailable": False},
                    {"udid": "IOS26-PRO", "name": "iPhone 16 Pro", "isAvailable": True},
                    {"udid": "IOS26-16", "name": "iPhone 16", "isAvailable": True},
                    {"udid": "IOS26-SE", "name": "iPhone SE (3rd generation)", "isAvailable": True},
                ],
            }
        }
        chosen = self.mod.select_simulator(payload, min_ios="17.0")
        self.assertEqual(chosen["udid"], "IOS26-16")
        self.assertEqual(chosen["name"], "iPhone 16")
        self.assertEqual(chosen["ios_version"], "26.0")
        self.assertEqual(chosen["destination"], "platform=iOS Simulator,id=IOS26-16")

    def test_rejects_when_only_older_or_unavailable_simulators_exist(self):
        payload = {
            "devices": {
                "com.apple.CoreSimulator.SimRuntime.iOS-16-4": [
                    {"udid": "OLD-1", "name": "iPhone 14", "isAvailable": True},
                ],
                "com.apple.CoreSimulator.SimRuntime.iOS-18-0": [
                    {"udid": "UNAVAIL-1", "name": "iPhone 16", "isAvailable": False},
                    {"udid": "IPAD-1", "name": "iPad Air", "isAvailable": True},
                ],
            }
        }
        with self.assertRaisesRegex(ValueError, "No available iOS >= 17.0 simulator"):
            self.mod.select_simulator(payload, min_ios="17.0")

    def test_cli_destination_and_json_from_input_fixture(self):
        payload = {
            "devices": {
                "com.apple.CoreSimulator.SimRuntime.iOS-18-4": [
                    {"udid": "SIM-UDID-123", "name": "iPhone 16", "isAvailable": True},
                ]
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp) / "devices.json"
            fixture.write_text(json.dumps(payload), encoding="utf-8")

            dest = subprocess.check_output(
                [sys.executable, str(SCRIPTS_DIR / "select-simulator.py"), "--input", str(fixture), "--destination"],
                text=True,
            ).strip()
            self.assertEqual(dest, "platform=iOS Simulator,id=SIM-UDID-123")

            data = json.loads(
                subprocess.check_output(
                    [sys.executable, str(SCRIPTS_DIR / "select-simulator.py"), "--input", str(fixture), "--json"],
                    text=True,
                )
            )
            self.assertEqual(data["udid"], "SIM-UDID-123")
            self.assertEqual(data["ios_version"], "18.4")


class RunSimulatorSmokeScriptTests(unittest.TestCase):
    def setUp(self):
        self.script = SCRIPTS_DIR / "run-simulator-smoke.sh"

    def test_script_syntax_help_and_argument_guards(self):
        subprocess.run(["bash", "-n", str(self.script)], check=True)
        help_res = subprocess.run(
            ["bash", str(self.script), "--help"],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("DingoSmoke", help_res.stdout)

        bad_arg = subprocess.run(
            ["bash", str(self.script), "--not-a-real-flag"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad_arg.returncode, 0)

        bad_build = subprocess.run(
            ["bash", str(self.script), "--build-only", "--skip-app-build"],
            env={"PATH": "/usr/bin:/bin", "IOS_BUILD": "not-an-int"},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad_build.returncode, 0)

        bad_target = subprocess.run(
            ["bash", str(self.script), "--build-only", "--target-dir", "/tmp/isolated-ios-target"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad_target.returncode, 0)
        self.assertIn("--skip-app-build", bad_target.stderr)

    def test_script_uses_native_xcodebuild_xctest_runner_without_simctl_drive_commands(self):
        text = self.script.read_text(encoding="utf-8")
        self.assertIn('-scheme "DingoSmoke"', text)
        self.assertIn("-only-testing:DingoSmokeTests", text)
        self.assertIn("build-for-testing", text)
        self.assertIn("IOS_SDK=iphonesimulator", text)
        self.assertIn("DINGO_IOS_EMBED_SERVER=false", text)
        for forbidden in (
            "simctl boot",
            "simctl launch",
            "simctl openurl",
            "simctl io",
            "simctl install",
            "simctl uninstall",
            "simctl terminate",
        ):
            self.assertNotIn(forbidden, text)


if __name__ == "__main__":
    unittest.main()
