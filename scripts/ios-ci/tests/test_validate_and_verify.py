"""Unit tests for validate-dispatch.py, verify-bundle.py, and parse-profile.py."""

import base64
from datetime import datetime, timedelta, timezone
import importlib.util
from pathlib import Path
import plistlib
import tempfile
import unittest


SCRIPTS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SCRIPTS_DIR.parent.parent


def load_mod(name, filename):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS_DIR / filename)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


TEST_PUBKEY_B64 = base64.b64encode(bytes(range(32))).decode("ascii")


class ValidateDispatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_mod("validate_dispatch", "validate-dispatch.py")

    def _base_env(self, **overrides):
        env = {
            "GITHUB_REPOSITORY": "xvvnet/dingo",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_REF_TYPE": "branch",
            "GITHUB_RUN_ATTEMPT": "1",
            "INPUT_DISTRIBUTION": "upload-only",
            "INPUT_EXTERNAL_GROUP": "",
            "INPUT_SUBMIT_EXTERNAL_REVIEW": "false",
            "INPUT_AUTO_NOTIFY_EXTERNAL": "false",
            "INPUT_EMBED_SERVER": "false",
        }
        env.update(overrides)
        return env

    def test_valid_default_dispatch_on_main(self):
        res = self.mod.validate_dispatch(self._base_env(DINGO_CI_MACOS="avrea"), repo_root=REPO_ROOT)
        self.assertEqual(res["apple_version"], "0.1.0")
        self.assertEqual(res["embed_server"], "false")
        self.assertEqual(res["ios_runner"], "avrea-macos-26-8-vcpu")

    def test_rejects_non_main_and_non_dispatch(self):
        with self.assertRaises(ValueError):
            self.mod.validate_dispatch(self._base_env(GITHUB_REF="refs/heads/ios-testflight"), repo_root=REPO_ROOT)
        with self.assertRaises(ValueError):
            self.mod.validate_dispatch(self._base_env(GITHUB_EVENT_NAME="push"), repo_root=REPO_ROOT)
        with self.assertRaises(ValueError):
            self.mod.validate_dispatch(self._base_env(GITHUB_REF_TYPE="tag"), repo_root=REPO_ROOT)

    def test_rejects_accidental_external_review_or_notify_without_external_group(self):
        with self.assertRaises(ValueError):
            self.mod.validate_dispatch(self._base_env(INPUT_SUBMIT_EXTERNAL_REVIEW="true"), repo_root=REPO_ROOT)
        with self.assertRaises(ValueError):
            self.mod.validate_dispatch(self._base_env(INPUT_AUTO_NOTIFY_EXTERNAL="true"), repo_root=REPO_ROOT)
        with self.assertRaises(ValueError):
            self.mod.validate_dispatch(self._base_env(INPUT_EXTERNAL_GROUP="Public Beta"), repo_root=REPO_ROOT)
        with self.assertRaises(ValueError):
            self.mod.validate_dispatch(self._base_env(INPUT_DISTRIBUTION="external-group"), repo_root=REPO_ROOT)

    def test_embed_server_never_inherits_desktop_operator_vars(self):
        # Desktop vars present, iOS vars absent -> embed_server=true MUST fail!
        with self.assertRaises(ValueError):
            self.mod.validate_dispatch(
                self._base_env(
                    INPUT_EMBED_SERVER="true",
                    DINGO_API_URL="https://desktop.example.test",
                    DINGO_CONFIG_KEY=TEST_PUBKEY_B64,
                ),
                repo_root=REPO_ROOT,
            )
        # Valid iOS-specific vars succeed.
        res = self.mod.validate_dispatch(
            self._base_env(
                INPUT_EMBED_SERVER="true",
                DINGO_IOS_API_URL="https://ios.example.test",
                DINGO_IOS_CONFIG_KEY=TEST_PUBKEY_B64,
            ),
            repo_root=REPO_ROOT,
        )
        self.assertEqual(res["embed_server"], "true")


class VerifyBundleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_mod("verify_bundle", "verify-bundle.py")

    def _build_fake_app(self, root, *, app_overrides=None, ext_overrides=None):
        app = Path(root) / "Release-iphoneos" / "Dingo.app"
        ext = app / "PlugIns" / "DingoTunnel.appex"
        (app / "nsh").mkdir(parents=True, exist_ok=True)
        ext.mkdir(parents=True, exist_ok=True)
        (app / "nsh" / "bundle.nshc").write_bytes(b"NSHC")
        (app / "nsh" / "app.json").write_text('{"id":"net.xvv.dingo.ios"}', encoding="utf-8")

        app_info = {
            "CFBundleIdentifier": "net.xvv.dingo.ios",
            "CFBundleShortVersionString": "0.1.0",
            "CFBundleVersion": "42",
            "DingoProductVersion": "1.6.1",
            "DingoAppGroupIdentifier": "group.net.xvv.dingo.ios",
            "DingoTunnelExtensionBundleIdentifier": "net.xvv.dingo.ios.tunnel",
            "MinimumOSVersion": "17.0",
            "CFBundleURLTypes": [{"CFBundleURLSchemes": ["dingo"]}],
        }
        if app_overrides:
            app_info.update(app_overrides)
        with open(app / "Info.plist", "wb") as handle:
            plistlib.dump(app_info, handle)

        ext_info = {
            "CFBundleIdentifier": "net.xvv.dingo.ios.tunnel",
            "CFBundleShortVersionString": "0.1.0",
            "CFBundleVersion": "42",
            "DingoProductVersion": "1.6.1",
            "DingoAppGroupIdentifier": "group.net.xvv.dingo.ios",
            "MinimumOSVersion": "17.0",
            "NSExtension": {"NSExtensionPointIdentifier": "com.apple.networkextension.packet-tunnel"},
        }
        if ext_overrides:
            ext_info.update(ext_overrides)
        with open(ext / "Info.plist", "wb") as handle:
            plistlib.dump(ext_info, handle)
        return app

    def test_verifies_clean_bundle_and_rejects_leaked_embedded_server(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(tmp)
            summary = self.mod.verify_bundle(
                app, expected_apple_version="0.1.0", expected_build="42",
                expected_product_version="1.6.1", embed_server=False,
            )
            self.assertEqual(summary["build"], "42")

        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(tmp, app_overrides={"DingoServerURL": "https://leaked.example.test"})
            with self.assertRaises(ValueError):
                self.mod.verify_bundle(
                    app, expected_apple_version="0.1.0", expected_build="42",
                    expected_product_version="1.6.1", embed_server=False,
                )

        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(
                tmp,
                app_overrides={"DingoServerURL": "https://ios.example.test", "DingoServerKey": TEST_PUBKEY_B64},
                ext_overrides={"DingoServerURL": "https://ios.example.test", "DingoServerKey": TEST_PUBKEY_B64},
            )
            summary = self.mod.verify_bundle(
                app,
                expected_apple_version="0.1.0",
                expected_build="42",
                expected_product_version="1.6.1",
                embed_server=True,
                expected_server_url="https://ios.example.test",
                expected_server_key=TEST_PUBKEY_B64,
            )
            self.assertTrue(summary["embed_server"])


class ParseProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_mod("parse_profile", "parse-profile.py")

    def _profile_plist(self, bundle_id="net.xvv.dingo.ios", **overrides):
        team = "ABCDE12345"
        data = {
            "UUID": "11111111-2222-3333-4444-555555555555",
            "Name": "Dingo iOS App TestFlight",
            "TeamIdentifier": [team],
            "ExpirationDate": datetime.now(timezone.utc) + timedelta(days=90),
            "Entitlements": {
                "application-identifier": f"{team}.{bundle_id}",
                "com.apple.security.application-groups": ["group.net.xvv.dingo.ios"],
                "keychain-access-groups": [f"{team}.net.xvv.dingo.ios.shared"],
                "com.apple.developer.networking.networkextension": ["packet-tunnel-provider"],
                "get-task-allow": False,
            },
        }
        data.update(overrides)
        return data

    def test_validates_app_store_profile_and_rejects_bad_profiles(self):
        info = self.mod.validate_profile(self._profile_plist(), expected_bundle_id="net.xvv.dingo.ios")
        self.assertEqual(info["team_id"], "ABCDE12345")
        self.assertEqual(info["name"], "Dingo iOS App TestFlight")

        # Expired profile rejected.
        with self.assertRaises(ValueError):
            self.mod.validate_profile(
                self._profile_plist(ExpirationDate=datetime.now(timezone.utc) - timedelta(days=1)),
                expected_bundle_id="net.xvv.dingo.ios",
            )

        # Ad Hoc / Development profile with ProvisionedDevices rejected.
        with self.assertRaises(ValueError):
            self.mod.validate_profile(
                self._profile_plist(ProvisionedDevices=["00008120-0000000000000000"]),
                expected_bundle_id="net.xvv.dingo.ios",
            )

        # Wrong bundle ID rejected.
        with self.assertRaises(ValueError):
            self.mod.validate_profile(
                self._profile_plist(bundle_id="net.xvv.dingo.ios.tunnel"),
                expected_bundle_id="net.xvv.dingo.ios",
            )


if __name__ == "__main__":
    unittest.main()
