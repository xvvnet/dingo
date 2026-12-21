"""Unit tests for validate-dispatch.py, verify-bundle.py, and parse-profile.py."""

import base64
from datetime import datetime, timedelta, timezone
import importlib.util
from pathlib import Path
import plistlib
import shutil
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

    def test_marketing_version_comes_from_shared_xcconfig(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "platform/ios/Config/Shared.xcconfig"
            config.parent.mkdir(parents=True)
            config.write_text("MARKETING_VERSION = 2.3.4 // App and tunnel\n")
            self.assertEqual(self.mod.marketing_version(tmp), "2.3.4")
            for value in ("", "MARKETING_VERSION = invalid", "MARKETING_VERSION = 1.0.0\n" * 2):
                config.write_text(value)
                with self.assertRaisesRegex(ValueError, "MARKETING_VERSION"):
                    self.mod.marketing_version(tmp)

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

    def _build_fake_app(
        self,
        root,
        *,
        app_overrides=None,
        ext_overrides=None,
        include_app_privacy=True,
        include_ext_privacy=True,
        notices=("LICENSE", "ThirdPartyNotices.txt", "EngineNotices.txt"),
    ):
        app = Path(root) / "Release-iphoneos" / "Dingo.app"
        ext = app / "PlugIns" / "DingoTunnel.appex"
        (app / "nsh").mkdir(parents=True, exist_ok=True)
        ext.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO_ROOT / "platform/ios/Tests/capabilities.json", app / "nsh" / "capabilities.json")
        (app / "nsh" / "bundle.nshc").write_bytes(b"NSHC")
        (app / "nsh" / "app.json").write_text(
            '{"id":"net.xvv.dingo.ios","name":"Dingo","schemes":["dingo"],'
            '"version":"1.6.1","build":42,"nsh":"0.10.0"}',
            encoding="utf-8",
        )

        engine_pins = self.mod.pinned_engine_config(REPO_ROOT)
        notice_markers = {
            "LICENSE": "Apache License\n",
            "ThirdPartyNotices.txt": "Notice placeholder nsh-platform-ios\n",
            "EngineNotices.txt": (
                "Notice placeholder boring-sys meow-ios\n"
                f"meow-tunnel {engine_pins['MEOW_RS_VERSION']}  |  MIT  |  "
                f"git+{engine_pins['MEOW_RS_REPO']}?rev={engine_pins['MEOW_RS_COMMIT']}#{engine_pins['MEOW_RS_COMMIT']}\n"
            ),
        }
        for notice in notices:
            (app / notice).write_text(notice_markers.get(notice, f"Notice placeholder for {notice}\n"), encoding="utf-8")

        if include_app_privacy:
            shutil.copyfile(
                REPO_ROOT / "platform" / "ios" / "Privacy" / "App" / "PrivacyInfo.xcprivacy",
                app / "PrivacyInfo.xcprivacy",
            )
        if include_ext_privacy:
            shutil.copyfile(
                REPO_ROOT / "platform" / "ios" / "Privacy" / "Tunnel" / "PrivacyInfo.xcprivacy",
                ext / "PrivacyInfo.xcprivacy",
            )

        app_info = {
            "CFBundleDisplayName": "Dingo",
            "CFBundleIdentifier": "net.xvv.dingo.ios",
            "CFBundleShortVersionString": "0.1.0",
            "CFBundleVersion": "42",
            "DingoProductVersion": "1.6.1",
            "DingoAppGroupIdentifier": "group.net.xvv.dingo.ios",
            "DingoTunnelExtensionBundleIdentifier": "net.xvv.dingo.ios.tunnel",
            "MinimumOSVersion": "17.0",
            "NSCameraUsageDescription": "Camera for QR scanning",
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
            "NSExtension": {
                "NSExtensionPointIdentifier": "com.apple.networkextension.packet-tunnel",
                "NSExtensionPrincipalClass": "DingoPacketTunnelProvider",
            },
        }
        if ext_overrides:
            ext_info.update(ext_overrides)
        with open(ext / "Info.plist", "wb") as handle:
            plistlib.dump(ext_info, handle)
        return app

    def test_capabilities_must_match_in_embedded_nsh_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(tmp)
            path = app / "nsh/capabilities.json"
            path.rename(app / "capabilities.json")
            for payload in (None, "{", '{"openUrl":true}'):
                with self.subTest(payload=payload):
                    if payload is not None:
                        path.write_text(payload)
                    with self.assertRaisesRegex(ValueError, "capabilities.json"):
                        self.mod.verify_bundle(app, expected_build="42", expected_product_version="1.6.1")

    def test_rejects_desktop_modules_in_mobile_bytecode(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(tmp)
            for module in ("nsh/desktop", "nsh/updater"):
                with self.subTest(module=module):
                    (app / "nsh/bundle.nshc").write_bytes(b"NSHC" + module.encode("ascii"))
                    with self.assertRaisesRegex(ValueError, module):
                        self.mod.verify_bundle(app, expected_build="42", expected_product_version="1.6.1")

    def test_rejects_desktop_manifest_in_mobile_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(tmp)
            (app / "nsh/app.json").write_text(
                '{"id":"net.xvv.dingo","name":"Dingo","schemes":["dingo"],'
                '"version":"1.6.1","build":42,"nsh":"0.10.0","updater":{}}',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "NSH app ID"):
                self.mod.verify_bundle(app, expected_build="42", expected_product_version="1.6.1")

    def test_rejects_inconsistent_or_missing_locked_app_manifest_fields(self):
        cases = [
            ('"version":"1.6.1"', '"version":"9.9.9"', "NSH app version"),
            ('"build":42', '"build":41', "NSH app build"),
            ('"nsh":"0.10.0"', '"nsh":"0.9.0"', "NSH pinned version"),
            ('"version":"1.6.1",', '', "NSH app version"),
            ('"build":42,', '', "NSH app build"),
            ('"nsh":"0.10.0"', '"nsh":null', "NSH pinned version"),
        ]
        for old_fragment, new_fragment, expected_error in cases:
            with self.subTest(expected_error=expected_error, new_fragment=new_fragment):
                with tempfile.TemporaryDirectory() as tmp:
                    app = self._build_fake_app(tmp)
                    manifest_path = app / "nsh/app.json"
                    manifest = manifest_path.read_text(encoding="utf-8")
                    manifest_path.write_text(manifest.replace(old_fragment, new_fragment, 1), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, expected_error):
                        self.mod.verify_bundle(
                            app, expected_apple_version="0.1.0", expected_build="42",
                            expected_product_version="1.6.1", embed_server=False,
                        )

    def test_rejects_missing_packet_tunnel_principal_and_host_camera_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(
                tmp,
                ext_overrides={"NSExtension": {"NSExtensionPointIdentifier": "com.apple.networkextension.packet-tunnel"}},
            )
            with self.assertRaisesRegex(ValueError, "NSExtensionPrincipalClass"):
                self.mod.verify_bundle(
                    app, expected_apple_version="0.1.0", expected_build="42",
                    expected_product_version="1.6.1", embed_server=False,
                )

        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(tmp)
            info_path = app / "Info.plist"
            info = self.mod.read_plist(info_path)
            info.pop("NSCameraUsageDescription", None)
            with open(info_path, "wb") as handle:
                plistlib.dump(info, handle)
            with self.assertRaisesRegex(ValueError, "NSCameraUsageDescription"):
                self.mod.verify_bundle(
                    app, expected_apple_version="0.1.0", expected_build="42",
                    expected_product_version="1.6.1", embed_server=False,
                )

    def test_rejects_updater_assets_and_source_maps(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(tmp)
            assets = app / "nsh/assets"
            assets.mkdir(parents=True)
            (assets / "nsh-updater.json").write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "desktop updater settings"):
                self.mod.verify_bundle(
                    app, expected_apple_version="0.1.0", expected_build="42",
                    expected_product_version="1.6.1", embed_server=False,
                )

        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(tmp)
            (app / "nsh/bundle.js.map").write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "bundle.js.map"):
                self.mod.verify_bundle(
                    app, expected_apple_version="0.1.0", expected_build="42",
                    expected_product_version="1.6.1", embed_server=False,
                )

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

    def test_rejects_missing_or_invalid_privacy_manifests(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(tmp, include_app_privacy=False)
            with self.assertRaisesRegex(ValueError, "App missing non-empty PrivacyInfo.xcprivacy"):
                self.mod.verify_bundle(
                    app, expected_apple_version="0.1.0", expected_build="42",
                    expected_product_version="1.6.1", embed_server=False,
                )

        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(tmp, include_ext_privacy=False)
            with self.assertRaisesRegex(ValueError, "Extension missing non-empty PrivacyInfo.xcprivacy"):
                self.mod.verify_bundle(
                    app, expected_apple_version="0.1.0", expected_build="42",
                    expected_product_version="1.6.1", embed_server=False,
                )

        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(tmp)
            (app / "PrivacyInfo.xcprivacy").write_text("<not valid plist", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "not a valid plist"):
                self.mod.verify_bundle(
                    app, expected_apple_version="0.1.0", expected_build="42",
                    expected_product_version="1.6.1", embed_server=False,
                )

        # Rejects false/unexpected API category (e.g., UserDefaults CA92.1 on App).
        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(tmp)
            manifest_path = app / "PrivacyInfo.xcprivacy"
            data = self.mod.read_plist(manifest_path)
            data["NSPrivacyAccessedAPITypes"].append(
                {
                    "NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryUserDefaults",
                    "NSPrivacyAccessedAPITypeReasons": ["CA92.1"],
                }
            )
            with open(manifest_path, "wb") as handle:
                plistlib.dump(data, handle)
            with self.assertRaisesRegex(ValueError, "unexpected API categories"):
                self.mod.verify_bundle(
                    app, expected_apple_version="0.1.0", expected_build="42",
                    expected_product_version="1.6.1", embed_server=False,
                )

        # Rejects invalid Apple reason code in Extension.
        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(tmp)
            ext_manifest = app / "PlugIns" / "DingoTunnel.appex" / "PrivacyInfo.xcprivacy"
            data = self.mod.read_plist(ext_manifest)
            data["NSPrivacyAccessedAPITypes"][0]["NSPrivacyAccessedAPITypeReasons"] = ["BOGUS.1"]
            with open(ext_manifest, "wb") as handle:
                plistlib.dump(data, handle)
            with self.assertRaisesRegex(ValueError, "invalid Apple reason codes"):
                self.mod.verify_bundle(
                    app, expected_apple_version="0.1.0", expected_build="42",
                    expected_product_version="1.6.1", embed_server=False,
                )

        # Rejects tracking=true or non-empty tracking domains or unknown top-level keys.
        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(tmp)
            manifest_path = app / "PrivacyInfo.xcprivacy"
            data = self.mod.read_plist(manifest_path)
            data["NSPrivacyTracking"] = True
            data["NSPrivacyTrackingDomains"] = ["tracker.example.test"]
            data["UnexpectedKey"] = "nope"
            with open(manifest_path, "wb") as handle:
                plistlib.dump(data, handle)
            with self.assertRaisesRegex(ValueError, "NSPrivacyTracking must be false"):
                self.mod.verify_bundle(
                    app, expected_apple_version="0.1.0", expected_build="42",
                    expected_product_version="1.6.1", embed_server=False,
                )

        # Rejects unexpected collected data type in Extension (e.g. EmailAddress).
        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(tmp)
            ext_manifest = app / "PlugIns" / "DingoTunnel.appex" / "PrivacyInfo.xcprivacy"
            data = self.mod.read_plist(ext_manifest)
            data["NSPrivacyCollectedDataTypes"].append(
                {
                    "NSPrivacyCollectedDataType": "NSPrivacyCollectedDataTypeEmailAddress",
                    "NSPrivacyCollectedDataTypeLinked": True,
                    "NSPrivacyCollectedDataTypeTracking": False,
                    "NSPrivacyCollectedDataTypePurposes": [
                        "NSPrivacyCollectedDataTypePurposeAppFunctionality"
                    ],
                }
            )
            with open(ext_manifest, "wb") as handle:
                plistlib.dump(data, handle)
            with self.assertRaisesRegex(ValueError, "collected data types mismatch"):
                self.mod.verify_bundle(
                    app, expected_apple_version="0.1.0", expected_build="42",
                    expected_product_version="1.6.1", embed_server=False,
                )

    def test_requires_license_and_third_party_notices_in_main_bundle(self):
        all_notices = ("LICENSE", "ThirdPartyNotices.txt", "EngineNotices.txt")
        for missing in all_notices:
            present = tuple(n for n in all_notices if n != missing)
            with tempfile.TemporaryDirectory() as tmp:
                app = self._build_fake_app(tmp, notices=present)
                with self.assertRaisesRegex(ValueError, f"App missing non-empty notice file: {missing}"):
                    self.mod.verify_bundle(
                        app, expected_apple_version="0.1.0", expected_build="42",
                        expected_product_version="1.6.1", embed_server=False,
                    )

        # Empty notice file must also fail.
        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(tmp)
            (app / "EngineNotices.txt").write_text("", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "App missing non-empty notice file: EngineNotices.txt"):
                self.mod.verify_bundle(
                    app, expected_apple_version="0.1.0", expected_build="42",
                    expected_product_version="1.6.1", embed_server=False,
                )

        # Stale meow-rs revision in EngineNotices.txt must fail.
        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(tmp)
            (app / "EngineNotices.txt").write_text(
                "Notice placeholder boring-sys meow-ios\n"
                "meow-tunnel 0.29.0  |  MIT  |  "
                "git+https://github.com/meow-rs/meow-rs?tag=v0.29.0#de176935fedf00c98c6580109cd0034bf67801a8\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "pinned meow-rs"):
                self.mod.verify_bundle(
                    app, expected_apple_version="0.1.0", expected_build="42",
                    expected_product_version="1.6.1", embed_server=False,
                )

    def test_rejects_user_defaults_references_in_compiled_executables(self):
        # Clean executables pass.
        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(
                tmp,
                app_overrides={"CFBundleExecutable": "Dingo"},
                ext_overrides={"CFBundleExecutable": "DingoTunnel"},
            )
            (app / "Dingo").write_bytes(b"\xcf\xfa\xed\xfeNSDateFormatter\x00")
            (app / "PlugIns" / "DingoTunnel.appex" / "DingoTunnel").write_bytes(b"\xcf\xfa\xed\xfe")
            summary = self.mod.verify_bundle(
                app, expected_apple_version="0.1.0", expected_build="42",
                expected_product_version="1.6.1", embed_server=False,
            )
            self.assertEqual(summary["app_id"], "net.xvv.dingo.ios")

        # App executable retaining AppleICUDateFormatStrings / NSUserDefaults fails.
        with tempfile.TemporaryDirectory() as tmp:
            app = self._build_fake_app(tmp, app_overrides={"CFBundleExecutable": "Dingo"})
            (app / "Dingo").write_bytes(b"\xcf\xfa\xed\xfeAppleICUDateFormatStrings\x00NSUserDefaults\x00")
            with self.assertRaisesRegex(ValueError, "undeclared UserDefaults/CFPreferences APIs"):
                self.mod.verify_bundle(
                    app, expected_apple_version="0.1.0", expected_build="42",
                    expected_product_version="1.6.1", embed_server=False,
                )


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
