"""Unit tests for scripts/ios-ci/cache-keys.py SDK-exact static iOS engine & Rust cache keys."""

import importlib.util
from pathlib import Path
import tempfile
import unittest


SCRIPTS_DIR = Path(__file__).resolve().parents[1]


def load_cache_keys():
    spec = importlib.util.spec_from_file_location("cache_keys", SCRIPTS_DIR / "cache-keys.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class CacheKeysTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_cache_keys()

    def _make_fake_repo(self, root):
        files = {
            "engine/pin.env": "MEOW_IOS_COMMIT=abc123\n",
            "engine/patches/0001-reconcile-health-checks.patch": "patch1\n",
            "engine/diagnostics.rs": "// diag\n",
            "engine/ios/diagnostics_mobile.rs": "// mobile diag\n",
            "engine/ios/patches/0001-ios.patch": "ios-patch\n",
            "scripts/build-ios-engine.sh": "#!/bin/bash\n",
            ".github/actions/ios-cache/action.yml": "name: cache\n",
            "scripts/ios-ci/cache-keys.py": "# keys\n",
            "nsh.lock": "nsh=0.10.0\n",
            "ext/dingo-native/Cargo.toml": "[package]\nname='dingo-native'\n",
            "ext/dingo-native/Cargo.lock": "lock-native\n",
            "crates/Cargo.toml": "[workspace]\n",
            "crates/Cargo.lock": "lock-crates\n",
            "crates/dingo-core/Cargo.toml": "[package]\nname='dingo-core'\n",
            "crates/dingo-tunnel-control/Cargo.toml": "[package]\nname='dingo-tunnel-control'\n",
            "platform/ios/DingoIOSRuntime/Cargo.toml": "[package]\nname='dingo-ios-runtime'\n",
            "platform/ios/DingoIOSRuntime/Cargo.lock": "lock-runtime\n",
            "platform/ios/Patches/nsh-platform-apple-ios-locale.patch": "--- a/src/locale.rs\n",
            "platform/ios/Patches/stage-ios-runtime.py": "# stage\n",
            "platform/ios/App/AppDelegate.swift": "// swift\n",
        }
        for rel, content in files.items():
            p = Path(root) / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")

    def _fake_cmd(self, overrides=None):
        overrides = overrides or {}
        defaults = {
            ("rustc", "-vV"): "rustc 1.90.0 (deadbeef 2026-01-01)\nhost: aarch64-apple-darwin",
            ("xcodebuild", "-version"): "Xcode 26.0\nBuild version 17A100",
            ("xcrun", "--sdk", "iphoneos", "--show-sdk-version"): "26.0",
            ("xcrun", "--sdk", "iphoneos", "--show-sdk-build-version"): "23A100",
            ("xcrun", "--sdk", "iphonesimulator", "--show-sdk-version"): "26.0",
            ("xcrun", "--sdk", "iphonesimulator", "--show-sdk-build-version"): "23A100-sim",
        }
        defaults.update(overrides)
        return lambda *args: defaults[args]

    def test_exact_keys_separate_sdks_and_reused_across_app_edits(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._make_fake_repo(tmp)
            env_dev = {
                "IOS_SDK": "iphoneos",
                "RUNNER_OS": "macOS",
                "RUNNER_ARCH": "ARM64",
                "IPHONEOS_DEPLOYMENT_TARGET": "17.0",
                "RUSTFLAGS": "--remap-path-prefix=/src=/src",
            }
            env_sim = {**env_dev, "IOS_SDK": "iphonesimulator"}

            k_dev = self.mod.compute_keys(env_dev, root=tmp, command_runner=self._fake_cmd())
            k_sim = self.mod.compute_keys(env_sim, root=tmp, command_runner=self._fake_cmd())

            self.assertEqual(k_dev["rust_target"], "aarch64-apple-ios")
            self.assertEqual(k_sim["rust_target"], "aarch64-apple-ios-sim")
            self.assertTrue(k_dev["engine_key"].startswith("ios-engine-v1-iphoneos-"))
            self.assertTrue(k_sim["engine_key"].startswith("ios-engine-v1-iphonesimulator-"))
            self.assertNotEqual(k_dev["engine_key"], k_sim["engine_key"])
            self.assertNotEqual(k_dev["rust_key"], k_sim["rust_key"])

            # Editing Swift app code does NOT invalidate engine or Rust lock keys (main cache reuse!).
            (Path(tmp) / "platform/ios/App/AppDelegate.swift").write_text("// edited\n", encoding="utf-8")
            k_dev_after_swift = self.mod.compute_keys(env_dev, root=tmp, command_runner=self._fake_cmd())
            self.assertEqual(k_dev["engine_key"], k_dev_after_swift["engine_key"])
            self.assertEqual(k_dev["rust_key"], k_dev_after_swift["rust_key"])

            # Editing engine/ios/** invalidates ONLY engine_key (not rust_key).
            (Path(tmp) / "engine/ios/diagnostics_mobile.rs").write_text("// updated\n", encoding="utf-8")
            k_dev_after_engine = self.mod.compute_keys(env_dev, root=tmp, command_runner=self._fake_cmd())
            self.assertNotEqual(k_dev["engine_key"], k_dev_after_engine["engine_key"])
            self.assertEqual(k_dev["rust_key"], k_dev_after_engine["rust_key"])

            # Changing iOS SDK build version invalidates BOTH engine_key and rust_key.
            k_dev_sdk_bump = self.mod.compute_keys(
                env_dev,
                root=tmp,
                command_runner=self._fake_cmd(
                    {("xcrun", "--sdk", "iphoneos", "--show-sdk-build-version"): "23A200"}
                ),
            )
            self.assertNotEqual(k_dev_after_engine["engine_key"], k_dev_sdk_bump["engine_key"])
            self.assertNotEqual(k_dev_after_engine["rust_key"], k_dev_sdk_bump["rust_key"])

            # Editing crates/Cargo.lock invalidates rust_key and cargo_downloads_key, NOT engine_key.
            (Path(tmp) / "crates/Cargo.lock").write_text("lock-crates-v2\n", encoding="utf-8")
            k_dev_lock = self.mod.compute_keys(env_dev, root=tmp, command_runner=self._fake_cmd())
            self.assertEqual(k_dev_after_engine["engine_key"], k_dev_lock["engine_key"])
            self.assertNotEqual(k_dev_after_engine["rust_key"], k_dev_lock["rust_key"])
            self.assertNotEqual(k_dev_after_engine["cargo_downloads_key"], k_dev_lock["cargo_downloads_key"])

            # Editing platform/ios/Patches/** invalidates rust_key, NOT engine_key.
            (Path(tmp) / "platform/ios/Patches/nsh-platform-apple-ios-locale.patch").write_text(
                "--- a/src/locale.rs\n# v2\n", encoding="utf-8"
            )
            k_dev_patch = self.mod.compute_keys(env_dev, root=tmp, command_runner=self._fake_cmd())
            self.assertEqual(k_dev_lock["engine_key"], k_dev_patch["engine_key"])
            self.assertNotEqual(k_dev_lock["rust_key"], k_dev_patch["rust_key"])

    def test_ios_build_and_embed_vars_do_not_bust_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            self._make_fake_repo(tmp)
            env1 = {"IOS_SDK": "iphoneos", "IOS_BUILD": "1", "DINGO_IOS_EMBED_SERVER": "false"}
            env2 = {"IOS_SDK": "iphoneos", "IOS_BUILD": "99", "DINGO_IOS_EMBED_SERVER": "true"}
            k1 = self.mod.compute_keys(env1, root=tmp, command_runner=self._fake_cmd())
            k2 = self.mod.compute_keys(env2, root=tmp, command_runner=self._fake_cmd())
            self.assertEqual(k1, k2)

    def test_rejects_invalid_sdk(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                self.mod.compute_keys({"IOS_SDK": "macosx"}, root=tmp, command_runner=self._fake_cmd())


if __name__ == "__main__":
    unittest.main()
