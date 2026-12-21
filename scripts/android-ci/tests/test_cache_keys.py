"""Unit tests for scripts/android-ci/cache-keys.py."""

import importlib.util
from pathlib import Path
import tempfile
import unittest


SCRIPTS_DIR = Path(__file__).resolve().parents[1]


def load_cache_keys():
    spec = importlib.util.spec_from_file_location("android_cache_keys", SCRIPTS_DIR / "cache-keys.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def fake_runner(*args):
    if args == ("rustc", "-vV"):
        return "rustc 1.88.0\nhost: x86_64-unknown-linux-gnu"
    if args == ("nsh", "--version"):
        return "nsh 0.10.0 (138a434)"
    raise AssertionError(f"Unexpected command: {args}")


class AndroidCacheKeysTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_cache_keys()

    def test_separates_debug_and_release_modes_and_targets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "nsh.json").write_text('{"nsh":"=0.10.0"}\n', encoding="utf-8")
            (root / "platform/android/runtime").mkdir(parents=True)
            (root / "platform/android/runtime/Cargo.lock").write_text("lock-v1", encoding="utf-8")
            (root / "platform/android/app").mkdir(parents=True)
            (root / "platform/android/app/build.gradle.kts").write_text("plugins {}", encoding="utf-8")

            debug = self.mod.compute_keys(
                {"ANDROID_BUILD_MODE": "debug", "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64"},
                root=root,
                command_runner=fake_runner,
            )
            release = self.mod.compute_keys(
                {"ANDROID_BUILD_MODE": "release", "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64"},
                root=root,
                command_runner=fake_runner,
            )
            self.assertEqual(debug["rust_targets"], "aarch64-linux-android x86_64-linux-android")
            self.assertEqual(release["rust_targets"], "aarch64-linux-android")
            self.assertNotEqual(debug["rust_key"], release["rust_key"])
            self.assertEqual(debug["gradle_key"], release["gradle_key"])

            # Mutating Android runtime Cargo.lock busts Rust key without busting Gradle key.
            (root / "platform/android/runtime/Cargo.lock").write_text("lock-v2", encoding="utf-8")
            debug_after_lock = self.mod.compute_keys(
                {"ANDROID_BUILD_MODE": "debug", "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64"},
                root=root,
                command_runner=fake_runner,
            )
            self.assertNotEqual(debug["rust_key"], debug_after_lock["rust_key"])
            self.assertEqual(debug["gradle_key"], debug_after_lock["gradle_key"])

            # Mutating Gradle build script busts Gradle key without busting Rust key.
            (root / "platform/android/app/build.gradle.kts").write_text("plugins { id(\"x\") }", encoding="utf-8")
            debug_after_gradle = self.mod.compute_keys(
                {"ANDROID_BUILD_MODE": "debug", "RUNNER_OS": "Linux", "RUNNER_ARCH": "X64"},
                root=root,
                command_runner=fake_runner,
            )
            self.assertEqual(debug_after_lock["rust_key"], debug_after_gradle["rust_key"])
            self.assertNotEqual(debug_after_lock["gradle_key"], debug_after_gradle["gradle_key"])

    def test_ndk_version_change_busts_both_rust_and_gradle_keys(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = self.mod.compute_keys(
                {"ANDROID_BUILD_MODE": "release", "ANDROID_NDK_VERSION": "27.1.12297006"},
                root=tmp,
                command_runner=fake_runner,
            )
            other = self.mod.compute_keys(
                {"ANDROID_BUILD_MODE": "release", "ANDROID_NDK_VERSION": "28.0.0"},
                root=tmp,
                command_runner=fake_runner,
            )
            self.assertNotEqual(base["rust_key"], other["rust_key"])
            self.assertNotEqual(base["gradle_key"], other["gradle_key"])

    def test_rejects_invalid_mode(self):
        with self.assertRaises(ValueError):
            self.mod.rust_targets_for_mode("profile")


if __name__ == "__main__":
    unittest.main()
