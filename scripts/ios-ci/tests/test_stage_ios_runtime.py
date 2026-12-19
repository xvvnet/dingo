"""Unit tests for platform/ios/Patches/stage-ios-runtime.py."""

import hashlib
import importlib.util
import io
from pathlib import Path
import shutil
import tarfile
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parents[3]
STAGE_SCRIPT = REPO_ROOT / "platform" / "ios" / "Patches" / "stage-ios-runtime.py"
PATCH_FILE = REPO_ROOT / "platform" / "ios" / "Patches" / "nsh-platform-apple-ios-locale.patch"

UPSTREAM_LOCALE_RS = """//! The user's short date format (`localeSettings()`'s `shortDatePattern`).

use nsh_core::platform::DatePattern;
use objc2_foundation::{
    NSDateFormatter, NSDateFormatterStyle, NSLocale, NSString, NSUserDefaults, ns_string,
};

/// The user's short date format as an ICU pattern: the one set in
/// Language & Region (`AppleICUDateFormatStrings`' `1`, the short style's,
/// where the user changed it), else `locale`'s short date style
/// (`NSDateFormatter`'s, which follows the user's other changes to the
/// current locale). `None` where neither is a pattern.
pub fn short_date_pattern(locale: &NSLocale) -> Option<DatePattern> {
    let own = NSUserDefaults::standardUserDefaults()
        .dictionaryForKey(ns_string!("AppleICUDateFormatStrings"))
        .and_then(|formats| formats.objectForKey(ns_string!("1")))
        .and_then(|format| format.downcast::<NSString>().ok())
        .and_then(|format| DatePattern::parse(&format.to_string()));
    own.or_else(|| {
        let formatter = NSDateFormatter::new();
        formatter.setLocale(Some(locale));
        formatter.setDateStyle(NSDateFormatterStyle::ShortStyle);
        formatter.setTimeStyle(NSDateFormatterStyle::NoStyle);
        DatePattern::parse(&formatter.dateFormat().to_string())
    })
}
"""


def load_stage_module():
    spec = importlib.util.spec_from_file_location("stage_ios_runtime", STAGE_SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def make_fake_crate(dest_archive, locale_rs=UPSTREAM_LOCALE_RS):
    dest_archive.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(dest_archive, "w:gz") as tf:
        for rel, content in (
            ("nsh-platform-apple-0.10.0/Cargo.toml", '[package]\nname = "nsh-platform-apple"\nversion = "0.10.0"\n'),
            ("nsh-platform-apple-0.10.0/src/lib.rs", "pub mod locale;\n"),
            ("nsh-platform-apple-0.10.0/src/locale.rs", locale_rs),
        ):
            data = content.encode("utf-8")
            info = tarfile.TarInfo(name=rel)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return hashlib.sha256(dest_archive.read_bytes()).hexdigest()


class StageIOSRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_stage_module()

    def _build_fake_workspace(self, tmp):
        root = Path(tmp) / "repo"
        cargo_home = Path(tmp) / "cargo-home"
        crate_archive = cargo_home / "registry" / "cache" / "index.crates.io-test" / "nsh-platform-apple-0.10.0.crate"
        crate_sha = make_fake_crate(crate_archive)

        (root / "platform/ios/DingoIOSRuntime/src").mkdir(parents=True)
        (root / "platform/ios/DingoIOSRuntime/src/lib.rs").write_text("// runtime\n", encoding="utf-8")
        (root / "ext/dingo-native").mkdir(parents=True)
        (root / "platform/ios/Patches").mkdir(parents=True)
        shutil.copy2(PATCH_FILE, root / "platform/ios/Patches/nsh-platform-apple-ios-locale.patch")
        shutil.copy2(STAGE_SCRIPT, root / "platform/ios/Patches/stage-ios-runtime.py")

        (root / "platform/ios/DingoIOSRuntime/Cargo.toml").write_text(
            '[package]\nname = "dingo-ios-runtime"\nversion = "0.1.0"\n\n'
            '[workspace]\n\n'
            '[lib]\nname = "dingo_ios_runtime"\ncrate-type = ["staticlib"]\n\n'
            '[dependencies]\ndingo-native = { path = "../../../ext/dingo-native" }\n',
            encoding="utf-8",
        )
        (root / "platform/ios/DingoIOSRuntime/Cargo.lock").write_text(
            'version = 4\n\n'
            '[[package]]\nname = "nsh-platform-apple"\nversion = "0.10.0"\n'
            'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            f'checksum = "{crate_sha}"\n'
            'dependencies = [\n "objc2-foundation",\n]\n',
            encoding="utf-8",
        )
        return root, cargo_home, crate_archive

    def test_stages_verified_ios_patch_idempotently_without_touching_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, cargo_home, crate_archive = self._build_fake_workspace(tmp)
            orig_archive_bytes = crate_archive.read_bytes()
            stage_dir = root / "target/ios/runtime-stage"

            manifest = self.mod.stage_ios_runtime(
                root, stage_dir, cargo_home=cargo_home, allow_fetch=False
            )
            self.assertEqual(manifest, (stage_dir / "Cargo.toml").resolve())

            patched_locale = (stage_dir / "patched/nsh-platform-apple-0.10.0/src/locale.rs").read_text(encoding="utf-8")
            self.assertNotIn("NSUserDefaults", patched_locale)
            self.assertNotIn("AppleICUDateFormatStrings", patched_locale)
            self.assertIn("NSDateFormatter::new()", patched_locale)

            staged_toml = (stage_dir / "Cargo.toml").read_text(encoding="utf-8")
            self.assertIn("[patch.crates-io]", staged_toml)
            self.assertIn('nsh-platform-apple = { path = "patched/nsh-platform-apple-0.10.0" }', staged_toml)

            staged_lock = (stage_dir / "Cargo.lock").read_text(encoding="utf-8")
            self.assertNotIn("checksum =", staged_lock)
            self.assertNotIn("source =", staged_lock)
            self.assertIn('name = "nsh-platform-apple"', staged_lock)

            # Original tracked files and cargo cache must remain untouched.
            self.assertEqual(crate_archive.read_bytes(), orig_archive_bytes)
            self.assertIn("checksum =", (root / "platform/ios/DingoIOSRuntime/Cargo.lock").read_text(encoding="utf-8"))

            # Second run is a no-op (preserves mtime so Cargo does not recompile).
            mtime_before = (stage_dir / "patched/nsh-platform-apple-0.10.0/src/locale.rs").stat().st_mtime_ns
            self.mod.stage_ios_runtime(root, stage_dir, cargo_home=cargo_home, allow_fetch=False)
            mtime_after = (stage_dir / "patched/nsh-platform-apple-0.10.0/src/locale.rs").stat().st_mtime_ns
            self.assertEqual(mtime_before, mtime_after)

    def test_rejects_checksum_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, cargo_home, crate_archive = self._build_fake_workspace(tmp)
            crate_archive.write_bytes(b"corrupted-tarball")
            with self.assertRaises(FileNotFoundError):
                self.mod.stage_ios_runtime(
                    root, root / "target/ios/runtime-stage", cargo_home=cargo_home, allow_fetch=False
                )


if __name__ == "__main__":
    unittest.main()
