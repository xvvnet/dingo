"""Unit tests for scripts/android-ci/prepare-signing.py (fail-closed signing validation)."""

import base64
import importlib.util
import os
from pathlib import Path
import stat
import tempfile
import unittest


SCRIPTS_DIR = Path(__file__).resolve().parents[1]


def load_prepare_signing():
    spec = importlib.util.spec_from_file_location("prepare_signing", SCRIPTS_DIR / "prepare-signing.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class PrepareSigningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_prepare_signing()

    def _valid_env(self):
        return {
            "DINGO_ANDROID_KEYSTORE_BASE64": base64.b64encode(b"synthetic-keystore-fixture").decode("ascii"),
            "DINGO_ANDROID_STORE_PASSWORD": "store-secret-fixture",
            "DINGO_ANDROID_KEY_ALIAS": "dingo-release",
            "DINGO_ANDROID_KEY_PASSWORD": "key-secret-fixture",
        }

    def test_missing_any_secret_fails_closed(self):
        for missing_key in self.mod.REQUIRED_SECRETS:
            with self.subTest(missing=missing_key):
                env = self._valid_env()
                env.pop(missing_key)
                with self.assertRaisesRegex(ValueError, missing_key):
                    self.mod.validate_signing_env(env)
                env[missing_key] = "   "
                with self.assertRaisesRegex(ValueError, missing_key):
                    self.mod.validate_signing_env(env)

    def test_invalid_base64_and_whitespace_alias_rejected(self):
        env = self._valid_env()
        env["DINGO_ANDROID_KEYSTORE_BASE64"] = "!!!not-base64!!!"
        with self.assertRaisesRegex(ValueError, "not valid base64"):
            self.mod.validate_signing_env(env)

        env = self._valid_env()
        env["DINGO_ANDROID_KEY_ALIAS"] = "bad alias"
        with self.assertRaisesRegex(ValueError, "whitespace"):
            self.mod.validate_signing_env(env)

    def test_materializes_0600_keystore_and_cleans_up_on_keytool_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            td = Path(tmp)
            out = td / "release.keystore"
            env = self._valid_env()

            # Mock keytool script that validates args and env without creating real keys.
            ok_keytool = td / "mock-keytool-ok.sh"
            ok_keytool.write_text(
                "#!/usr/bin/env bash\n"
                "set -euo pipefail\n"
                "test \"${DINGO_ANDROID_STORE_PASSWORD:-}\" = 'store-secret-fixture'\n"
                "echo \"$*\" | grep -q -- '-storepass:env DINGO_ANDROID_STORE_PASSWORD'\n"
                "echo \"$*\" | grep -q -- '-alias dingo-release'\n"
                "exit 0\n",
                encoding="utf-8",
            )
            ok_keytool.chmod(0o700)

            resolved = self.mod.materialize_keystore(
                env,
                out,
                verify_keytool=True,
                keytool_bin=str(ok_keytool),
            )
            self.assertEqual(Path(resolved), out.resolve())
            self.assertEqual(out.read_bytes(), b"synthetic-keystore-fixture")
            mode = stat.S_IMODE(os.stat(out).st_mode)
            self.assertEqual(mode, 0o600)

            # Failing keytool MUST delete the decoded keystore file and raise.
            bad_keytool = td / "mock-keytool-fail.sh"
            bad_keytool.write_text("#!/usr/bin/env bash\nexit 1\n", encoding="utf-8")
            bad_keytool.chmod(0o700)

            out2 = td / "release-bad.keystore"
            with self.assertRaisesRegex(ValueError, "keystore validation failed"):
                self.mod.materialize_keystore(
                    env,
                    out2,
                    verify_keytool=True,
                    keytool_bin=str(bad_keytool),
                )
            self.assertFalse(out2.exists())


if __name__ == "__main__":
    unittest.main()
