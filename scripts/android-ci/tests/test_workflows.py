"""Static workflow, security-boundary, and shell syntax checks for Android CI."""

from pathlib import Path
import re
import subprocess
import unittest


SCRIPTS_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SCRIPTS_DIR.parent.parent


class AndroidWorkflowGuardTests(unittest.TestCase):
    def test_android_workflow_isolates_release_signing_to_protected_tag_env(self):
        text = (REPO_ROOT / ".github/workflows/android.yml").read_text(encoding="utf-8")
        self.assertIn("\n  debug:\n", text)
        self.assertIn("\n  release:\n", text)
        debug_part, release_part = text.split("\n  release:\n", 1)

        # Debug job never touches protected environment or Android signing secrets.
        self.assertNotIn("environment:", debug_part)
        self.assertNotIn("DINGO_ANDROID_KEYSTORE", debug_part)
        self.assertNotIn("DINGO_ANDROID_STORE_PASSWORD", debug_part)
        self.assertNotIn("DINGO_ANDROID_KEY_ALIAS", debug_part)
        self.assertNotIn("DINGO_ANDROID_KEY_PASSWORD", debug_part)
        self.assertIn("./scripts/build-android.sh debug", debug_part)
        self.assertIn("--mode debug", debug_part)

        # Release job is tag-only, protected, fails closed before build, scrubs keystore, verifies before upload.
        self.assertIn("github.event_name == 'push' && github.ref_type == 'tag'", release_part)
        self.assertIn("environment: android-release", release_part)
        for var in (
            "DINGO_ANDROID_KEYSTORE_BASE64",
            "DINGO_ANDROID_KEYSTORE",
            "DINGO_ANDROID_STORE_PASSWORD",
            "DINGO_ANDROID_KEY_ALIAS",
            "DINGO_ANDROID_KEY_PASSWORD",
        ):
            self.assertIn(var, release_part)

        prep_pos = release_part.index("prepare-signing.py")
        build_pos = release_part.index("./scripts/build-android.sh release")
        scrub_pos = release_part.index("Scrub temporary Android release keystore")
        verify_pos = release_part.index("verify-apk.py")
        upload_pos = release_part.index("actions/upload-artifact@")
        self.assertLess(prep_pos, build_pos)
        self.assertLess(build_pos, scrub_pos)
        self.assertLess(scrub_pos, verify_pos)
        self.assertLess(verify_pos, upload_pos)
        self.assertIn("if: always()", release_part[scrub_pos:verify_pos])
        self.assertIn("--mode release", release_part[verify_pos:upload_pos])
        self.assertIn("--require-sdk-tools", release_part[verify_pos:upload_pos])
        self.assertIn("Dingo-$VERSION-android-arm64-v8a.apk", release_part[verify_pos:upload_pos])

    def test_release_workflow_integrates_android_manifest_and_sha256sums(self):
        release = (REPO_ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertIn("android,", release)
        self.assertIn("android_runner: ${{ steps.changes.outputs.android_runner }}", release)
        self.assertIn("android: ${{ steps.changes.outputs.android }}", release)
        self.assertIn("uses: ./.github/workflows/android.yml", release)

        updates_block = release.split("\n  updates:\n", 1)[1].split("\n  edge:\n", 1)[0]
        self.assertIn("needs: [scope, apple, windows, android]", updates_block)
        self.assertIn("pattern: '{macos,windows,android}'", updates_block)
        self.assertIn("sign-update-manifest.py add-apk", updates_block)
        self.assertIn("Dingo-$VERSION-android-arm64-v8a.apk", updates_block)
        self.assertIn("--require-platform android", updates_block)

        publish_block = release.split("\n  publish:\n", 1)[1]
        self.assertIn("needs: [scope, linux, client, apple, windows, android, updates]", publish_block)
        self.assertIn("needs.android.result == 'success'", publish_block)
        self.assertIn("pattern: '{linux-amd64,linux-arm64,macos,windows,android,updates}'", publish_block)
        apk_check_pos = publish_block.index('test -s "Dingo-$VERSION-android-arm64-v8a.apk"')
        sha_pos = publish_block.index("sha256sum ./* > SHA256SUMS")
        self.assertLess(apk_check_pos, sha_pos)

    def test_third_party_actions_are_sha_pinned(self):
        for rel in (
            ".github/workflows/android.yml",
            ".github/actions/android-cache/action.yml",
            ".github/workflows/release.yml",
        ):
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            for match in re.finditer(r"uses:\s*([^\s#]+)", text):
                target = match.group(1)
                if target.startswith("./"):
                    continue
                self.assertRegex(
                    target,
                    r"@[0-9a-f]{40}$",
                    f"{rel}: action {target!r} must be pinned to a 40-char commit SHA",
                )

    def test_setup_sdk_script_syntax_and_pins(self):
        script = REPO_ROOT / "scripts/android-ci/setup-sdk.sh"
        proc = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        text = script.read_text(encoding="utf-8")
        self.assertIn("android-36", text)
        self.assertIn("36.0.0", text)
        self.assertIn("27.1.12297006", text)


if __name__ == "__main__":
    unittest.main()
