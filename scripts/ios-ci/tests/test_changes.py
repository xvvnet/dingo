"""Unit tests for .github/changes.py selective routing, events, warmups, and runner trust."""

import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


REPO_ROOT = Path(__file__).resolve().parents[3]


def load_changes():
    spec = importlib.util.spec_from_file_location("changes", REPO_ROOT / ".github" / "changes.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ChangesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.changes = load_changes()

    def test_ios_only_paths_do_not_trigger_desktop_blanket(self):
        ios_paths = [
            "platform/ios/App/AppDelegate.swift",
            "platform/ios/SmokeTests/DingoSmokeTests.swift",
            "platform/ios/Dingo.xcodeproj/xcshareddata/xcschemes/DingoSmoke.xcscheme",
            "platform/ios/Config/App-Info.plist",
            "platform/ios/TunnelExtension/DingoPacketTunnelProvider.m",
            "platform/ios/DingoIOSRuntime/Cargo.toml",
            "engine/ios/diagnostics_mobile.rs",
            "engine/ios/patches/0001-ios.patch",
            "crates/dingo-tunnel-control/src/lib.rs",
            "crates/dingo-tunnel-control/Cargo.toml",
            "scripts/build-ios.sh",
            "scripts/build-ios-engine.sh",
            "scripts/ios-ci/allocate-build.py",
            "scripts/ios-ci/select-simulator.py",
            "scripts/ios-ci/run-simulator-smoke.sh",
            ".github/workflows/ios.yml",
            ".github/workflows/testflight.yml",
            ".github/actions/ios-cache/action.yml",
        ]
        for path in ios_paths:
            with self.subTest(path=path):
                self.assertEqual(self.changes.affected(path), {"ios"})

    def test_android_only_paths_do_not_trigger_desktop_or_ios(self):
        android_paths = [
            "platform/android/build.gradle.kts",
            "platform/android/app/build.gradle.kts",
            "platform/android/app/src/main/kotlin/net/xvv/dingo/MainActivity.kt",
            "platform/android/runtime/Cargo.toml",
            "platform/android/runtime/src/lib.rs",
            "scripts/build-android.sh",
            "scripts/android-ci/verify-apk.py",
            "scripts/android-ci/sign-update-manifest.py",
            "scripts/android-ci/prepare-signing.py",
            "scripts/android-ci/setup-sdk.sh",
            ".github/workflows/android.yml",
            ".github/actions/android-cache/action.yml",
        ]
        for path in android_paths:
            with self.subTest(path=path):
                self.assertEqual(self.changes.affected(path), {"android"})

    def test_shared_engine_rebuilds_the_windows_service_and_android(self):
        for path in ("crates/dingo-engine/Cargo.toml", "crates/dingo-engine/src/lib.rs"):
            with self.subTest(path=path):
                self.assertEqual(self.changes.affected(path), {"win_service", "android"})

    def test_windows_service_key_covers_engine_sources(self):
        spec = importlib.util.spec_from_file_location(
            "windows_keys", REPO_ROOT / ".github" / "actions" / "windows-tools" / "keys.py"
        )
        keys = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(keys)

        with tempfile.TemporaryDirectory() as repo:
            self.addCleanup(os.chdir, os.getcwd())
            os.chdir(repo)
            subprocess.check_call(["git", "init", "-q"])
            for path in ("engine/meow-config/src/lib.rs", "engine/probe.rs", "crates/dingo-engine/src/lib.rs"):
                with self.subTest(path=path):
                    before = keys.package_inputs("service")
                    Path(path).parent.mkdir(parents=True, exist_ok=True)
                    Path(path).write_text("// changed\n")
                    subprocess.check_call(["git", "add", path])
                    self.assertNotEqual(keys.package_inputs("service"), before)
            os.chdir(REPO_ROOT)

    def test_mobile_tsx_and_locales_stay_linux_only_gui(self):
        self.assertEqual(self.changes.affected("Mobile.tsx"), {"client", "ios", "android"})
        linux_only = [
            "src/mobile/App.tsx",
            "src/mobile/Overview.tsx",
            "src/discovery.ts",
            "src/setup.ts",
            "src/ui/Setup.tsx",
            "App.tsx",
            "Mobile.test.tsx",
            "Setup.test.tsx",
            "locales/mobile.yml",
            "locales/app.yml",
            "assets/dingo.svg",
            "tsconfig.json",
        ]
        for path in linux_only:
            with self.subTest(path=path):
                self.assertEqual(self.changes.affected(path), {"client"})

    def test_apple_shared_and_macos_only_routing(self):
        self.assertEqual(
            self.changes.affected("platform/apple/DingoIPC.h"),
            {"apple", "engine", "unsigned", "ios"},
        )
        self.assertEqual(
            self.changes.affected("platform/apple/Tunnel/DingoTunnelEngine.m"),
            {"engine", "ios"},
        )
        self.assertEqual(
            self.changes.affected("platform/macos/DingoHost.m"),
            {"apple", "engine", "unsigned"},
        )
        self.assertEqual(
            self.changes.affected("platform/macos/TunnelExtension/DingoPacketTunnelProvider.m"),
            {"engine"},
        )
        self.assertEqual(self.changes.affected("scripts/test-macos.sh"), {"engine"})
        self.assertEqual(self.changes.affected("scripts/test-ios-provider.sh"), {"engine", "ios"})
        self.assertEqual(self.changes.affected("crates/dingo-provider-policy-test-lib/src/lib.rs"), {"engine", "ios"})
        self.assertEqual(
            self.changes.affected("platform/ios/TunnelExtension/Tests/DingoIOSProviderTests.m"),
            {"ios"},
        )
        self.assertEqual(self.changes.affected(".github/workflows/apple.yml"), {"apple", "engine", "unsigned"})

    def test_engine_routing(self):
        self.assertEqual(self.changes.affected("engine/pin.env"), {"engine", "win_service", "ios", "android"})
        self.assertEqual(
            self.changes.affected("scripts/check-engine-pins.py"),
            {"engine", "win_service", "ios", "android"},
        )
        self.assertEqual(
            self.changes.affected("engine/meow-config/src/resource_source.rs"),
            {"engine", "win_service", "ios", "android"},
        )
        self.assertEqual(
            self.changes.affected("engine/patches/0001-reconcile-health-checks.patch"),
            {"engine", "ios"},
        )
        self.assertEqual(self.changes.affected("engine/diagnostics.rs"), {"engine", "ios"})
        self.assertEqual(
            self.changes.affected("engine/probe.rs"), {"engine", "win_service", "ios", "android"}
        )
        self.assertEqual(self.changes.affected("engine/smoke/run.sh"), {"engine"})
        self.assertEqual(self.changes.affected("scripts/build-engine.sh"), {"engine"})

    def test_shared_rust_edge_cases(self):
        self.assertEqual(
            self.changes.affected("crates/dingo-core/tests/fixtures/host_protocol_contract.json"),
            {"client", "ios", "android"},
        )
        # Shared toolchain, lockfiles and manifests cover desktop, iOS, and Android.
        for path in (
            ".github/actions/setup-nsh/action.yml",
            "nsh.lock",
            "ext/dingo-native/Cargo.toml",
            "ext/dingo-native/Cargo.lock",
            "crates/Cargo.toml",
            "crates/Cargo.lock",
            "crates/dingo-core/Cargo.toml",
            "crates/dingo-core/Cargo.lock",
        ):
            with self.subTest(path=path):
                self.assertEqual(
                    self.changes.affected(path),
                    {"client", "apple", "unsigned", "win_gui", "ios", "android"},
                )

        # Shared Rust source files include iOS and Android.
        self.assertEqual(
            self.changes.affected("crates/dingo-core/src/service.rs"),
            {"client", "win_gui", "unsigned", "ios", "android"},
        )
        self.assertEqual(
            self.changes.affected("crates/dingo-core/src/host.rs"),
            {"client", "apple", "win_gui", "unsigned", "ios", "android"},
        )
        self.assertEqual(
            self.changes.affected("ext/dingo-native/src/lib.rs"),
            {"client", "apple", "win_gui", "unsigned", "ios", "android"},
        )
        self.assertEqual(
            self.changes.affected("ext/dingo-native/src/api.rs"),
            {"client", "win_gui", "unsigned", "ios", "android"},
        )

        # Platform-specific Rust modules stay selective.
        self.assertEqual(
            self.changes.affected("ext/dingo-native/src/windows_update.rs"),
            {"client", "win_gui", "win_service"},
        )
        self.assertEqual(
            self.changes.affected("crates/dingo-core/src/windows_dpapi.rs"),
            {"client", "win_gui"},
        )
        self.assertEqual(
            self.changes.affected("crates/dingo-core/src/ios_keychain.rs"),
            {"client", "ios"},
        )
        self.assertEqual(
            self.changes.affected("crates/dingo-core/src/android_keystore.rs"),
            {"client", "android"},
        )
        self.assertEqual(
            self.changes.affected("crates/dingo-core/src/macos_keychain.rs"),
            {"client", "apple", "unsigned"},
        )
        self.assertEqual(self.changes.affected("ext/dingo-native/tests/smoke.rs"), {"client"})
        self.assertEqual(self.changes.affected("crates/dingo-core/tests/unit.rs"), {"client"})

    def test_server_and_windows_paths_do_not_trigger_ios(self):
        self.assertEqual(self.changes.affected("server/src/api.rs"), {"server"})
        self.assertEqual(self.changes.affected("server/build.rs"), {"server"})
        self.assertEqual(self.changes.affected("admin-ui/package.json"), {"server"})
        self.assertEqual(self.changes.affected("admin-ui/pnpm-lock.yaml"), {"server"})
        self.assertEqual(self.changes.affected("admin-ui/src/main.tsx"), {"server"})
        self.assertEqual(self.changes.affected("admin/editor.js"), {"server"})
        self.assertEqual(self.changes.affected("platform/windows/src/main.rs"), {"win_service"})
        self.assertEqual(self.changes.affected("platform/windows/installer/dingo.iss"), {"installer"})
        self.assertEqual(self.changes.affected("scripts/release-config.py"), {"unsigned", "win_gui", "android"})

    def test_events_desktop_tags_and_warm_cache_ios(self):
        # Release tags run all desktop jobs plus Android, and NEVER run iOS.
        tag_selected = self.changes.select("push", "tag", "", "all")
        self.assertEqual(tag_selected, self.changes.RELEASE)
        self.assertEqual(tag_selected, self.changes.DESKTOP | {"android"})
        self.assertIn("android", tag_selected)
        self.assertNotIn("ios", tag_selected)

        # Manual Warm Cache ios/android warm ONLY their target.
        self.assertEqual(self.changes.select("workflow_dispatch", "branch", "", "ios"), {"ios"})
        self.assertEqual(self.changes.select("workflow_dispatch", "branch", "", "android"), {"android"})
        # Manual Warm Cache all includes iOS + Android + desktop build caches.
        all_warmup = self.changes.select("workflow_dispatch", "branch", "", "all")
        self.assertIn("ios", all_warmup)
        self.assertIn("android", all_warmup)
        self.assertNotIn("ios", self.changes.select("workflow_dispatch", "branch", "", "macos"))
        self.assertNotIn("android", self.changes.select("workflow_dispatch", "branch", "", "macos"))
        self.assertNotIn("ios", self.changes.select("workflow_dispatch", "branch", "", "linux-client"))
        self.assertNotIn("android", self.changes.select("workflow_dispatch", "branch", "", "linux-client"))

        # Zero-base push (e.g. initial branch push) falls back to ALL including iOS and Android.
        self.assertEqual(self.changes.select("push", "branch", "0" * 40, "all"), self.changes.ALL)

    def test_workflow_scope_isolates_ios_job_edits(self):
        before = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        after = before.replace(
            "    uses: ./.github/workflows/ios.yml",
            "    # comment\n    uses: ./.github/workflows/ios.yml",
        )
        self.assertEqual(self.changes.workflow_scope(before, after), {"ios"})

    def test_workflow_scope_isolates_android_job_edits(self):
        before = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        after = before.replace(
            "    uses: ./.github/workflows/android.yml",
            "    # comment\n    uses: ./.github/workflows/android.yml",
        )
        self.assertEqual(self.changes.workflow_scope(before, after), {"android"})

    def test_workflow_scope_isolates_admin_job_edits(self):
        before = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        after = before.replace(
            "          pnpm install --frozen-lockfile",
            "          # comment\n          pnpm install --frozen-lockfile",
        )
        self.assertEqual(self.changes.workflow_scope(before, after), {"server", "client", "unsigned"})

    def test_ios_runner_fallback_and_trust_boundaries(self):
        base_trusted = {
            "GITHUB_REPOSITORY": "xvvnet/dingo",
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_REF_TYPE": "branch",
        }
        # Default fallback to GitHub macos-26.
        self.assertEqual(self.changes.runners(base_trusted)["ios_runner"], "macos-26")

        # Fallback to DINGO_CI_MACOS when DINGO_CI_IOS is unset/empty.
        env = {**base_trusted, "DINGO_CI_MACOS": "avrea", "DINGO_CI_IOS": ""}
        res = self.changes.runners(env)
        self.assertEqual(res["mac_runner"], "avrea-macos-26-8-vcpu")
        self.assertEqual(res["ios_runner"], "avrea-macos-26-8-vcpu")

        # Explicit DINGO_CI_IOS overrides DINGO_CI_MACOS.
        env = {**base_trusted, "DINGO_CI_MACOS": "avrea", "DINGO_CI_IOS": "blacksmith"}
        res = self.changes.runners(env)
        self.assertEqual(res["mac_runner"], "avrea-macos-26-8-vcpu")
        self.assertEqual(res["ios_runner"], "blacksmith-6vcpu-macos-26")

        # Explicit DINGO_CI_IOS=github overrides DINGO_CI_MACOS back to GitHub macos-26.
        env = {**base_trusted, "DINGO_CI_MACOS": "avrea", "DINGO_CI_IOS": "github"}
        res = self.changes.runners(env)
        self.assertEqual(res["mac_runner"], "avrea-macos-26-8-vcpu")
        self.assertEqual(res["ios_runner"], "macos-26")

        # workflow_dispatch on main in xvvnet/dingo is trusted.
        dispatch_main = {
            **base_trusted,
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "DINGO_CI_IOS": "avrea",
        }
        self.assertEqual(self.changes.runners(dispatch_main)["ios_runner"], "avrea-macos-26-8-vcpu")

        # Untrusted contexts MUST always use GitHub macos-26 regardless of vars.
        untrusted_cases = [
            {**base_trusted, "GITHUB_EVENT_NAME": "pull_request", "DINGO_CI_IOS": "avrea", "DINGO_CI_MACOS": "blacksmith"},
            {**base_trusted, "GITHUB_REPOSITORY": "fork-user/dingo", "DINGO_CI_IOS": "avrea"},
            {**base_trusted, "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/ios-testflight", "DINGO_CI_IOS": "avrea"},
            {**base_trusted, "DINGO_CI_IOS": "custom-self-hosted-injection", "DINGO_CI_MACOS": "avrea"},
        ]
        for env_case in untrusted_cases:
            with self.subTest(env=env_case):
                self.assertEqual(self.changes.runners(env_case)["ios_runner"], "macos-26")

    def test_android_runner_fallback_and_trust_boundaries(self):
        base_trusted = {
            "GITHUB_REPOSITORY": "xvvnet/dingo",
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_REF_TYPE": "branch",
        }
        self.assertEqual(self.changes.runners(base_trusted)["android_runner"], "ubuntu-24.04")

        # Fallback to DINGO_CI_LINUX when DINGO_CI_ANDROID is unset/empty.
        env = {**base_trusted, "DINGO_CI_LINUX": "blacksmith", "DINGO_CI_ANDROID": ""}
        res = self.changes.runners(env)
        self.assertEqual(res["client_runner"], "blacksmith-4vcpu-ubuntu-2404")
        self.assertEqual(res["android_runner"], "blacksmith-4vcpu-ubuntu-2404")

        # Explicit DINGO_CI_ANDROID=github overrides DINGO_CI_LINUX back to ubuntu-24.04.
        env = {**base_trusted, "DINGO_CI_LINUX": "blacksmith", "DINGO_CI_ANDROID": "github"}
        res = self.changes.runners(env)
        self.assertEqual(res["client_runner"], "blacksmith-4vcpu-ubuntu-2404")
        self.assertEqual(res["android_runner"], "ubuntu-24.04")

        # Release tag in xvvnet/dingo is trusted.
        tag_env = {
            "GITHUB_REPOSITORY": "xvvnet/dingo",
            "GITHUB_EVENT_NAME": "push",
            "GITHUB_REF": "refs/tags/v1.6.5",
            "GITHUB_REF_TYPE": "tag",
            "DINGO_CI_ANDROID": "blacksmith",
        }
        self.assertEqual(self.changes.runners(tag_env)["android_runner"], "blacksmith-4vcpu-ubuntu-2404")

        # Untrusted contexts MUST always use ubuntu-24.04.
        untrusted_cases = [
            {**base_trusted, "GITHUB_EVENT_NAME": "pull_request", "DINGO_CI_ANDROID": "blacksmith"},
            {**base_trusted, "GITHUB_REPOSITORY": "fork-user/dingo", "DINGO_CI_ANDROID": "blacksmith"},
            {**base_trusted, "DINGO_CI_ANDROID": "custom-self-hosted-injection"},
        ]
        for env_case in untrusted_cases:
            with self.subTest(env=env_case):
                self.assertEqual(self.changes.runners(env_case)["android_runner"], "ubuntu-24.04")


if __name__ == "__main__":
    unittest.main()
