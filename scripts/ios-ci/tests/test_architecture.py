"""Unit tests for iOS/NSH architecture guards, locked versions, and build cache order."""

import importlib.util
import json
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


class ArchitectureGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_mod("verify_architecture", "verify-architecture.py")
        cls.config = load_mod("ios_config", "ios_config.py")
        cls.project = json.loads((REPO_ROOT / "nsh.json").read_text(encoding="utf-8"))
        cls.nsh_version = cls.project["nsh"].removeprefix("=")

    def _copy_repo(self, tmp):
        root = Path(tmp) / "repo"
        root.mkdir()
        files = (
            "nsh.json",
            "nsh.lock",
            "Mobile.tsx",
            "engine/pin.env",
            "engine/THIRD_PARTY_LICENSES.md",
            "scripts/build-ios.sh",
            "scripts/notices.py",
            "ext/dingo-native/Cargo.toml",
            "crates/dingo-tunnel-control/include/dingo_tunnel_control.h",
            "platform/ios/project.yml",
        )
        for rel in files:
            dst = root / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(REPO_ROOT / rel, dst)
        dirs = (
            "src",
            "engine/patches",
            "platform/ios/App",
            "platform/ios/SmokeTests",
            "platform/ios/TunnelExtension",
            "platform/ios/Config",
            "platform/ios/Shared",
            "platform/ios/Privacy",
            "platform/ios/Dingo.xcodeproj",
            "platform/ios/DingoIOSRuntime",
        )
        for rel in dirs:
            shutil.copytree(REPO_ROOT / rel, root / rel, ignore=shutil.ignore_patterns("target"))
        return root

    def _write_app_manifest(self, nsh_dir, root, *, build=42):
        manifest = self.config.build_app_manifest(
            root, root / "platform/ios/Config/App-Info.plist", build=build
        )
        nsh_dir.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO_ROOT / "platform/ios/Tests/capabilities.json", nsh_dir / "capabilities.json")
        (nsh_dir / "bundle.nshc").write_bytes(b"NSHC mobile bytecode")
        (nsh_dir / "app.json").write_text(json.dumps(manifest), encoding="utf-8")
        return manifest

    def test_repository_architecture_passes(self):
        summary = self.mod.verify_repository(REPO_ROOT)
        self.assertEqual(summary["app_id"], "net.xvv.dingo.ios")
        self.assertEqual(summary["ext_id"], "net.xvv.dingo.ios.tunnel")
        self.assertEqual(summary["product_version"], self.project["version"])
        self.assertEqual(summary["build"], self.project["build"])
        self.assertEqual(summary["nsh_version"], self.nsh_version)

    def test_mobile_boundary_rejects_desktop_and_updater_modules(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src/mobile").mkdir(parents=True)
            (root / "src/desktop.tsx").write_text("export const desktop = 1;\n", encoding="utf-8")
            (root / "src/flow").mkdir()
            (root / "src/ui").mkdir()
            (root / "src/flow/Flow.tsx").touch()
            (root / "src/ui/theme.ts").touch()
            (root / "src/update.ts").write_text("export const update = 1;\n", encoding="utf-8")
            (root / "src/mobile/App.tsx").write_text(
                'import { nshDesktop } from "nsh/desktop";\n'
                'import { check } from "nsh/updater";\n'
                'import { desktop } from "../desktop";\n'
                'import "../flow/Flow";\n'
                'import "../ui/theme";\n'
                'import { update } from "../update";\n'
                "// import from nsh/updater in a comment is ignored\n",
                encoding="utf-8",
            )
            (root / "Mobile.tsx").write_text(
                'import { app } from "./src/mobile/App";\n', encoding="utf-8"
            )
            errors = self.mod.mobile_boundary_violations(root)
            text = "\n".join(errors)
            self.assertIn("nsh/desktop", text)
            self.assertIn("nsh/updater", text)
            self.assertIn("src/desktop.tsx", text)
            self.assertIn("src/flow/Flow.tsx", text)
            self.assertIn("src/ui/theme.ts", text)
            self.assertIn("src/update.ts", text)

    def test_host_uses_nsh_app_view_and_registers_native_component(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_repo(tmp)
            self.assertEqual(self.mod.host_ui_violations(root), [])

            root_vc = root / "platform/ios/App/RootViewController.swift"
            original = root_vc.read_text(encoding="utf-8")
            root_vc.write_text(original.replace("NshAppView", "LegacyView"), encoding="utf-8")
            errors = "\n".join(self.mod.host_ui_violations(root))
            self.assertIn("NshAppView", errors)

            for replacement in ("", "try nshApp.grantCapabilities(nil)", "try? nshApp.grantCapabilities(grant)"):
                with self.subTest(replacement=replacement):
                    root_vc.write_text(original.replace("try nshApp.grantCapabilities(grant)", replacement))
                    self.assertIn("grant capabilities before loadBundle", "\n".join(self.mod.host_ui_violations(root)))

            root_vc.write_text(original, encoding="utf-8")
            scan_dialog = root / "src/mobile/ScanDialog.tsx"
            scan_original = scan_dialog.read_text(encoding="utf-8")
            scan_dialog.write_text(scan_original.replace("nativeComponent", "legacyComponent"), encoding="utf-8")
            errors = "\n".join(self.mod.host_ui_violations(root))
            self.assertIn("nativeComponent", errors)

            scan_dialog.write_text(scan_original, encoding="utf-8")
            scanner = root / "platform/ios/App/DingoQRScannerComponent.swift"
            scanner.write_text(
                scanner.read_text(encoding="utf-8").replace(", NshComponent", ""),
                encoding="utf-8",
            )
            errors = "\n".join(self.mod.host_ui_violations(root))
            self.assertIn("NshComponent", errors)

    def test_locked_nsh_versions_must_agree_across_manifest_cargo_toml_and_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_repo(tmp)
            self.assertEqual(self.mod.nsh_version_lock_violations(root), [])

            nsh_json = root / "nsh.json"
            data = json.loads(nsh_json.read_text(encoding="utf-8"))
            data["nsh"] = "=99.99.99"
            nsh_json.write_text(json.dumps(data), encoding="utf-8")
            errors = "\n".join(self.mod.nsh_version_lock_violations(root))
            self.assertIn("nsh-core dependency", errors)
            self.assertIn("Cargo.lock nsh-core", errors)

        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_repo(tmp)
            lock = root / "nsh.lock"
            data = json.loads(lock.read_text(encoding="utf-8"))
            data["packages"][0]["version"] = "9.9.9"
            lock.write_text(json.dumps(data), encoding="utf-8")
            errors = "\n".join(self.mod.nsh_version_lock_violations(root))
            self.assertIn("nsh.lock pins dingo-native 9.9.9", errors)

    def test_provider_requires_the_shared_policy_abi(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_repo(tmp)
            header = root / "crates/dingo-tunnel-control/include/dingo_tunnel_control.h"
            symbol = "dingo_provider_policy_plan_reload_config"
            header.write_text(header.read_text(encoding="utf-8").replace(symbol, "obsolete"), encoding="utf-8")
            self.assertIn(symbol, "\n".join(self.mod.packet_tunnel_violations(root)))

    def test_host_bridge_and_packet_tunnel_required_exports_and_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_repo(tmp)
            self.assertEqual(self.mod.host_bridge_violations(root), [])
            self.assertEqual(self.mod.packet_tunnel_violations(root), [])

            bridge_m = root / "platform/ios/App/DingoHostBridge.m"
            bridge_m.write_text(
                bridge_m.read_text(encoding="utf-8").replace(
                    "char *dingo_host_request(const char *json)", "char *legacy_host_request(const char *json)"
                ),
                encoding="utf-8",
            )
            errors = "\n".join(self.mod.host_bridge_violations(root))
            self.assertIn("dingo_host_request", errors)

            bridge_m.write_text(
                (REPO_ROOT / "platform/ios/App/DingoHostBridge.m").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            shared_m = root / "platform/ios/Shared/DingoSharedKeychain.m"
            shared_m.write_text(
                shared_m.read_text(encoding="utf-8").replace("dingo_keychain_get(", "legacy_keychain_get("),
                encoding="utf-8",
            )
            errors = "\n".join(self.mod.host_bridge_violations(root))
            self.assertIn("dingo_keychain_get", errors)

            provider_m = root / "platform/ios/TunnelExtension/DingoPacketTunnelProvider.m"
            provider_text = provider_m.read_text(encoding="utf-8")
            provider_m.write_text(
                provider_text.replace("startTunnelWithOptions", "legacyStartTunnel"),
                encoding="utf-8",
            )
            errors = "\n".join(self.mod.packet_tunnel_violations(root))
            self.assertIn("startTunnelWithOptions:completionHandler:", errors)

            provider_m.write_text(provider_text, encoding="utf-8")
            info_path = root / "platform/ios/Config/TunnelExtension-Info.plist"
            info = plistlib.loads(info_path.read_bytes())
            info["NSExtension"].pop("NSExtensionPrincipalClass")
            info_path.write_bytes(plistlib.dumps(info))
            errors = "\n".join(self.mod.packet_tunnel_violations(root))
            self.assertIn("NSExtensionPrincipalClass", errors)

            info = plistlib.loads((REPO_ROOT / "platform/ios/Config/TunnelExtension-Info.plist").read_bytes())
            info_path.write_bytes(plistlib.dumps(info))
            tunnel_ent = root / "platform/ios/Config/DingoTunnel.entitlements"
            ent = plistlib.loads(tunnel_ent.read_bytes())
            ent["com.apple.developer.networking.networkextension"] = []
            tunnel_ent.write_bytes(plistlib.dumps(ent))
            errors = "\n".join(self.mod.packet_tunnel_violations(root))
            self.assertIn("packet-tunnel-provider", errors)

            tunnel_ent.write_bytes((REPO_ROOT / "platform/ios/Config/DingoTunnel.entitlements").read_bytes())
            tunnel_xcconfig = root / "platform/ios/Config/TunnelExtension.xcconfig"
            tunnel_xcconfig.write_text(
                tunnel_xcconfig.read_text(encoding="utf-8").replace(
                    "APPLICATION_EXTENSION_API_ONLY = YES", "APPLICATION_EXTENSION_API_ONLY = NO"
                ),
                encoding="utf-8",
            )
            errors = "\n".join(self.mod.packet_tunnel_violations(root))
            self.assertIn("APPLICATION_EXTENSION_API_ONLY", errors)

    def test_generated_app_manifest_matches_locked_nsh_version_and_bundle_rules(self):
        manifest = self.config.build_app_manifest(
            REPO_ROOT, REPO_ROOT / "platform/ios/Config/App-Info.plist", build=7
        )
        self.assertEqual(
            manifest,
            {
                "id": "net.xvv.dingo.ios",
                "name": "Dingo",
                "schemes": ["dingo"],
                "version": self.project["version"],
                "build": 7,
                "nsh": self.nsh_version,
            },
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_repo(tmp)
            nsh_dir = root / "target/ios/nsh"
            self._write_app_manifest(nsh_dir, root, build=42)
            summary = self.mod.verify_nsh_bundle(
                nsh_dir, root, expected_product_version=self.project["version"], expected_build=42
            )
            self.assertEqual(summary["nsh_version"], self.nsh_version)

            capabilities = nsh_dir / "capabilities.json"
            approved = json.loads(capabilities.read_text())
            capabilities.unlink()
            with self.assertRaisesRegex(ValueError, "Missing capabilities.json"):
                self.mod.verify_nsh_bundle(nsh_dir, root, expected_build=42)
            capabilities.write_text(json.dumps({**approved, "clipboard": True}))
            with self.assertRaisesRegex(ValueError, "capabilities.clipboard"):
                self.mod.verify_nsh_bundle(nsh_dir, root, expected_build=42)
            self._write_app_manifest(nsh_dir, root, build=42)

            for key, bad_value, expected in (
                ("nsh", "0.9.0", "nsh version"),
                ("version", "9.9.9", "version"),
                ("build", 41, "build"),
            ):
                with self.subTest(key=key):
                    manifest = json.loads((nsh_dir / "app.json").read_text(encoding="utf-8"))
                    manifest[key] = bad_value
                    (nsh_dir / "app.json").write_text(json.dumps(manifest), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, expected):
                        self.mod.verify_nsh_bundle(
                            nsh_dir, root, expected_product_version=self.project["version"], expected_build=42
                        )
                    self._write_app_manifest(nsh_dir, root, build=42)

            for key in ("version", "build", "nsh"):
                manifest = json.loads((nsh_dir / "app.json").read_text(encoding="utf-8"))
                manifest.pop(key)
                (nsh_dir / "app.json").write_text(json.dumps(manifest), encoding="utf-8")
                with self.subTest(missing=key):
                    with self.assertRaisesRegex(ValueError, key):
                        self.mod.verify_nsh_bundle(
                            nsh_dir, root, expected_product_version=self.project["version"], expected_build=42
                        )
                self._write_app_manifest(nsh_dir, root, build=42)

            (nsh_dir / "bundle.nshc").write_bytes(b"NSHC nsh/desktop nsh/updater")
            with self.assertRaisesRegex(ValueError, "desktop/updater"):
                self.mod.verify_nsh_bundle(
                    nsh_dir, root, expected_product_version=self.project["version"], expected_build=42
                )
            (nsh_dir / "bundle.nshc").write_bytes(b"NSHC mobile")
            (nsh_dir / "assets").mkdir()
            (nsh_dir / "assets/nsh-updater.json").write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "updater manifest"):
                self.mod.verify_nsh_bundle(
                    nsh_dir, root, expected_product_version=self.project["version"], expected_build=42
                )

        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_repo(tmp)
            nsh_json = root / "nsh.json"
            data = json.loads(nsh_json.read_text(encoding="utf-8"))
            data["nsh"] = "=0.11.0"
            nsh_json.write_text(json.dumps(data), encoding="utf-8")
            self.assertEqual(self.config.pinned_nsh_version(root), "0.11.0")
            with self.assertRaisesRegex(ValueError, "does not match nsh.json"):
                self.config.build_app_manifest(
                    root, root / "platform/ios/Config/App-Info.plist",
                    build=1, product_version_override="9.9.9",
                )

    def test_engine_and_runtime_cache_artifacts_are_verified(self):
        pins = self.config.pinned_engine_config(REPO_ROOT)
        good_notices = (
            "meow-ios\n"
            "boring-sys\n"
            f"meow-tunnel {pins['MEOW_RS_VERSION']}  |  MIT  |  "
            f"git+{pins['MEOW_RS_REPO']}?rev={pins['MEOW_RS_COMMIT']}#{pins['MEOW_RS_COMMIT']}\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            engine = Path(tmp) / "engine"
            engine.mkdir()
            (engine / "libmeow_core.a").write_bytes(b"!<arch>\\nengine")
            (engine / "meow_core.h").write_text(
                "meow_core_init(); meow_engine_start(); meow_engine_stop(); meow_tun_start();\\n",
                encoding="utf-8",
            )
            (engine / "link-flags.txt").write_text("-framework Foundation -lz\\n", encoding="utf-8")
            (engine / "notices.txt").write_text(good_notices, encoding="utf-8")
            self.assertEqual(self.mod.verify_engine_artifacts(engine, "iphoneos", REPO_ROOT)["sdk"], "iphoneos")

            (engine / "notices.txt").write_text("", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "notices.txt"):
                self.mod.verify_engine_artifacts(engine, "iphoneos", REPO_ROOT)

            (engine / "notices.txt").write_text(
                "meow-ios\nboring-sys\n"
                "meow-tunnel 0.29.0  |  MIT  |  "
                "git+https://github.com/meow-rs/meow-rs?tag=v0.29.0#de176935fedf00c98c6580109cd0034bf67801a8\n",
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "pinned meow-rs"):
                self.mod.verify_engine_artifacts(engine, "iphoneos", REPO_ROOT)

            (engine / "notices.txt").write_text(good_notices, encoding="utf-8")
            (engine / "meow_core.h").write_text("// missing symbols\\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "meow_engine_start"):
                self.mod.verify_engine_artifacts(engine, "iphoneos", REPO_ROOT)

    def test_engine_pin_consistency_rejects_mismatched_patch_commit(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_repo(tmp)
            self.assertEqual(self.mod.engine_pin_violations(root), [])
            pin_path = root / "engine/pin.env"
            pin_path.write_text(
                pin_path.read_text(encoding="utf-8").replace(
                    "1409ded27b5c4c61ef68e96b4387102c9fc995d8",
                    "0000000000000000000000000000000000000000",
                ),
                encoding="utf-8",
            )
            errors = "\n".join(self.mod.engine_pin_violations(root))
            self.assertIn("do not match engine/pin.env", errors)
            self.assertIn("Cargo.lock meow-rs sources", errors)

            runtime = Path(tmp) / "libdingo_ios_runtime.a"
            control = Path(tmp) / "libdingo_tunnel_control.a"
            runtime.write_bytes(b"!<arch>\\nclean runtime")
            control.write_bytes(b"!<arch>\\ncontrol symbols")
            self.mod.verify_runtime_artifacts(runtime, control, REPO_ROOT)

            runtime.write_bytes(b"!<arch>\\nNSUserDefaults leak")
            with self.assertRaisesRegex(ValueError, "NSUserDefaults"):
                self.mod.verify_runtime_artifacts(runtime, control, REPO_ROOT)

            with self.assertRaisesRegex(ValueError, "control staticlib"):
                self.mod.verify_runtime_artifacts(runtime, Path(tmp) / "missing.a", REPO_ROOT)

    def test_build_script_verifies_caches_before_building_and_generates_manifest(self):
        self.assertEqual(self.mod.build_script_violations(REPO_ROOT), [])
        script_text = (REPO_ROOT / "scripts/build-ios.sh").read_text(encoding="utf-8")
        positions = {
            "static": script_text.index('verify-architecture.py" --repo-root "$REPO_ROOT"'),
            "preflight": script_text.index("# Cache-restore preflight"),
            "engine_cache": script_text.index('--engine-dir "$ENGINE_OUT_DIR"'),
            "nsh_cache": script_text.index('--nsh-dir "$NSH_OUT_DIR"'),
            "rust_cache": script_text.index('--runtime-lib "$RUNTIME_OUT_DIR/libdingo_ios_runtime.a"'),
            "step1": script_text.index("# Step 1: Ensure Xcode project exists"),
            "nsh_build": script_text.index("nsh build Mobile.tsx"),
            "xcode": script_text.index('xcodebuild "${XCODE_ARGS[@]}"'),
            "write_manifest": script_text.index("--write-app-json"),
            "verify_bundle": script_text.index("verify-bundle.py"),
        }
        for key in ("engine_cache", "nsh_cache", "rust_cache"):
            self.assertLess(positions["static"], positions[key])
            self.assertLess(positions[key], positions["step1"])
            self.assertLess(positions[key], positions["nsh_build"])
            self.assertLess(positions[key], positions["xcode"])
        self.assertLess(positions["write_manifest"], positions["xcode"])
        self.assertLess(positions["verify_bundle"], script_text.index('echo "==> Done: $APP_BUNDLE"'))

        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_repo(tmp)
            script = root / "scripts/build-ios.sh"
            original = script.read_text(encoding="utf-8")
            start = original.index("# Cache-restore preflight")
            end = original.index("# Step 1: Ensure Xcode project exists")
            block = original[start:end]
            moved = original[:start] + original[end:]
            marker = "# Step 3: Build iOS Rust staticlibs (App Runtime + Tunnel Control)."
            moved = moved.replace(marker, block + marker, 1)
            script.write_text(moved, encoding="utf-8")
            errors = "\n".join(self.mod.build_script_violations(root))
            self.assertIn("cache-restore preflight", errors)
            self.assertIn("before building or invoking Xcode", errors)

            script.write_text(original.replace("--write-app-json", "--noop"), encoding="utf-8")
            errors = "\n".join(self.mod.build_script_violations(root))
            self.assertIn("--write-app-json", errors)

    def test_workflows_run_architecture_checks_after_cache_restore_and_before_build(self):
        for rel in (".github/workflows/ios.yml", ".github/workflows/testflight.yml"):
            with self.subTest(workflow=rel):
                text = (REPO_ROOT / rel).read_text(encoding="utf-8")
                self.assertIn("Verify iOS/NSH architecture boundaries", text)
                self.assertIn("python3 scripts/ios-ci/verify-architecture.py", text)
                self.assertIn("Verify cached iOS engine artifacts", text)
                self.assertIn("--engine-dir target/ios/engine/iphoneos", text)
                arch_pos = text.index("Verify iOS/NSH architecture boundaries")
                cache_pos = text.index("- id: cache")
                cached_verify_pos = text.index("Verify cached iOS engine artifacts")
                self.assertLess(arch_pos, cache_pos)
                self.assertLess(cache_pos, cached_verify_pos)
        ios = (REPO_ROOT / ".github/workflows/ios.yml").read_text(encoding="utf-8")
        self.assertLess(ios.index("Test iOS CI tooling"), ios.index("Build static iOS engine (iphoneos)"))

    def test_workflows_and_macos_tests_run_shared_ios_provider_suite_before_packaging(self):
        expected_cmd = "./scripts/test-ios-provider.sh --require-ios-sdks target/ios/engine/iphoneos"
        workflow_packaging_markers = (
            (".github/workflows/ios.yml", "./scripts/build-ios.sh build"),
            (".github/workflows/testflight.yml", "./scripts/ios-ci/sign-and-upload.sh"),
        )
        for rel, packaging_marker in workflow_packaging_markers:
            with self.subTest(workflow=rel):
                text = (REPO_ROOT / rel).read_text(encoding="utf-8")
                self.assertIn(expected_cmd, text)
                engine_build_pos = text.index("Build static iOS engine (iphoneos)")
                provider_step_marker = "- name: Verify iOS tunnel provider tests and dual-SDK compile"
                provider_pos = text.index(provider_step_marker)
                packaging_pos = text.index(packaging_marker)
                self.assertLess(engine_build_pos, provider_pos)
                self.assertLess(provider_pos, packaging_pos)
                # Step must be unconditional so both cache hits and cold engine builds run it.
                step_tail = text[provider_pos:]
                next_step = step_tail.find("\n      - ", 1)
                step_block = step_tail if next_step == -1 else step_tail[:next_step]
                self.assertNotIn("\n        if:", step_block)
                self.assertIn(expected_cmd, step_block)

        macos_script = (REPO_ROOT / "scripts/test-macos.sh").read_text(encoding="utf-8")
        self.assertIn('"$REPO_ROOT/scripts/test-ios-provider.sh" "$HEADER_DIR"', macos_script)

    def test_smoke_target_stays_test_only_and_excluded_from_production_scheme(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self._copy_repo(tmp)
            self.assertEqual(self.mod.project_config_violations(root), [])

            app_scheme = root / "platform/ios/Dingo.xcodeproj/xcshareddata/xcschemes/Dingo.xcscheme"
            original = app_scheme.read_text(encoding="utf-8")
            app_scheme.write_text(original + "\n<!-- DingoSmokeTests -->\n", encoding="utf-8")
            errors = "\n".join(self.mod.project_config_violations(root))
            self.assertIn("Dingo.xcscheme must remain production-only", errors)

            app_scheme.write_text(original, encoding="utf-8")
            smoke_scheme = root / "platform/ios/Dingo.xcodeproj/xcshareddata/xcschemes/DingoSmoke.xcscheme"
            smoke_scheme.unlink()
            errors = "\n".join(self.mod.project_config_violations(root))
            self.assertIn("DingoSmoke.xcscheme", errors)

    def test_ios_workflow_runs_isolated_simulator_smoke_after_unsigned_device_build_only(self):
        ios = (REPO_ROOT / ".github/workflows/ios.yml").read_text(encoding="utf-8")
        self.assertIn("\n  simulator-smoke:\n", ios)
        build_part, sim_part = ios.split("\n  simulator-smoke:\n", 1)

        # Unsigned device build stays strictly iphoneos.
        self.assertIn("IOS_SDK: iphoneos", build_part)
        self.assertIn("sdk: iphoneos", build_part)
        self.assertIn("Verify unsigned iOS bundle metadata", build_part)
        self.assertNotIn("sdk: iphonesimulator", build_part)

        # Simulator smoke runs only after unsigned device build & bundle verification succeed.
        self.assertIn("needs: [build]", sim_part)
        self.assertIn("runs-on: ${{ inputs.runner }}", sim_part)
        self.assertIn("IOS_SDK: iphonesimulator", sim_part)
        self.assertIn('IPHONEOS_DEPLOYMENT_TARGET: "17.0"', sim_part)
        self.assertIn('uname -m', sim_part)
        self.assertIn("arm64", sim_part)
        self.assertIn("rustup target add aarch64-apple-ios-sim", sim_part)
        self.assertIn("sdk: iphonesimulator", sim_part)
        self.assertNotIn("sdk: iphoneos", sim_part)
        self.assertIn("--engine-dir target/ios/engine/iphonesimulator", sim_part)
        self.assertIn("./scripts/build-ios-engine.sh --sdk iphonesimulator", sim_part)
        self.assertIn("./scripts/ios-ci/run-simulator-smoke.sh", sim_part)
        self.assertLess(
            sim_part.index("Verify iOS/NSH architecture boundaries"),
            sim_part.index("- id: cache"),
        )
        self.assertLess(
            sim_part.index("- id: cache"),
            sim_part.index("Verify cached iOS simulator engine artifacts"),
        )
        self.assertLess(
            sim_part.index("Build static iOS engine (iphonesimulator)"),
            sim_part.index("Run iOS simulator XCTest smoke suite"),
        )

        # TestFlight workflow must remain completely unaffected and iphoneos-only.
        testflight = (REPO_ROOT / ".github/workflows/testflight.yml").read_text(encoding="utf-8")
        self.assertNotIn("simulator-smoke", testflight)
        self.assertNotIn("run-simulator-smoke.sh", testflight)
        self.assertNotIn("sdk: iphonesimulator", testflight)


if __name__ == "__main__":
    unittest.main()
