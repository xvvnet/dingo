#!/usr/bin/env python3
"""Verify iOS/NSH architecture boundaries, locked versions, host/tunnel contracts, and build order."""

import argparse
import json
import plistlib
from pathlib import Path
import re
import sys

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 and earlier
    import json

    class _TomlCompat:
        TOMLDecodeError = ValueError

        @staticmethod
        def loads(text):
            root = {}
            current = root

            def split_header(header):
                return [
                    part.strip().strip("'\"")
                    for part in re.findall(r"(?:'[^']*'|\"[^\"]*\"|[^.]+)", header)
                ]

            def parse_value(value):
                value = value.strip()
                if value.startswith("{") and value.endswith("}"):
                    entries = {}
                    for item in value[1:-1].split(","):
                        if "=" not in item:
                            continue
                        key, item_value = item.split("=", 1)
                        entries[key.strip()] = parse_value(item_value)
                    return entries
                if value.startswith("[") and value.endswith("]"):
                    return [parse_value(item) for item in value[1:-1].split(",") if item.strip()]
                if value in ("true", "false"):
                    return value == "true"
                if value[:1] in ("'", '"') and value[-1:] == value[:1]:
                    if value.startswith('"'):
                        return json.loads(value)
                    return value[1:-1]
                try:
                    return int(value)
                except ValueError:
                    return value

            for raw_line in text.splitlines():
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("[[") and line.endswith("]]"):
                    path = split_header(line[2:-2])
                    target = root
                    for part in path[:-1]:
                        target = target.setdefault(part, {})
                    array = target.setdefault(path[-1], [])
                    if not isinstance(array, list):
                        raise ValueError(f"TOML table conflict: {line}")
                    current = {}
                    array.append(current)
                    continue
                if line.startswith("[") and line.endswith("]"):
                    path = split_header(line[1:-1])
                    current = root
                    for part in path:
                        current = current.setdefault(part, {})
                    continue
                if "=" not in line:
                    # Cargo manifests and locks commonly continue arrays on
                    # following lines. The checks below only need scalar
                    # package/dependency entries, so continuation values can
                    # be ignored on Python versions without tomllib.
                    continue
                key, value = line.split("=", 1)
                current[key.strip()] = parse_value(value)
            return root

    tomllib = _TomlCompat()

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ios_config import (
    build_app_manifest,
    pinned_engine_config,
    pinned_nsh_version,
    product_build,
    product_version,
    verify_ios_capabilities,
)


EXPECTED_APP_ID = "net.xvv.dingo.ios"
EXPECTED_EXT_ID = "net.xvv.dingo.ios.tunnel"
EXPECTED_APP_GROUP = "group.net.xvv.dingo.ios"
EXPECTED_KEYCHAIN_GROUP = "$(AppIdentifierPrefix)net.xvv.dingo.ios.shared"
EXPECTED_URL_SCHEME = "dingo"
EXPECTED_EXT_POINT = "com.apple.networkextension.packet-tunnel"
EXPECTED_PRINCIPAL = "DingoPacketTunnelProvider"
EXPECTED_NATIVE_COMPONENT = "dingo.qr-scanner"

NSH_RUNTIME_CRATES = (
    "nsh-base",
    "nsh-core",
    "nsh-engine",
    "nsh-platform-ios",
    "nsh-platform-apple",
)

FORBIDDEN_MODULE_PREFIXES = (
    "nsh/desktop",
    "nsh/updater",
    "nsh-updater",
)
FORBIDDEN_RELATIVE_MODULES = {
    "src/desktop.tsx",
    "src/flow/Flow.tsx",
    "src/ui/theme.ts",
    "src/tray.tsx",
    "src/trayMenu.ts",
    "src/update.ts",
    "src/lifecycle.ts",
}
FORBIDDEN_BYTECODE_TOKENS = (
    b"nsh/desktop",
    b"nsh/updater",
    b"nsh-updater",
)
FORBIDDEN_MANIFEST_KEYS = ("updater", "window", "application", "tray")
FORBIDDEN_RUNTIME_TOKENS = (
    b"AppleICUDateFormatStrings",
    b"standardUserDefaults",
    b"NSUserDefaults",
    b"CFPreferences",
)

REQUIRED_ENGINE_HEADER_TOKENS = (
    "meow_core_init",
    "meow_engine_start",
    "meow_tun_start",
    "meow_engine_stop",
)

REQUIRED_HOST_BRIDGE_SYMBOLS = (
    "dingo_nsh_register_ui_sets",
    "dingo_host_request",
)
REQUIRED_SHARED_KEYCHAIN_SYMBOLS = (
    "dingo_keychain_get",
    "dingo_keychain_set",
    "dingo_keychain_delete",
    "dingo_keychain_free",
    "dingo_ios_app_group_dir",
    "dingo_host_free",
)
REQUIRED_TUNNEL_BRIDGE_FUNCTIONS = (
    "dingo_tunnel_control_create",
    "dingo_tunnel_control_prepare_start_config",
    "dingo_tunnel_control_free_start_config",
    "dingo_tunnel_control_apply_resource_source",
    "dingo_tunnel_control_start",
    "dingo_tunnel_control_notify_wake",
    "dingo_tunnel_control_sync_now",
    "dingo_tunnel_control_stop",
    "dingo_tunnel_control_destroy",
    "dingo_tunnel_control_free_string",
    "dingo_provider_policy_create",
    "dingo_provider_policy_destroy",
    "dingo_provider_policy_on_health_probe_result",
    "dingo_provider_policy_plan_reload_config",
)


def _raise(errors):
    raise ValueError("iOS/NSH architecture verification failed:\n  - " + "\n  - ".join(errors))


def _text(path, errors, label=None):
    label = label or str(path)
    if not path.is_file():
        errors.append(f"Missing required file: {label}")
        return None
    return path.read_text(encoding="utf-8")


def _strip_js_comments(source):
    """Remove // and /* */ comments while preserving strings/templates/newlines."""
    out = []
    i = 0
    n = len(source)
    state = "code"
    quote = ""
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if state == "code":
            if ch == "/" and nxt == "/":
                state = "line"
                i += 2
                continue
            if ch == "/" and nxt == "*":
                state = "block"
                i += 2
                continue
            if ch in ("'", '"', "`"):
                state = "string"
                quote = ch
            out.append(ch)
            i += 1
        elif state == "line":
            if ch == "\n":
                state = "code"
                out.append(ch)
            i += 1
        elif state == "block":
            if ch == "*" and nxt == "/":
                state = "code"
                i += 2
                continue
            if ch == "\n":
                out.append(ch)
            i += 1
        else:  # string / template
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == quote:
                state = "code"
            i += 1
    return "".join(out)


_IMPORT_RE = re.compile(
    r"""(?:
        \b(?:import|export)\s+(?:type\s+)?(?:[^'"`;()]*?\s+from\s+)?["']([^"']+)["']
        |
        \b(?:import|require)\s*\(\s*["']([^"']+)["']\s*\)
    )""",
    re.VERBOSE | re.DOTALL,
)


def _import_specifiers(path):
    source = _strip_js_comments(path.read_text(encoding="utf-8"))
    specs = []
    for match in _IMPORT_RE.finditer(source):
        spec = match.group(1) or match.group(2)
        if spec:
            specs.append(spec)
    return specs


def _resolve_relative_import(repo_root, importer, spec):
    if not spec.startswith("."):
        return None
    base = (importer.parent / spec).resolve()
    candidates = [base]
    if base.suffix == "":
        candidates.extend(
            base.with_suffix(ext) for ext in (".ts", ".tsx", ".js", ".jsx")
        )
        candidates.extend(base / f"index{ext}" for ext in (".ts", ".tsx", ".js", ".jsx"))
    for candidate in candidates:
        if candidate.is_file():
            try:
                return candidate.relative_to(repo_root.resolve()).as_posix()
            except ValueError:
                return None
    # Keep a deterministic path for unresolved targets so violations are still visible.
    if base.suffix == "":
        base = base.with_suffix(".tsx")
    try:
        return base.relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return None


def mobile_boundary_violations(repo_root="."):
    """Return violations for desktop/updater modules reachable from the iOS Mobile bundle."""
    root = Path(repo_root).resolve()
    entry = root / "Mobile.tsx"
    errors = []
    if not entry.is_file():
        return [f"Missing mobile bundle entry: {entry}"]

    queue = [entry]
    for mobile_source in sorted((root / "src" / "mobile").rglob("*.ts*")) if (root / "src" / "mobile").is_dir() else []:
        if mobile_source.is_file() and mobile_source not in queue:
            queue.append(mobile_source)

    seen = set()
    while queue:
        path = queue.pop(0)
        if path in seen:
            continue
        seen.add(path)
        if not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        for spec in _import_specifiers(path):
            for prefix in FORBIDDEN_MODULE_PREFIXES:
                if spec == prefix or spec.startswith(prefix + "/"):
                    errors.append(f"Mobile bundle source {rel} imports forbidden desktop/updater module '{spec}'")
            if not spec.startswith("."):
                continue
            target_rel = _resolve_relative_import(root, path, spec)
            if target_rel is None:
                continue
            base_rel = target_rel
            if base_rel in FORBIDDEN_RELATIVE_MODULES:
                errors.append(
                    f"Mobile bundle source {rel} imports forbidden desktop/updater module '{spec}' ({base_rel})"
                )
                continue
            target = root / target_rel
            if target.suffix in (".ts", ".tsx", ".js", ".jsx") and target.is_file():
                if target not in seen:
                    queue.append(target)
    return sorted(set(errors))


def nsh_version_lock_violations(repo_root="."):
    """Verify nsh.json pin agrees with iOS runtime Cargo pins/lock and nsh.lock paths."""
    root = Path(repo_root).resolve()
    errors = []
    try:
        pinned = pinned_nsh_version(root)
    except ValueError as exc:
        return [str(exc)]

    runtime_dir = root / "platform/ios/DingoIOSRuntime"
    cargo_toml = runtime_dir / "Cargo.toml"
    cargo_lock = runtime_dir / "Cargo.lock"
    toml_text = _text(cargo_toml, errors)
    if toml_text is not None:
        if re.search(r'["\']updater["\']', toml_text) or "nsh-updater" in toml_text:
            errors.append("platform/ios/DingoIOSRuntime/Cargo.toml must not enable desktop updater features")
        try:
            manifest = tomllib.loads(toml_text)
        except tomllib.TOMLDecodeError as exc:
            errors.append(f"Invalid {cargo_toml}: {exc}")
            manifest = {}
        dependency_tables = [manifest.get("dependencies", {})]
        for target_cfg in (manifest.get("target") or {}).values():
            if isinstance(target_cfg, dict):
                dependency_tables.append(target_cfg.get("dependencies", {}))
        resolved = {}
        for table in dependency_tables:
            if not isinstance(table, dict):
                continue
            for name, spec in table.items():
                if not str(name).startswith("nsh"):
                    continue
                if isinstance(spec, str):
                    version_spec = spec
                elif isinstance(spec, dict):
                    version_spec = spec.get("version")
                else:
                    version_spec = None
                resolved[name] = version_spec
        for crate in ("nsh-base", "nsh-core", "nsh-engine", "nsh-platform-ios"):
            spec = resolved.get(crate)
            if spec != f"={pinned}":
                errors.append(
                    f"{crate} dependency in platform/ios/DingoIOSRuntime/Cargo.toml must be '={pinned}', got {spec!r}"
                )

    lock_text = _text(cargo_lock, errors)
    if lock_text is not None:
        try:
            lock = tomllib.loads(lock_text)
        except tomllib.TOMLDecodeError as exc:
            errors.append(f"Invalid {cargo_lock}: {exc}")
            lock = {}
        packages = lock.get("package", []) if isinstance(lock, dict) else []
        for crate in NSH_RUNTIME_CRATES:
            versions = [
                str(pkg.get("version"))
                for pkg in packages
                if isinstance(pkg, dict) and pkg.get("name") == crate
            ]
            if len(versions) != 1 or versions[0] != pinned:
                errors.append(
                    f"platform/ios/DingoIOSRuntime/Cargo.lock {crate} versions {versions!r} "
                    f"do not match nsh.json pin '{pinned}'"
                )

    lock_path = root / "nsh.lock"
    nsh_lock_text = _text(lock_path, errors)
    if nsh_lock_text is not None:
        try:
            nsh_lock = json.loads(nsh_lock_text)
        except ValueError as exc:
            errors.append(f"Invalid nsh.lock JSON: {exc}")
            nsh_lock = None
        if isinstance(nsh_lock, dict):
            if nsh_lock.get("version") != 2:
                errors.append(f"nsh.lock schema version must be 2, got {nsh_lock.get('version')!r}")
            packages = nsh_lock.get("packages")
            if not isinstance(packages, list):
                errors.append("nsh.lock packages must be an array")
            else:
                for idx, pkg in enumerate(packages):
                    if not isinstance(pkg, dict) or not pkg.get("name") or not pkg.get("version"):
                        errors.append(f"nsh.lock packages[{idx}] must include non-empty name and version")
                        continue
                    rel_path = pkg.get("path")
                    if isinstance(rel_path, str) and rel_path:
                        pkg_toml = root / rel_path / "Cargo.toml"
                        if not pkg_toml.is_file():
                            errors.append(f"nsh.lock package {pkg['name']} path missing Cargo.toml: {rel_path}")
                        else:
                            try:
                                pkg_manifest = tomllib.loads(pkg_toml.read_text(encoding="utf-8"))
                                actual = str((pkg_manifest.get("package") or {}).get("version", ""))
                                if actual != str(pkg["version"]):
                                    errors.append(
                                        f"nsh.lock pins {pkg['name']} {pkg['version']} but "
                                        f"{rel_path}/Cargo.toml has version {actual!r}"
                                    )
                            except tomllib.TOMLDecodeError as exc:
                                errors.append(f"Invalid {pkg_toml}: {exc}")
        elif nsh_lock is not None:
            errors.append("Expected a JSON object in nsh.lock")

    config = root / "nsh.json"
    config_text = _text(config, errors)
    if config_text is not None:
        try:
            nsh_config = json.loads(config_text)
        except ValueError as exc:
            errors.append(f"Invalid nsh.json: {exc}")
            nsh_config = None
        if isinstance(nsh_config, dict):
            deps = nsh_config.get("dependencies") or {}
            dingo_native = deps.get("dingo-native") if isinstance(deps, dict) else None
            if not isinstance(dingo_native, dict) or dingo_native.get("path") != "ext/dingo-native":
                errors.append("nsh.json must declare the local dingo-native dependency at ext/dingo-native")
    return errors


def host_ui_violations(repo_root="."):
    """Verify the iOS host embeds NshAppView and registers the native QR component."""
    root = Path(repo_root).resolve()
    errors = []
    root_vc = root / "platform/ios/App/RootViewController.swift"
    scanner = root / "platform/ios/App/DingoQRScannerComponent.swift"
    scan_dialog = root / "src/mobile/ScanDialog.tsx"

    root_source = _text(root_vc, errors)
    if root_source is not None:
        if not re.search(r"(?m)^\s*import\s+NativeShell\b", root_source):
            errors.append("RootViewController.swift must import NativeShell")
        if "NshAppView()" not in root_source or not re.search(r":\s*NshAppView\b", root_source):
            errors.append("RootViewController.swift must create and host an NshAppView")
        if "NshAppView" not in root_source:
            errors.append("RootViewController.swift missing required NshAppView API usage")
        if "loadBundle(at:" not in root_source or "bundle.nshc" not in root_source and 'withExtension: "nshc"' not in root_source:
            errors.append("RootViewController.swift must load the shipped NSH bundle.nshc via NshAppView.loadBundle(at:)")
        if not re.search(
            r"let grant = try DingoCapabilities\.grant\(for: bundleURL\)\s+"
            r"try nshApp\.grantCapabilities\(grant\)\s+try nshApp\.loadBundle\(at: bundleURL\)",
            root_source,
        ) or root_source.count("loadBundle(") != 1:
            errors.append("RootViewController.swift must validate and grant capabilities before loadBundle")
        if "dingo_nsh_register_ui_sets()" not in root_source:
            errors.append("RootViewController.swift must call dingo_nsh_register_ui_sets() before creating NshAppView")
        elif "NshAppView()" in root_source and root_source.index("dingo_nsh_register_ui_sets()") > root_source.index("NshAppView()"):
            errors.append("RootViewController.swift must register dingo-native UI sets before NshAppView()")
        if re.search(rf'register\(component:\s*"{re.escape(EXPECTED_NATIVE_COMPONENT)}"', root_source) is None:
            errors.append(
                f"RootViewController.swift must register native component '{EXPECTED_NATIVE_COMPONENT}'"
            )
        if "DingoQRScannerComponent" not in root_source:
            errors.append("RootViewController.swift must mount DingoQRScannerComponent")
        if "QRScannerViewController" in root_source:
            errors.append("RootViewController.swift must not fall back to the removed QRScannerViewController")

    scanner_source = _text(scanner, errors)
    if scanner_source is not None:
        if not re.search(r"\bclass\s+DingoQRScannerComponent\b[^\{]*\bNshComponent\b", scanner_source):
            errors.append("DingoQRScannerComponent must conform to NshComponent")
        if "NshComponentContext" not in scanner_source:
            errors.append("DingoQRScannerComponent must accept NshComponentContext")
        if not re.search(r"\bfunc\s+setProp\s*\(_", scanner_source):
            errors.append("DingoQRScannerComponent must implement setProp(_:_:) for NSH props")
        if not re.search(r"\bcontext\.emit\s*\(", scanner_source):
            errors.append("DingoQRScannerComponent must emit events through NshComponentContext.emit")

    scan_source = _text(scan_dialog, errors)
    if scan_source is not None:
        if not re.search(r"\bnativeComponent\b", scan_source):
            errors.append("ScanDialog.tsx must declare a nativeComponent for the QR scanner")
        if re.search(rf'nativeComponent\s*(?:<[^>]*>)?\s*\(\s*"{re.escape(EXPECTED_NATIVE_COMPONENT)}"', scan_source, re.S) is None:
            errors.append(
                f"ScanDialog.tsx must register nativeComponent '{EXPECTED_NATIVE_COMPONENT}'"
            )
        for token in ("props:", "events:", '"active"', '"scan"'):
            if token not in scan_source:
                errors.append(f"ScanDialog.tsx native component contract missing {token}")

    app_delegate = root / "platform/ios/App/AppDelegate.swift"
    _text(app_delegate, errors)
    scene = root / "platform/ios/App/SceneDelegate.swift"
    scene_source = _text(scene, errors)
    if scene_source is not None and "RootViewController" not in scene_source:
        errors.append("SceneDelegate.swift must host RootViewController")

    runtime_cargo = root / "platform/ios/DingoIOSRuntime/Cargo.toml"
    runtime_text = _text(runtime_cargo, errors)
    if runtime_text is not None:
        if "nsh-platform-ios" not in runtime_text or '"embed"' not in runtime_text:
            errors.append("DingoIOSRuntime must link nsh-platform-ios with the 'embed' feature")
    runtime_lib = root / "platform/ios/DingoIOSRuntime/src/lib.rs"
    runtime_source = _text(runtime_lib, errors)
    if runtime_source is not None:
        if "dingo_nsh_register_ui_sets" not in runtime_source:
            errors.append("DingoIOSRuntime must export dingo_nsh_register_ui_sets")
        if "_nsh_embed_exports" not in runtime_source:
            errors.append("DingoIOSRuntime must re-export nsh-platform-ios embed C ABI")
    return errors


def _declares_or_defines(source, symbol):
    return re.search(rf"\b{re.escape(symbol)}\s*\(", source) is not None


def host_bridge_violations(repo_root="."):
    """Verify host bridge/shared keychain exports and iOS app configuration."""
    root = Path(repo_root).resolve()
    errors = []
    header = root / "platform/ios/App/DingoHostBridge.h"
    impl = root / "platform/ios/App/DingoHostBridge.m"
    shared_header = root / "platform/ios/Shared/DingoSharedKeychain.h"
    shared_impl = root / "platform/ios/Shared/DingoSharedKeychain.m"

    header_source = _text(header, errors)
    impl_source = _text(impl, errors)
    shared_header_source = _text(shared_header, errors)
    shared_impl_source = _text(shared_impl, errors)

    if header_source is not None:
        for symbol in REQUIRED_HOST_BRIDGE_SYMBOLS:
            if not _declares_or_defines(header_source, symbol):
                errors.append(f"DingoHostBridge.h missing required exported symbol declaration: {symbol}")
        if "extern \"C\"" not in header_source and 'extern "C"' not in header_source:
            errors.append("DingoHostBridge.h must declare C ABI via extern \"C\"")
    app_sources = "\n".join(
        source
        for path in sorted((root / "platform/ios/App").glob("*.m"))
        for source in [_text(path, errors)]
        if source is not None
    )
    if impl_source is not None:
        if re.search(r"\bchar\s*\*\s*dingo_host_request\s*\(\s*const\s+char\s*\*\s*json\s*\)", impl_source) is None:
            errors.append("DingoHostBridge.m must define char *dingo_host_request(const char *json)")
        if re.search(r"#import\s+\"DingoHostBridge\.h\"", impl_source) is None:
            errors.append("DingoHostBridge.m must include DingoHostBridge.h")
        if "startTunnelWithOptions" not in app_sources or "NETunnelProviderSession" not in app_sources:
            errors.append("iOS App host sources must wire NETunnelProviderSession/startTunnelWithOptions")
    if shared_header_source is not None:
        for symbol in REQUIRED_SHARED_KEYCHAIN_SYMBOLS:
            if not _declares_or_defines(shared_header_source, symbol):
                errors.append(f"DingoSharedKeychain.h missing required exported symbol declaration: {symbol}")
    if shared_impl_source is not None:
        for symbol in REQUIRED_SHARED_KEYCHAIN_SYMBOLS:
            if not _declares_or_defines(shared_impl_source, symbol):
                errors.append(f"DingoSharedKeychain.m missing required exported symbol definition: {symbol}")

    app_xcconfig = root / "platform/ios/Config/App.xcconfig"
    app_xcconfig_text = _text(app_xcconfig, errors)
    if app_xcconfig_text is not None:
        if re.search(r"(?m)^\s*SWIFT_OBJC_BRIDGING_HEADER\s*=\s*App/DingoHostBridge\.h\s*$", app_xcconfig_text) is None:
            errors.append("App.xcconfig must set SWIFT_OBJC_BRIDGING_HEADER = App/DingoHostBridge.h")
        if re.search(r"(?m)^\s*PRODUCT_BUNDLE_IDENTIFIER\s*=\s*net\.xvv\.dingo\.ios\s*$", app_xcconfig_text) is None:
            errors.append("App.xcconfig must set PRODUCT_BUNDLE_IDENTIFIER = net.xvv.dingo.ios")
        if re.search(r"(?m)^\s*CODE_SIGN_ENTITLEMENTS\s*=\s*Config/DingoApp\.entitlements\s*$", app_xcconfig_text) is None:
            errors.append("App.xcconfig must set CODE_SIGN_ENTITLEMENTS = Config/DingoApp.entitlements")
        for flag in ("-lNativeShell", "-ldingo_ios_runtime"):
            if flag not in app_xcconfig_text:
                errors.append(f"App.xcconfig OTHER_LDFLAGS missing required link flag {flag}")

    info_path = root / "platform/ios/Config/App-Info.plist"
    if not info_path.is_file():
        errors.append(f"Missing required file: {info_path}")
    else:
        try:
            info = plistlib.loads(info_path.read_bytes())
        except Exception as exc:
            errors.append(f"Invalid App-Info.plist: {exc}")
            info = {}
        if info:
            if info.get("DingoAppBundleIdentifier") != EXPECTED_APP_ID:
                errors.append("App-Info.plist DingoAppBundleIdentifier mismatch")
            if info.get("DingoTunnelExtensionBundleIdentifier") != EXPECTED_EXT_ID:
                errors.append("App-Info.plist DingoTunnelExtensionBundleIdentifier mismatch")
            if info.get("DingoAppGroupIdentifier") != EXPECTED_APP_GROUP:
                errors.append("App-Info.plist DingoAppGroupIdentifier mismatch")
            if info.get("DingoKeychainAccessGroup") != EXPECTED_KEYCHAIN_GROUP:
                errors.append("App-Info.plist DingoKeychainAccessGroup mismatch")
            if not info.get("NSCameraUsageDescription"):
                errors.append("App-Info.plist missing NSCameraUsageDescription for the QR scanner")
            schemes = [
                s
                for entry in info.get("CFBundleURLTypes", [])
                for s in entry.get("CFBundleURLSchemes", [])
            ]
            if EXPECTED_URL_SCHEME not in schemes:
                errors.append(f"App-Info.plist missing URL scheme '{EXPECTED_URL_SCHEME}'")
            if "DingoServerURL" in info or "DingoServerKey" in info:
                errors.append("App-Info.plist must not embed desktop server defaults")
            for placeholder in (
                "CFBundleShortVersionString",
                "CFBundleVersion",
                "DingoProductVersion",
            ):
                expected = {
                    "CFBundleShortVersionString": "$(MARKETING_VERSION)",
                    "CFBundleVersion": "$(CURRENT_PROJECT_VERSION)",
                    "DingoProductVersion": "$(DINGO_PRODUCT_VERSION)",
                }[placeholder]
                if info.get(placeholder) != expected:
                    errors.append(f"App-Info.plist {placeholder} must be {expected!r}")
    return errors


def _entitlements_errors(ent_path, label, errors):
    if not ent_path.is_file():
        errors.append(f"Missing {label} entitlements: {ent_path}")
        return
    try:
        ent = plistlib.loads(ent_path.read_bytes())
    except Exception as exc:
        errors.append(f"Invalid {label} entitlements: {exc}")
        return
    if ent.get("com.apple.developer.networking.networkextension") != ["packet-tunnel-provider"]:
        errors.append(
            f"{label} entitlements must declare exactly ['packet-tunnel-provider'] network extension"
        )
    if ent.get("com.apple.security.application-groups") != [EXPECTED_APP_GROUP]:
        errors.append(f"{label} entitlements must declare app group {EXPECTED_APP_GROUP}")
    if ent.get("keychain-access-groups") != [EXPECTED_KEYCHAIN_GROUP]:
        errors.append(f"{label} entitlements must declare keychain group {EXPECTED_KEYCHAIN_GROUP}")
    if "com.apple.developer.system-extension.install" in ent:
        errors.append(f"{label} entitlements must not request system-extension install")


def packet_tunnel_violations(repo_root="."):
    """Verify Packet Tunnel provider exports/configuration and shared bridge contracts."""
    root = Path(repo_root).resolve()
    errors = []
    provider_h = root / "platform/ios/TunnelExtension/DingoPacketTunnelProvider.h"
    provider_m = root / "platform/ios/TunnelExtension/DingoPacketTunnelProvider.m"
    bridge_h = root / "platform/ios/TunnelExtension/DingoTunnelControlBridge.h"
    tunnel_xcconfig = root / "platform/ios/Config/TunnelExtension.xcconfig"
    tunnel_info = root / "platform/ios/Config/TunnelExtension-Info.plist"
    app_ent = root / "platform/ios/Config/DingoApp.entitlements"
    tunnel_ent = root / "platform/ios/Config/DingoTunnel.entitlements"

    provider_h_source = _text(provider_h, errors)
    if provider_h_source is not None:
        if re.search(r"@interface\s+DingoPacketTunnelProvider\s*:\s*NEPacketTunnelProvider", provider_h_source) is None:
            errors.append("DingoPacketTunnelProvider.h must declare @interface DingoPacketTunnelProvider : NEPacketTunnelProvider")
    provider_m_source = _text(provider_m, errors)
    if provider_m_source is not None:
        if not re.search(r"@implementation\s+DingoPacketTunnelProvider\b", provider_m_source):
            errors.append("DingoPacketTunnelProvider.m must implement DingoPacketTunnelProvider")
        required_methods = (
            (r"-\s*\(void\)\s*startTunnelWithOptions\s*:[^\{]*completionHandler\s*:", "startTunnelWithOptions:completionHandler:"),
            (r"-\s*\(void\)\s*stopTunnelWithReason\s*:[^\{]*completionHandler\s*:", "stopTunnelWithReason:completionHandler:"),
            (r"-\s*\(void\)\s*handleAppMessage\s*:[^\{]*completionHandler\s*:", "handleAppMessage:completionHandler:"),
        )
        for pattern, label in required_methods:
            if re.search(pattern, provider_m_source) is None:
                errors.append(f"DingoPacketTunnelProvider.m missing required method {label}")
        for symbol in (
            "dingo_tunnel_control_create",
            "dingo_tunnel_control_prepare_start_config",
            "dingo_tunnel_control_start",
            "dingo_tunnel_control_stop",
            "dingo_tunnel_control_destroy",
        ):
            if symbol not in provider_m_source:
                errors.append(f"DingoPacketTunnelProvider.m missing required tunnel control call {symbol}")
        if "DingoTunnelEngine" not in provider_m_source:
            errors.append("DingoPacketTunnelProvider.m must host DingoTunnelEngine")
        if "NSExtensionPrincipalClass" in provider_m_source:
            errors.append("DingoPacketTunnelProvider.m must not override Info.plist extension configuration")

    control_header = "crates/dingo-tunnel-control/include/dingo_tunnel_control.h"
    bridge_source = _text(bridge_h, errors)
    if bridge_source is not None and f'#import "../../../{control_header}"' not in bridge_source:
        errors.append("DingoTunnelControlBridge.h must import the shared tunnel control ABI")
    control_source = _text(root / control_header, errors)
    if control_source is not None:
        for symbol in REQUIRED_TUNNEL_BRIDGE_FUNCTIONS:
            if not _declares_or_defines(control_source, symbol):
                errors.append(f"{control_header} missing required bridge declaration: {symbol}")

    tunnel_xcconfig_source = _text(tunnel_xcconfig, errors)
    if tunnel_xcconfig_source is not None:
        if re.search(r"#include\s+\"Shared\.xcconfig\"", tunnel_xcconfig_source) is None:
            errors.append("TunnelExtension.xcconfig must include Shared.xcconfig")
        if re.search(r"(?m)^\s*APPLICATION_EXTENSION_API_ONLY\s*=\s*YES\s*$", tunnel_xcconfig_source) is None:
            errors.append("TunnelExtension.xcconfig must set APPLICATION_EXTENSION_API_ONLY = YES")
        if re.search(r"(?m)^\s*PRODUCT_BUNDLE_IDENTIFIER\s*=\s*net\.xvv\.dingo\.ios\.tunnel\s*$", tunnel_xcconfig_source) is None:
            errors.append("TunnelExtension.xcconfig must set PRODUCT_BUNDLE_IDENTIFIER = net.xvv.dingo.ios.tunnel")
        if re.search(r"(?m)^\s*CODE_SIGN_ENTITLEMENTS\s*=\s*Config/DingoTunnel\.entitlements\s*$", tunnel_xcconfig_source) is None:
            errors.append("TunnelExtension.xcconfig must set CODE_SIGN_ENTITLEMENTS = Config/DingoTunnel.entitlements")
        if re.search(r"(?m)^\s*INFOPLIST_FILE\s*=\s*\$\(DINGO_TUNNEL_INFOPLIST_FILE\)\s*$", tunnel_xcconfig_source) is None:
            errors.append("TunnelExtension.xcconfig must set INFOPLIST_FILE = $(DINGO_TUNNEL_INFOPLIST_FILE)")
        for flag in ("-lmeow_core", "-ldingo_tunnel_control"):
            if flag not in tunnel_xcconfig_source:
                errors.append(f"TunnelExtension.xcconfig OTHER_LDFLAGS missing required link flag {flag}")
        if "$(DINGO_IOS_TARGET_DIR)/engine/$(PLATFORM_NAME)" not in tunnel_xcconfig_source:
            errors.append("TunnelExtension.xcconfig must link the SDK-scoped iOS engine directory")
        if "$(DINGO_IOS_TARGET_DIR)/control/$(PLATFORM_NAME)" not in tunnel_xcconfig_source:
            errors.append("TunnelExtension.xcconfig must link the SDK-scoped iOS control directory")

    if not tunnel_info.is_file():
        errors.append(f"Missing required file: {tunnel_info}")
    else:
        try:
            info = plistlib.loads(tunnel_info.read_bytes())
        except Exception as exc:
            errors.append(f"Invalid TunnelExtension-Info.plist: {exc}")
            info = {}
        if info:
            if info.get("DingoAppBundleIdentifier") != EXPECTED_APP_ID:
                errors.append("TunnelExtension-Info.plist DingoAppBundleIdentifier mismatch")
            if info.get("DingoAppGroupIdentifier") != EXPECTED_APP_GROUP:
                errors.append("TunnelExtension-Info.plist DingoAppGroupIdentifier mismatch")
            if info.get("DingoKeychainAccessGroup") != EXPECTED_KEYCHAIN_GROUP:
                errors.append("TunnelExtension-Info.plist DingoKeychainAccessGroup mismatch")
            if info.get("CFBundleIdentifier") != "$(PRODUCT_BUNDLE_IDENTIFIER)":
                errors.append("TunnelExtension-Info.plist CFBundleIdentifier must be $(PRODUCT_BUNDLE_IDENTIFIER)")
            if info.get("DingoProductVersion") != "$(DINGO_PRODUCT_VERSION)":
                errors.append("TunnelExtension-Info.plist DingoProductVersion must be $(DINGO_PRODUCT_VERSION)")
            if info.get("CFBundleShortVersionString") != "$(MARKETING_VERSION)":
                errors.append("TunnelExtension-Info.plist CFBundleShortVersionString must be $(MARKETING_VERSION)")
            if info.get("CFBundleVersion") != "$(CURRENT_PROJECT_VERSION)":
                errors.append("TunnelExtension-Info.plist CFBundleVersion must be $(CURRENT_PROJECT_VERSION)")
            if "DingoServerURL" in info or "DingoServerKey" in info:
                errors.append("TunnelExtension-Info.plist must not embed desktop server defaults")
            ns_ext = info.get("NSExtension") or {}
            if ns_ext.get("NSExtensionPointIdentifier") != EXPECTED_EXT_POINT:
                errors.append(
                    f"TunnelExtension-Info.plist NSExtensionPointIdentifier must be {EXPECTED_EXT_POINT!r}"
                )
            if ns_ext.get("NSExtensionPrincipalClass") != EXPECTED_PRINCIPAL:
                errors.append(
                    f"TunnelExtension-Info.plist NSExtensionPrincipalClass must be {EXPECTED_PRINCIPAL!r}"
                )

    _entitlements_errors(app_ent, "DingoApp", errors)
    _entitlements_errors(tunnel_ent, "DingoTunnel", errors)
    return errors


def project_config_violations(repo_root="."):
    """Verify project.yml and checked-in Xcode project include the required host/tunnel files."""
    root = Path(repo_root).resolve()
    errors = []
    project_yml = root / "platform/ios/project.yml"
    text = _text(project_yml, errors)
    if text is not None:
        required_snippets = (
            "type: app-extension",
            "type: bundle.unit-test",
            "DingoSmokeTests:",
            "DingoSmoke:",
            "BUNDLE_LOADER: $(TEST_HOST)",
            "SKIP_INSTALL: YES",
            "PRODUCT_BUNDLE_IDENTIFIER: net.xvv.dingo.ios.tunnel",
            "PRODUCT_BUNDLE_IDENTIFIER: net.xvv.dingo.ios.smoketests",
            "CODE_SIGN_ENTITLEMENTS: Config/DingoTunnel.entitlements",
            "SWIFT_OBJC_BRIDGING_HEADER: App/DingoHostBridge.h",
            "TunnelExtension/DingoPacketTunnelProvider.m",
            "TunnelExtension/DingoTunnelControlBridge.h",
            "Shared/DingoSharedKeychain.m",
            "Privacy/Tunnel/PrivacyInfo.xcprivacy",
            "- target: DingoTunnel",
            "embed: true",
        )
        for snippet in required_snippets:
            if snippet not in text:
                errors.append(f"project.yml missing required iOS host/tunnel configuration: {snippet}")

    pbxproj = root / "platform/ios/Dingo.xcodeproj/project.pbxproj"
    pbx_text = _text(pbxproj, errors)
    if pbx_text is not None:
        for filename in (
            "RootViewController.swift",
            "DingoQRScannerComponent.swift",
            "DingoHostBridge.h",
            "DingoHostBridge.m",
            "DingoPacketTunnelProvider.h",
            "DingoPacketTunnelProvider.m",
            "DingoTunnelControlBridge.h",
            "DingoSharedKeychain.m",
            "DingoSmokeTests.swift",
            "com.apple.product-type.bundle.unit-test",
            'TEST_HOST = "$(BUILT_PRODUCTS_DIR)/Dingo.app/Dingo"',
            'BUNDLE_LOADER = "$(TEST_HOST)"',
            "SWIFT_OBJC_BRIDGING_HEADER = App/DingoHostBridge.h",
        ):
            if filename not in pbx_text:
                errors.append(f"Dingo.xcodeproj/project.pbxproj missing required architecture reference: {filename}")

    app_scheme = root / "platform/ios/Dingo.xcodeproj/xcshareddata/xcschemes/Dingo.xcscheme"
    app_scheme_text = _text(app_scheme, errors)
    if app_scheme_text is not None and "DingoSmokeTests" in app_scheme_text:
        errors.append("Dingo.xcscheme must remain production-only and must not include DingoSmokeTests")

    smoke_scheme = root / "platform/ios/Dingo.xcodeproj/xcshareddata/xcschemes/DingoSmoke.xcscheme"
    smoke_scheme_text = _text(smoke_scheme, errors)
    if smoke_scheme_text is not None:
        for snippet in (
            "DingoSmokeTests.xctest",
            "Dingo.app",
            'buildForArchiving = "NO"',
        ):
            if snippet not in smoke_scheme_text:
                errors.append(f"DingoSmoke.xcscheme missing required test-only configuration: {snippet}")

    smoke_test = root / "platform/ios/SmokeTests/DingoSmokeTests.swift"
    _text(smoke_test, errors)
    return errors


def verify_nsh_bundle(
    nsh_dir,
    repo_root=".",
    *,
    expected_product_version=None,
    expected_build=None,
    expected_app_id=EXPECTED_APP_ID,
    expected_name="Dingo",
    expected_schemes=(EXPECTED_URL_SCHEME,),
):
    """Verify the generated iOS NSH bundle has no desktop/updater payload and consistent metadata."""
    root = Path(repo_root).resolve()
    nsh_dir = Path(nsh_dir)
    errors = []

    verify_ios_capabilities(nsh_dir, root)
    bundle_path = nsh_dir / "bundle.nshc"
    if not bundle_path.is_file() or bundle_path.stat().st_size == 0:
        errors.append(f"Missing non-empty NSH bytecode bundle: {bundle_path}")
    else:
        data = bundle_path.read_bytes()
        for token in FORBIDDEN_BYTECODE_TOKENS:
            if token in data:
                errors.append(
                    f"iOS bytecode contains forbidden desktop/updater module token {token.decode('ascii')!r}"
                )

    assets_dir = nsh_dir / "assets"
    if assets_dir.is_dir():
        for updater_asset in sorted(assets_dir.rglob("nsh-updater.json")):
            errors.append(f"iOS bundle contains desktop updater manifest: {updater_asset}")
    if (nsh_dir / "nsh-updater.json").exists():
        errors.append(f"iOS bundle contains desktop updater manifest: {nsh_dir / 'nsh-updater.json'}")

    manifest_path = nsh_dir / "app.json"
    if not manifest_path.is_file() or manifest_path.stat().st_size == 0:
        errors.append(f"Missing non-empty NSH app.json: {manifest_path}")
    else:
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except ValueError as exc:
            errors.append(f"Invalid NSH app.json: {exc}")
            manifest = None
        if manifest is not None and not isinstance(manifest, dict):
            errors.append("Expected an object in NSH app.json")
        elif isinstance(manifest, dict):
            if manifest.get("id") != expected_app_id:
                errors.append(f"NSH app.json id expected {expected_app_id!r}, got {manifest.get('id')!r}")
            if manifest.get("name") != expected_name:
                errors.append(f"NSH app.json name expected {expected_name!r}, got {manifest.get('name')!r}")
            if manifest.get("schemes") != list(expected_schemes):
                errors.append(
                    f"NSH app.json schemes expected {list(expected_schemes)!r}, got {manifest.get('schemes')!r}"
                )
            for key in FORBIDDEN_MANIFEST_KEYS:
                if key in manifest:
                    errors.append(f"iOS NSH app.json contains forbidden desktop/updater key {key!r}")

            try:
                pinned = pinned_nsh_version(root)
            except ValueError as exc:
                errors.append(str(exc))
                pinned = None
            try:
                repo_product_version = product_version(root)
            except ValueError as exc:
                errors.append(str(exc))
                repo_product_version = None

            expected_version = expected_product_version or repo_product_version
            if "version" not in manifest:
                errors.append("NSH app.json missing product 'version'")
            elif expected_version is not None and str(manifest.get("version")) != str(expected_version):
                errors.append(
                    f"NSH app.json version {manifest.get('version')!r} does not match "
                    f"locked product version {expected_version!r}"
                )
            if str(manifest.get("version")) != str(repo_product_version):
                errors.append(
                    f"NSH app.json version {manifest.get('version')!r} does not match "
                    f"nsh.json version {repo_product_version!r}"
                )

            if "build" not in manifest:
                errors.append("NSH app.json missing build number")
            else:
                raw_build = manifest.get("build")
                if isinstance(raw_build, bool) or not isinstance(raw_build, int) or raw_build <= 0:
                    errors.append(f"NSH app.json build must be a positive integer, got {raw_build!r}")
                if expected_build is not None and str(raw_build) != str(expected_build):
                    errors.append(
                        f"NSH app.json build {raw_build!r} does not match expected iOS build {expected_build!r}"
                    )
            if "nsh" not in manifest:
                errors.append("NSH app.json missing pinned 'nsh' version")
            elif pinned is not None and str(manifest.get("nsh")) != pinned:
                errors.append(
                    f"NSH app.json nsh version {manifest.get('nsh')!r} does not match nsh.json pin {pinned!r}"
                )

    if errors:
        raise ValueError("iOS NSH bundle verification failed:\n  - " + "\n  - ".join(errors))
    return {
        "nsh_dir": str(nsh_dir),
        "app_id": expected_app_id,
        "version": expected_product_version or product_version(root),
        "build": expected_build,
        "nsh_version": pinned_nsh_version(root),
    }


def engine_pin_violations(repo_root="."):
    """Verify engine/pin.env and reproducible engine patches agree on pinned meow-rs commit/version."""
    root = Path(repo_root).resolve()
    errors = []
    try:
        pins = pinned_engine_config(root)
    except ValueError as exc:
        return [str(exc)]

    commit = pins["MEOW_RS_COMMIT"]
    version = pins["MEOW_RS_VERSION"]
    repo_url = pins["MEOW_RS_REPO"].rstrip("/")

    patches_dir = root / "engine/patches"
    if not patches_dir.is_dir():
        return [f"Missing required directory: {patches_dir}"]

    cargo_toml_revs = set()
    cargo_lock_meow_sources = []
    for patch_path in sorted(patches_dir.glob("*.patch")):
        text = patch_path.read_text(encoding="utf-8", errors="replace")
        current_file = None
        for line in text.splitlines():
            if line.startswith("+++ b/"):
                current_file = line[6:]
                continue
            if not line.startswith("+") or line.startswith("+++"):
                continue
            added = line[1:]
            if current_file == "core/rust/meow-ios-ffi/Cargo.toml" and repo_url in added:
                m_rev = re.search(r'rev\s*=\s*"([^"]+)"', added)
                m_tag = re.search(r'tag\s*=\s*"([^"]+)"', added)
                if m_rev:
                    cargo_toml_revs.add(m_rev.group(1))
                elif m_tag:
                    errors.append(
                        f"{patch_path.name} pins Cargo.toml to mutable tag {m_tag.group(1)!r} instead of rev {commit!r}"
                    )
            elif current_file == "core/rust/meow-ios-ffi/Cargo.lock" and f"git+{repo_url}" in added:
                m_src = re.search(r'source = "([^"]+)"', added)
                if m_src:
                    cargo_lock_meow_sources.append((patch_path.name, m_src.group(1)))

    if cargo_toml_revs and cargo_toml_revs != {commit}:
        errors.append(
            f"engine/patches Cargo.toml meow-rs rev(s) {sorted(cargo_toml_revs)!r} "
            f"do not match engine/pin.env MEOW_RS_COMMIT {commit!r}"
        )
    if cargo_lock_meow_sources:
        bad_sources = [
            f"{name}: {src}"
            for name, src in cargo_lock_meow_sources
            if not src.endswith(f"#{commit}")
        ]
        if bad_sources:
            errors.append(
                f"engine/patches Cargo.lock meow-rs sources do not match {commit}: {bad_sources}"
            )
    if cargo_toml_revs and not cargo_lock_meow_sources:
        errors.append(
            "engine/patches updates core/rust/meow-ios-ffi/Cargo.toml without locking core/rust/meow-ios-ffi/Cargo.lock"
        )

    notices_script = _text(root / "scripts/notices.py", errors)
    if notices_script is not None and "MEOW_RS_COMMIT" not in notices_script:
        errors.append("scripts/notices.py must validate meow-rs crate pins against engine/pin.env")

    licenses_doc = _text(root / "engine/THIRD_PARTY_LICENSES.md", errors)
    if licenses_doc is not None:
        if commit not in licenses_doc or f"v{version}" not in licenses_doc:
            errors.append(
                f"engine/THIRD_PARTY_LICENSES.md must record pinned meow-rs v{version} ({commit})"
            )
    return errors


def verify_engine_artifacts(engine_dir, sdk, repo_root="."):
    """Validate restored/built static iOS engine artifacts before linking."""
    errors = []
    if sdk not in ("iphoneos", "iphonesimulator"):
        errors.append(f"Unsupported iOS SDK for engine verification: {sdk!r}")
    engine_dir = Path(engine_dir)
    lib = engine_dir / "libmeow_core.a"
    header = engine_dir / "meow_core.h"
    flags = engine_dir / "link-flags.txt"
    notices = engine_dir / "notices.txt"
    for path, label in (
        (lib, "static iOS engine archive"),
        (header, "iOS engine C header"),
        (flags, "iOS engine link flags"),
        (notices, "iOS engine notices"),
    ):
        if not path.is_file() or path.stat().st_size == 0:
            errors.append(f"Missing non-empty {label}: {path}")
    if header.is_file():
        header_text = header.read_text(encoding="utf-8", errors="replace")
        for symbol in REQUIRED_ENGINE_HEADER_TOKENS:
            if symbol not in header_text:
                errors.append(f"iOS engine header {header} missing required symbol declaration {symbol}")
    if flags.is_file():
        flags_text = flags.read_text(encoding="utf-8", errors="replace").strip()
        if not flags_text or not re.search(r"(?:^|\s)(?:-l\S+|-framework\s+\S+)", flags_text):
            errors.append(f"iOS engine link-flags.txt is invalid or empty: {flags} ({flags_text!r})")
    if notices.is_file():
        notices_text = notices.read_text(encoding="utf-8", errors="replace")
        if "boring-sys" not in notices_text and "meow-ios" not in notices_text:
            errors.append(f"iOS engine notices.txt missing expected meow/boring-sys attribution: {notices}")
        try:
            pins = pinned_engine_config(repo_root)
        except ValueError as exc:
            errors.append(str(exc))
            pins = None
        if pins is not None:
            expected_commit = pins["MEOW_RS_COMMIT"]
            expected_version = pins["MEOW_RS_VERSION"]
            expected_repo = pins["MEOW_RS_REPO"].rstrip("/")
            expected_marker = f"meow-tunnel {expected_version}"
            expected_source = f"#{expected_commit}"
            if expected_marker not in notices_text or expected_source not in notices_text:
                errors.append(
                    f"iOS engine notices.txt does not match pinned meow-rs {expected_version} ({expected_commit}): {notices}"
                )
            for line in notices_text.splitlines():
                if f"git+{expected_repo}" in line and not line.rstrip().endswith(expected_source):
                    errors.append(
                        f"iOS engine notices.txt references stale meow-rs revision: {line.strip()}"
                    )
    if errors:
        raise ValueError("iOS engine artifact verification failed:\n  - " + "\n  - ".join(errors))
    return {"sdk": sdk, "engine_dir": str(engine_dir)}


def verify_runtime_artifacts(runtime_lib, control_lib=None, repo_root="."):
    """Validate restored/built Rust runtime and tunnel-control staticlibs."""
    errors = []
    runtime_lib = Path(runtime_lib)
    if not runtime_lib.is_file() or runtime_lib.stat().st_size == 0:
        errors.append(f"Missing non-empty iOS runtime staticlib: {runtime_lib}")
    else:
        data = runtime_lib.read_bytes()
        hits = [tok.decode("ascii") for tok in FORBIDDEN_RUNTIME_TOKENS if tok in data]
        if hits:
            errors.append(
                f"iOS runtime staticlib unexpectedly references forbidden UserDefaults APIs: {hits}"
            )
    if control_lib is not None:
        control_lib = Path(control_lib)
        if not control_lib.is_file() or control_lib.stat().st_size == 0:
            errors.append(f"Missing non-empty iOS tunnel control staticlib: {control_lib}")
    if errors:
        raise ValueError("iOS runtime artifact verification failed:\n  - " + "\n  - ".join(errors))
    return {"runtime_lib": str(runtime_lib), "control_lib": str(control_lib) if control_lib else None}


def build_script_violations(repo_root="."):
    """Verify scripts/build-ios.sh verifies restored caches before consuming/building them."""
    root = Path(repo_root).resolve()
    script_path = root / "scripts/build-ios.sh"
    errors = []
    text = _text(script_path, errors)
    if text is None:
        return errors

    def pos(needle):
        idx = text.find(needle)
        return -1 if idx < 0 else idx

    static_check = pos("verify-architecture.py\" --repo-root \"$REPO_ROOT\"")
    if static_check < 0:
        static_check = pos('verify-architecture.py" --repo-root')
    if static_check < 0:
        errors.append("scripts/build-ios.sh must run scripts/ios-ci/verify-architecture.py before building")
    step1 = pos("# Step 1: Ensure Xcode project exists")
    nsh_build = pos("nsh build Mobile.tsx")
    rust_build = pos('cargo build --release --locked \\\n            --manifest-path "$RUNTIME_MANIFEST"')
    xcode = pos('xcodebuild "${XCODE_ARGS[@]}"')

    preflight_marker = pos("# Cache-restore preflight")
    if preflight_marker < 0:
        errors.append("scripts/build-ios.sh missing cache-restore preflight verification block")
    engine_cache = pos('--engine-dir "$ENGINE_OUT_DIR"')
    nsh_cache = pos('--nsh-dir "$NSH_OUT_DIR"')
    rust_cache = pos('--runtime-lib "$RUNTIME_OUT_DIR/libdingo_ios_runtime.a"')
    for label, idx in (
        ("cached iOS engine verification", engine_cache),
        ("cached NSH bundle verification", nsh_cache),
        ("cached Rust staticlib verification", rust_cache),
    ):
        if idx < 0:
            errors.append(f"scripts/build-ios.sh missing explicit {label}")
        elif step1 >= 0 and idx > step1:
            errors.append(f"scripts/build-ios.sh must perform {label} before building or invoking Xcode")
    if static_check >= 0:
        for label, idx in (
            ("Xcode project generation", step1),
            ("NSH bundle build", nsh_build),
            ("Rust runtime build", rust_build),
            ("xcodebuild", xcode),
            ("cached engine verification", engine_cache),
            ("cached NSH verification", nsh_cache),
            ("cached Rust verification", rust_cache),
        ):
            if idx >= 0 and static_check > idx:
                errors.append(f"static architecture verification must precede {label}")
    if preflight_marker >= 0:
        for label, idx in (
            ("Xcode project generation", step1),
            ("NSH bundle build", nsh_build),
            ("Rust runtime build", rust_build),
            ("xcodebuild", xcode),
        ):
            if idx >= 0 and preflight_marker > idx:
                errors.append(f"cache-restore preflight must precede {label}")
        for label, idx in (
            ("cached engine verification", engine_cache),
            ("cached NSH verification", nsh_cache),
            ("cached Rust verification", rust_cache),
        ):
            if idx >= 0 and idx < preflight_marker:
                errors.append(f"{label} must be part of the cache-restore preflight block")
    # Cached NSH verification must happen in both skip and built paths, before xcodebuild.
    nsh_verify_mentions = [m.start() for m in re.finditer(r"--nsh-dir", text)]
    if nsh_verify_mentions:
        after_nsh_build = [idx for idx in nsh_verify_mentions if nsh_build >= 0 and idx > nsh_build]
        if xcode >= 0 and any(idx > xcode for idx in after_nsh_build):
            errors.append("NSH bundle verification after build must precede xcodebuild")
    if "--write-app-json" not in text:
        errors.append("scripts/build-ios.sh must generate canonical iOS app.json via verify-architecture.py --write-app-json")
    if "verify-bundle.py" not in text and '"$APP_BUNDLE"' not in text:
        errors.append("scripts/build-ios.sh must verify the built iOS bundle before succeeding")
    if "DINGO_SKIP_NSH_BUILD" not in text or "DINGO_SKIP_RUST_BUILD" not in text or "DINGO_SKIP_ENGINE_BUILD" not in text:
        errors.append("scripts/build-ios.sh must handle all cache restore skip flags")
    return errors


def verify_repository(repo_root="."):
    """Run all static architecture checks and return a concise summary."""
    root = Path(repo_root).resolve()
    errors = []
    errors.extend(mobile_boundary_violations(root))
    errors.extend(nsh_version_lock_violations(root))
    errors.extend(engine_pin_violations(root))
    errors.extend(host_ui_violations(root))
    errors.extend(host_bridge_violations(root))
    errors.extend(packet_tunnel_violations(root))
    errors.extend(project_config_violations(root))
    errors.extend(build_script_violations(root))
    if errors:
        _raise(errors)
    return {
        "app_id": EXPECTED_APP_ID,
        "ext_id": EXPECTED_EXT_ID,
        "product_version": product_version(root),
        "build": product_build(root),
        "nsh_version": pinned_nsh_version(root),
    }


def _write_app_manifest(args):
    root = Path(args.repo_root).resolve()
    info_plist = Path(args.info_plist) if args.info_plist else root / "platform/ios/Config/App-Info.plist"
    manifest = build_app_manifest(
        root,
        info_plist,
        build=args.build,
        product_version_override=args.product_version,
    )
    out = Path(args.write_app_json)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--info-plist")
    parser.add_argument("--write-app-json", help="Write canonical iOS app.json to this path")
    parser.add_argument("--product-version")
    parser.add_argument("--build")
    parser.add_argument("--nsh-dir", help="Verify a generated iOS NSH bundle directory")
    parser.add_argument("--engine-dir", help="Verify restored/built static iOS engine artifacts")
    parser.add_argument("--sdk", default="iphoneos")
    parser.add_argument("--runtime-lib", help="Verify restored/built iOS runtime staticlib")
    parser.add_argument("--control-lib", help="Verify restored/built iOS tunnel control staticlib")
    parser.add_argument("--repo-check", action="store_true", help="Run all repository-level static checks")
    args = parser.parse_args(argv)

    handled = False
    try:
        if args.write_app_json:
            manifest = _write_app_manifest(args)
            print(f"Wrote iOS NSH app.json: {args.write_app_json} (nsh={manifest['nsh']}, version={manifest['version']}, build={manifest['build']})")
            handled = True
        if args.nsh_dir:
            summary = verify_nsh_bundle(
                args.nsh_dir,
                args.repo_root,
                expected_product_version=args.product_version,
                expected_build=args.build,
            )
            print(f"Verified NSH bundle at {summary['nsh_dir']} (nsh={summary['nsh_version']})")
            handled = True
        if args.engine_dir:
            summary = verify_engine_artifacts(args.engine_dir, args.sdk, args.repo_root)
            print(f"Verified iOS engine artifacts at {summary['engine_dir']} (sdk={summary['sdk']})")
            handled = True
        if args.runtime_lib or args.control_lib:
            summary = verify_runtime_artifacts(args.runtime_lib, args.control_lib, args.repo_root)
            print(f"Verified iOS Rust staticlibs (runtime={summary['runtime_lib']}, control={summary['control_lib']})")
            handled = True
        if not handled or args.repo_check:
            summary = verify_repository(args.repo_root)
            print(
                "Verified iOS/NSH architecture boundaries "
                f"({summary['app_id']} + {summary['ext_id']}, product={summary['product_version']}, "
                f"nsh={summary['nsh_version']})"
            )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
