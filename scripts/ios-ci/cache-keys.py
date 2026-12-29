#!/usr/bin/env python3
"""Compute exact SDK-scoped cache keys for iOS static engine and separate iOS Cargo target."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


ENGINE_PATHS = (
    "LICENSE",
    "engine/pin.env",
    "engine/patches",
    "engine/meow-config",
    "engine/diagnostics.rs",
    "engine/probe.rs",
    "engine/ios",
    "platform/ios/Patches/managed-samples.patch",
    "scripts/build-ios-engine.sh",
    "scripts/notices.py",
    ".github/actions/ios-cache/action.yml",
    "scripts/ios-ci/cache-keys.py",
)

LOCK_FILES = (
    "nsh.lock",
    "ext/dingo-native/Cargo.toml",
    "ext/dingo-native/Cargo.lock",
    "crates/Cargo.toml",
    "crates/Cargo.lock",
    "crates/dingo-core/Cargo.toml",
    "crates/dingo-core/Cargo.lock",
    "crates/dingo-tunnel-control/Cargo.toml",
    "crates/dingo-tunnel-control/Cargo.lock",
    "platform/ios/DingoIOSRuntime/Cargo.toml",
    "platform/ios/DingoIOSRuntime/Cargo.lock",
    "platform/ios/Patches",
)


def digest(*values):
    return hashlib.sha256(json.dumps(values, sort_keys=True).encode("utf-8")).hexdigest()


def run_command(*args):
    return subprocess.check_output(args, text=True).strip()


def rust_target_for_sdk(sdk, runner_arch):
    if sdk == "iphoneos":
        return "aarch64-apple-ios"
    if sdk == "iphonesimulator":
        arch = runner_arch.lower()
        if arch in ("arm64", "aarch64"):
            return "aarch64-apple-ios-sim"
        if arch in ("x64", "x86_64", "amd64"):
            return "x86_64-apple-ios"
        raise ValueError(f"Unsupported runner arch for iphonesimulator: {runner_arch}")
    raise ValueError(f"Unsupported iOS SDK '{sdk}' (expected iphoneos or iphonesimulator)")


def hash_tree(root, entries):
    root_path = Path(root)
    files = {}
    for entry in entries:
        path = root_path / entry
        if path.is_file():
            rel = path.relative_to(root_path).as_posix()
            files[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
        elif path.is_dir():
            for child in sorted(p for p in path.rglob("*") if p.is_file()):
                rel = child.relative_to(root_path).as_posix()
                files[rel] = hashlib.sha256(child.read_bytes()).hexdigest()
    return sorted(files.items())


def compute_keys(env, root=".", command_runner=run_command):
    sdk = (env.get("IOS_SDK") or "iphoneos").strip()
    runner_os = (env.get("RUNNER_OS") or "macOS").strip()
    runner_arch = (env.get("RUNNER_ARCH") or "ARM64").strip()
    deployment_target = (env.get("IPHONEOS_DEPLOYMENT_TARGET") or "17.0").strip()
    rustflags = (env.get("RUSTFLAGS") or "").strip()
    rust_target = rust_target_for_sdk(sdk, runner_arch)

    toolchain_parts = [
        sdk,
        rust_target,
        runner_os,
        runner_arch,
        deployment_target,
        command_runner("rustc", "-vV"),
        command_runner("xcodebuild", "-version"),
        command_runner("xcrun", "--sdk", sdk, "--show-sdk-version"),
        command_runner("xcrun", "--sdk", sdk, "--show-sdk-build-version"),
    ]
    toolchain = digest(toolchain_parts)
    # Include build-affecting Cargo profile/flag env vars for the Rust target cache.
    cargo_env = {
        k: v for k, v in sorted(env.items())
        if k.startswith("CARGO_PROFILE_") or k == "RUSTFLAGS"
    }
    rust_toolchain = digest(toolchain, cargo_env)

    engine_files = hash_tree(root, ENGINE_PATHS)
    engine = digest(toolchain, rustflags, engine_files)

    lock_files = hash_tree(root, LOCK_FILES)
    ios_lock = digest(lock_files)

    return {
        "sdk": sdk,
        "rust_target": rust_target,
        "toolchain": rust_toolchain,
        "engine": engine,
        "ios_lock": ios_lock,
        "engine_key": f"ios-engine-v1-{sdk}-{engine}",
        "rust_key": f"ios-rust-v1-{sdk}-{rust_toolchain}-{ios_lock}",
        "rust_restore_prefix": f"ios-rust-v1-{sdk}-{rust_toolchain}-",
        "cargo_downloads_key": f"cargo-downloads-{runner_os}-{runner_arch}-ios-{ios_lock}",
        "cargo_downloads_prefix": f"cargo-downloads-{runner_os}-{runner_arch}-ios-",
        "cargo_downloads_os_prefix": f"cargo-downloads-{runner_os}-{runner_arch}-",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=".", help="Repository root directory")
    parser.add_argument("--json", action="store_true", help="Print computed keys as JSON")
    args = parser.parse_args(argv)

    result = compute_keys(os.environ, root=args.root)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0

    output_path = os.environ.get("GITHUB_OUTPUT")
    if output_path:
        with open(output_path, "a", encoding="utf-8") as output:
            for name, value in result.items():
                print(f"{name}={value}", file=output)
    else:
        for name, value in result.items():
            print(f"{name}={value}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
