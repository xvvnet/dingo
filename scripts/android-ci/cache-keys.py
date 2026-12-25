#!/usr/bin/env python3
"""Compute exact cache keys for Android Rust cross-compilation and Gradle caches."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


ANDROID_SDK_PLATFORM = "android-36"
ANDROID_BUILD_TOOLS = "36.0.0"
ANDROID_NDK_VERSION = "27.1.12297006"

LOCK_FILES = (
    "nsh.json",
    "nsh.lock",
    "ext/dingo-native/Cargo.toml",
    "ext/dingo-native/Cargo.lock",
    "crates/Cargo.toml",
    "crates/Cargo.lock",
    "crates/dingo-core/Cargo.toml",
    "crates/dingo-core/Cargo.lock",
    "crates/dingo-engine/Cargo.toml",
    "crates/dingo-engine/Cargo.lock",
    "engine/meow-config/Cargo.toml",
    "platform/android/runtime/Cargo.toml",
    "platform/android/runtime/Cargo.lock",
    ".github/actions/android-cache/action.yml",
    "scripts/android-ci/cache-keys.py",
)

GRADLE_FILES = (
    "platform/android/settings.gradle",
    "platform/android/settings.gradle.kts",
    "platform/android/build.gradle",
    "platform/android/build.gradle.kts",
    "platform/android/gradle.properties",
    "platform/android/gradle/libs.versions.toml",
    "platform/android/gradle/wrapper/gradle-wrapper.properties",
    "platform/android/app/build.gradle",
    "platform/android/app/build.gradle.kts",
)


def digest(*values):
    return hashlib.sha256(json.dumps(values, sort_keys=True).encode("utf-8")).hexdigest()


def run_command(*args):
    return subprocess.check_output(args, text=True).strip()


def rust_targets_for_mode(mode):
    if mode == "release":
        return ("aarch64-linux-android",)
    if mode == "debug":
        return ("aarch64-linux-android", "x86_64-linux-android")
    raise ValueError(f"Unsupported Android build mode '{mode}' (expected debug or release)")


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
    mode = (env.get("ANDROID_BUILD_MODE") or "debug").strip()
    rust_targets = rust_targets_for_mode(mode)
    runner_os = (env.get("RUNNER_OS") or "Linux").strip()
    runner_arch = (env.get("RUNNER_ARCH") or "X64").strip()
    sdk_platform = (env.get("ANDROID_SDK_PLATFORM") or ANDROID_SDK_PLATFORM).strip()
    build_tools = (env.get("ANDROID_BUILD_TOOLS") or ANDROID_BUILD_TOOLS).strip()
    ndk_version = (env.get("ANDROID_NDK_VERSION") or ANDROID_NDK_VERSION).strip()

    cargo_env = {
        k: v
        for k, v in sorted(env.items())
        if k.startswith("CARGO_PROFILE_") or k == "RUSTFLAGS"
    }

    toolchain = digest(
        [
            mode,
            list(rust_targets),
            runner_os,
            runner_arch,
            sdk_platform,
            build_tools,
            ndk_version,
            command_runner("rustc", "-vV"),
            command_runner("nsh", "--version"),
            cargo_env,
        ]
    )

    android_lock = digest(hash_tree(root, LOCK_FILES))
    gradle_hash = digest(
        [
            runner_os,
            runner_arch,
            sdk_platform,
            build_tools,
            ndk_version,
            hash_tree(root, GRADLE_FILES),
        ]
    )

    return {
        "mode": mode,
        "rust_targets": " ".join(rust_targets),
        "toolchain": toolchain,
        "android_lock": android_lock,
        "rust_key": f"android-rust-v1-{mode}-{toolchain}-{android_lock}",
        "rust_restore_prefix": f"android-rust-v1-{mode}-{toolchain}-",
        "cargo_downloads_key": f"cargo-downloads-{runner_os}-{runner_arch}-android-{android_lock}",
        "cargo_downloads_prefix": f"cargo-downloads-{runner_os}-{runner_arch}-android-",
        "cargo_downloads_os_prefix": f"cargo-downloads-{runner_os}-{runner_arch}-",
        "gradle_key": f"android-gradle-v1-{runner_os}-{runner_arch}-{gradle_hash}",
        "gradle_restore_prefix": f"android-gradle-v1-{runner_os}-{runner_arch}-",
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
