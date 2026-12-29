"""Exact installer inputs, including filenames, versions, notices and public defaults."""

import hashlib
import json
import os
import subprocess


def fingerprint(*parts):
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()


def package_inputs(component):
    paths = [
        ".github/workflows/windows.yml", ".github/actions/windows-tools",
        "scripts/notices.py",
    ]
    defaults = {}
    if component == "gui":
        paths.extend([
            ".github/actions/rust-cache", "scripts/release-config.py",
            "App.tsx", "src", "assets", "locales", "tsconfig.json", "nsh.json",
            "nsh.lock", "ext/dingo-native", "crates/Cargo.toml", "crates/Cargo.lock", "crates/dingo-core",
        ])
        defaults = {key: os.getenv(key, "") for key in (
            "DINGO_API_URL", "DINGO_CONFIG_KEY", "DINGO_UPDATE_URL", "DINGO_UPDATE_KEY",
        )}
    else:
        paths.extend([
            "platform/windows", ":(exclude)platform/windows/installer",
            "ext/dingo-native/src/windows_update.rs", "engine/pin.env",
            "engine/meow-config", "engine/probe.rs", "crates/dingo-engine",
        ])
    tree = subprocess.check_output(["git", "ls-files", "--stage", "-z", "--", *paths])
    return fingerprint(tree.hex(), defaults)


if __name__ == "__main__":
    compiler = subprocess.check_output(["rustc", "-vV"], text=True)
    tools = fingerprint(compiler, os.environ["RUNNER_ARCH"],
                        os.environ["MSVC_VERSION"], os.environ["SDK_VERSION"], os.environ["LLVM_VERSION"])
    # Image refreshes can invalidate a finished application while Cargo's toolchain still matches.
    image = fingerprint(tools, os.getenv("ImageVersion"))
    package = fingerprint(image, package_inputs(os.environ["COMPONENT"]))
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        print(f"toolchain={tools}", file=output)
        print(f"image={image}", file=output)
        print(f"package={package}", file=output)
