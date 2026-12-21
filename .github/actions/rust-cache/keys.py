"""Fingerprint inputs used before NSH gets a chance to invoke Cargo."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess


def digest(*values):
    return hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()


def command(*args):
    return subprocess.check_output(args, text=True).strip()


def keys(env):
    toolchain = [command("rustc", "-vV"), env["RUNNER_OS"], env["RUNNER_ARCH"]]
    if env["RUNNER_OS"] == "macOS":
        toolchain.extend([
            command("xcodebuild", "-version"),
            command("xcrun", "--sdk", "macosx", "--show-sdk-version"),
        ])

    # Ignore only the workspace package version, retaining dependency versions.
    lock = Path("server/Cargo.lock").read_text()
    lock = re.sub(r'(?m)^name = "dingo-server"\nversion = "[^"]+"$', 'name = "dingo-server"', lock)
    result = {
        "toolchain": digest(toolchain),
        "server": digest(lock),
        "client": env["CLIENT_LOCK"],
    }
    if env["KIND"] in ("tests", "release"):
        app = json.loads(Path("nsh.json").read_text(encoding='utf-8'))
        for key in ("version", "build"):
            app.pop(key, None)
        inputs = {
            k: v for k, v in env.items()
            if k.startswith("CARGO_PROFILE_") or k in ("RUSTFLAGS", "DINGO_API_URL", "DINGO_CONFIG_KEY")
        }
        result["runner"] = digest(
            command("nsh", "--version"), env["RECIPE"], env["NATIVE"], env["CLIENT_LOCK"], app, inputs
        )
    return result


if __name__ == "__main__":
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        for name, value in keys(os.environ).items():
            print(f"{name}={value}", file=output)
