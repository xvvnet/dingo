"""Pick checks for a push or pull request. Releases and unknown changes run all checks."""

import os
import subprocess


def changed_files():
    base = os.environ.get("BASE", "")
    if os.environ["GITHUB_REF_TYPE"] == "tag" or not base or not base.strip("0"):
        return None
    try:
        diff = subprocess.check_output(
            ["git", "diff", "--no-renames", "--name-only", "-z", base, "HEAD"]
        )
    except subprocess.CalledProcessError:
        return None
    return os.fsdecode(diff).split("\0")[:-1]


ALL = {"client", "server", "engine", "apple", "warm"}


def scope(paths):
    jobs = set()
    for path in paths or [""]:
        if path in ("README.md", ".gitignore", "LICENSE"):
            continue
        if path.startswith(("admin/", "server/")) or path in (
            ".dockerignore", "Dockerfile", "compose.yaml", ".env.example",
            "scripts/check-container.py", "scripts/archive-server.sh",
        ):
            jobs.add("server")
        elif path.startswith(("src/", "assets/", "locales/")) or path.endswith(".tsx") or path == "tsconfig.json":
            jobs.add("client")
        elif path.startswith("engine/") or path == "scripts/build-engine.sh":
            jobs.add("engine")
        elif path.startswith("platform/macos/") or path in (
            "scripts/admin.command", "scripts/build-macos-extension.sh",
            "scripts/package-macos.sh", "scripts/test-macos.sh",
        ):
            jobs.add("engine")
            if path.startswith(("platform/macos/DingoHost.", "platform/macos/DingoIPC.h")):
                jobs.add("apple")
        elif path in ("nsh.lock", "ext/dingo-native/Cargo.toml", "ext/dingo-native/Cargo.lock"):
            jobs.update(("client", "apple", "warm"))
        elif path.startswith("ext/dingo-native/"):
            jobs.add("client")
            if path in (
                "ext/dingo-native/build.rs", "ext/dingo-native/src/host.rs",
                "ext/dingo-native/src/lib.rs", "ext/dingo-native/src/storage.rs",
            ):
                jobs.add("apple")
        elif path == "scripts/local.py":
            jobs.add("client")
        else:
            return ALL
    return jobs


if __name__ == "__main__":
    selected = scope(changed_files())
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        for job in sorted(ALL):
            print(f"{job}={str(job in selected).lower()}", file=output)
