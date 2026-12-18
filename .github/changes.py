"""Pick checks for a push or pull request. Releases and unknown changes run all checks."""

import json
import os
from pathlib import Path
import re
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


ALL = {"client", "server", "engine", "apple", "warm", "windows"}


def app_inputs(contents):
    config = json.loads(contents)
    for key in ("version", "build"):
        config.pop(key, None)
    return config


def previous(path):
    return subprocess.check_output(["git", "show", f"{os.environ['BASE']}:{path}"], text=True)


def workflow_jobs(contents):
    # Compare complete job definitions. A change outside known jobs needs full coverage.
    header, *parts = re.split(r"(?m)^  ([\w-]+): *$", contents)
    return {"header": header, **dict(zip(parts[::2], parts[1::2]))}


def workflow_scope(before, after):
    before_header, before_jobs = before.split("\njobs:\n", 1)
    after_header, after_jobs = after.split("\njobs:\n", 1)
    old, new = workflow_jobs(before_jobs), workflow_jobs(after_jobs)
    if before_header != after_header or old.keys() != new.keys():
        return ALL
    affected = set()
    for job in new:
        if old[job] == new[job]:
            continue
        if job in ("server", "linux"):
            affected.add("server")
        elif job == "client":
            affected.add("client")
        elif job == "unsigned":
            affected.add("warm")
        elif job == "engine":
            affected.update(("engine", "apple"))
        elif job == "windows":
            affected.add("windows")
        else:
            return ALL
    return affected


def scope(paths):
    jobs = set()
    for path in paths or [""]:
        if path in ("README.md", ".gitignore", "LICENSE", ".gitleaks.toml"):
            continue
        if path.startswith(("admin/", "server/")) or path in (
            ".dockerignore", "Dockerfile", "compose.yaml", ".env.example",
            "scripts/check-container.py", "scripts/archive-server.sh",
        ):
            jobs.add("server")
        elif path.startswith(("src/", "assets/", "locales/")) or path.endswith(".tsx") or path == "tsconfig.json":
            jobs.add("client")
        elif path.startswith("platform/windows/") or path in (
            ".github/workflows/windows.yml", "scripts/build-windows.ps1",
            "scripts/test-windows.ps1",
        ):
            jobs.add("windows")
        elif path.startswith("engine/") or path == "scripts/build-engine.sh":
            jobs.add("engine")
            if path == "engine/pin.env":
                jobs.add("windows")
        elif path.startswith("platform/macos/") or path in (
            "scripts/admin.command", "scripts/build-macos-extension.sh",
            "scripts/package-macos.sh", "scripts/test-macos.sh",
        ):
            jobs.add("engine")
            if path.startswith(("platform/macos/DingoHost.", "platform/macos/DingoIPC.h")):
                jobs.add("apple")
                jobs.add("warm")
        elif path in ("nsh.json", ".github/workflows/release.yml"):
            try:
                before, after = previous(path), Path(path).read_text()
                if path == "nsh.json":
                    jobs.add("client")
                    if app_inputs(before) != app_inputs(after):
                        jobs.update(("apple", "warm", "windows"))
                else:
                    jobs.update(workflow_scope(before, after))
            except (OSError, subprocess.CalledProcessError, ValueError):
                return ALL
        elif path in ("nsh.lock", "ext/dingo-native/Cargo.toml", "ext/dingo-native/Cargo.lock"):
            jobs.update(("client", "apple", "warm", "windows"))
        elif path.startswith("ext/dingo-native/"):
            jobs.add("client")
            jobs.add("windows")
            if path.startswith("ext/dingo-native/src/windows"):
                continue
            if path.startswith("ext/dingo-native/src/") or path == "ext/dingo-native/build.rs":
                jobs.add("warm")
            if path in (
                "ext/dingo-native/src/device_info.rs",
                "ext/dingo-native/build.rs", "ext/dingo-native/src/host.rs",
                "ext/dingo-native/src/lib.rs", "ext/dingo-native/src/storage.rs",
            ):
                jobs.add("apple")
        elif path == "scripts/local.py":
            jobs.add("client")
        elif path == "scripts/release-config.py":
            jobs.update(("warm", "windows"))
        elif path.startswith("scripts/test-"):
            jobs.add("client")
        else:
            return ALL
    return jobs


if __name__ == "__main__":
    if os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch":
        selected = {"engine", "apple", "warm"}
    else:
        selected = scope(changed_files())
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        for job in sorted(ALL):
            print(f"{job}={str(job in selected).lower()}", file=output)
