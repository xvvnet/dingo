"""Select work for a push, PR or manual cache warmup. Tags always test all targets."""

import json
import os
from pathlib import Path
import re
import subprocess


MAC = {"apple", "engine", "unsigned"}
WINDOWS = {"win_gui", "win_service", "installer"}
ALL = {"client", "server"} | MAC | WINDOWS
WARMUPS = {
    "all": {"client", "win_gui", "win_service"} | MAC,
    "linux-client": {"client"},
    "macos": MAC,
    "windows": WINDOWS,
    "windows-gui": {"win_gui"},
    "windows-service": {"win_service"},
    "windows-installer": {"installer"},
}


def app_inputs(contents):
    config = json.loads(contents)
    for key in ("version", "build"):
        config.pop(key, None)
    return config


def workflow_scope(before, after):
    # Changes to triggers, the job graph or an unknown job need full coverage.
    def sections(workflow):
        header, jobs = workflow.split("\njobs:\n", 1)
        _, *parts = re.split(r"(?m)^  ([\w-]+): *$", jobs)
        return header, dict(zip(parts[::2], parts[1::2]))

    old_header, old = sections(before)
    new_header, new = sections(after)
    if old_header != new_header or old.keys() != new.keys():
        return ALL
    checks = {
        "server": {"server"}, "linux": {"server"}, "client": {"client"},
        "windows": WINDOWS, "apple": MAC,
    }
    changed = set()
    for name in new:
        if old[name] != new[name]:
            changed.update(checks.get(name, ALL))
    return changed


def affected(path):
    if path in ("README.md", ".gitignore", "LICENSE", ".gitleaks.toml"):
        return set()
    if path.startswith(("admin/", "server/")) or path in (
        ".dockerignore", "Dockerfile", "compose.yaml", ".env.example",
        "scripts/check-container.py", "scripts/archive-server.sh",
    ):
        return {"server"}
    if path.startswith(("src/", "assets/", "locales/")) or path.endswith(".tsx") or path in (
        "tsconfig.json", "scripts/local.py",
    ):
        return {"client"}
    if path.startswith("platform/windows/installer/") or path in (
        "scripts/build-windows.ps1", "scripts/test-windows.ps1",
    ):
        return {"installer"}
    if path.startswith("platform/windows/"):
        return {"win_service"}
    if path == ".github/workflows/windows.yml" or path.startswith(".github/actions/windows-tools/"):
        return WINDOWS
    if path == ".github/workflows/apple.yml":
        return MAC
    if path == "engine/pin.env":
        return {"engine", "win_service"}
    if path.startswith("engine/") or path == "scripts/build-engine.sh":
        return {"engine"}
    if path.startswith(("platform/macos/DingoHost.", "platform/macos/DingoIPC.h")):
        return MAC
    if path.startswith("platform/macos/") or path in (
        "scripts/admin.command", "scripts/build-macos-extension.sh",
        "scripts/package-macos.sh", "scripts/test-macos.sh",
    ):
        return {"engine"}
    if path in ("nsh.json", ".github/workflows/release.yml"):
        before = subprocess.check_output(["git", "show", f"{os.environ['BASE']}:{path}"], text=True)
        after = Path(path).read_text()
        if path.endswith(".yml"):
            return workflow_scope(before, after)
        if app_inputs(before) == app_inputs(after):
            return {"client"}
        return {"client", "apple", "unsigned", "win_gui"}
    if path in ("nsh.lock", "ext/dingo-native/Cargo.toml", "ext/dingo-native/Cargo.lock"):
        return {"client", "apple", "unsigned", "win_gui"}
    if path.startswith("ext/dingo-native/tests/"):
        return {"client"}
    if path.startswith("ext/dingo-native/"):
        checks = {"client", "win_gui"}
        if path == "ext/dingo-native/src/windows_update.rs":
            # The elevated helper compiles this module directly.
            return checks | {"win_service"}
        if path.startswith("ext/dingo-native/src/windows"):
            return checks
        if path in (
            "ext/dingo-native/src/device_info.rs", "ext/dingo-native/build.rs",
            "ext/dingo-native/src/host.rs", "ext/dingo-native/src/lib.rs",
            "ext/dingo-native/src/storage.rs",
        ):
            checks.add("apple")
        return checks | {"unsigned"}
    if path == "scripts/release-config.py":
        return {"unsigned", "win_gui"}
    if path.startswith("scripts/test-"):
        return {"client"}
    return ALL


def select(event, ref_type, base, target):
    if event == "workflow_dispatch":
        return WARMUPS[target]
    if ref_type == "tag" or not base.strip("0"):
        return ALL
    try:
        diff = subprocess.check_output(
            ["git", "diff", "--no-renames", "--name-only", "-z", base, "HEAD"]
        )
        paths = os.fsdecode(diff).split("\0")[:-1]
        return set().union(*(affected(path) for path in paths))
    except (OSError, subprocess.CalledProcessError, ValueError):
        return ALL


def runners(env):
    # Runner labels are fixed here. PRs, forks and manual runs off main use GitHub.
    event = env["GITHUB_EVENT_NAME"]
    main = env["GITHUB_REF"] == "refs/heads/main"
    release = event == "push" and env["GITHUB_REF_TYPE"] == "tag"
    trusted = env["GITHUB_REPOSITORY"] == "xvvnet/dingo" and (
        release or (main and event in ("push", "workflow_dispatch"))
    )
    providers = env if trusted else {}
    return {
        "client_runner": {"blacksmith": "blacksmith-4vcpu-ubuntu-2404"}.get(
            providers.get("DINGO_CI_LINUX"), "ubuntu-24.04"
        ),
        "win_runner": {"blacksmith": "blacksmith-8vcpu-windows-2025"}.get(
            providers.get("DINGO_CI_WINDOWS"), "windows-2025"
        ),
        "mac_runner": {
            "avrea": "avrea-macos-26-8-vcpu",
            "blacksmith": "blacksmith-6vcpu-macos-26",
        }.get(providers.get("DINGO_CI_MACOS"), "macos-26"),
    }


def plan(env):
    import tomllib

    event, ref_type = env["GITHUB_EVENT_NAME"], env["GITHUB_REF_TYPE"]
    version = json.loads(Path("nsh.json").read_text())["version"]
    server_version = tomllib.loads(Path("server/Cargo.toml").read_text())["package"]["version"]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) or server_version != version:
        raise ValueError("Invalid or mismatched client and server versions")
    tag = "v" + version
    if event == "push" and ref_type == "tag" and env["GITHUB_REF_NAME"] != tag:
        raise ValueError(f"Expected release tag {tag}")

    # An atomic main + tag push produces two events. Only the tag owns the build.
    if event == "push" and ref_type == "branch":
        tags = subprocess.check_output(["git", "tag", "--points-at", "HEAD"], text=True)
        if tag in tags.splitlines():
            return {"duplicate": "true"}
    selected = select(event, ref_type, env.get("BASE", ""), env.get("TARGET", "all"))
    return {
        **runners(env),
        "version": version,
        "image": "ghcr.io/" + env["GITHUB_REPOSITORY_OWNER"].lower() + "/dingo-server",
        **{job: str(job in selected).lower() for job in sorted(ALL)},
    }


if __name__ == "__main__":
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        for name, value in plan(os.environ).items():
            print(f"{name}={value}", file=output)
