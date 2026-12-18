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


def scope(paths):
    jobs = set()
    for path in paths or [""]:
        if path in ("README.md", ".gitignore"):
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
        elif path.startswith("platform/macos/"):
            jobs.update(("client", "engine"))
            if path.startswith(("platform/macos/DingoHost.", "platform/macos/DingoIPC.h")):
                jobs.add("warm")
        elif path.startswith("ext/") and not path.endswith(("Cargo.toml", "Cargo.lock")):
            jobs.add("client")
            if not path.startswith("ext/dingo-native/tests/"):
                jobs.add("warm")
        else:
            return {"client", "server", "engine", "warm"}
    return jobs


if __name__ == "__main__":
    selected = scope(changed_files())
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        for job in ("client", "server", "engine", "warm"):
            print(f"{job}={str(job in selected).lower()}", file=output)
