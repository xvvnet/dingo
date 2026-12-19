"""Collect Rust dependency notices from the locked native target for distribution."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import subprocess


def dependencies(directory, target):
    data = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--locked",
         "--filter-platform", target], cwd=directory,
    ))
    graph = data["resolve"]
    nodes = {node["id"]: node for node in graph["nodes"]}
    # The Windows workspace has a virtual root. Traverse its members in one pass.
    pending = [graph["root"]] if graph["root"] else list(data["workspace_members"])
    used = set()
    while pending:
        crate = pending.pop()
        if crate in used:
            continue
        used.add(crate)
        for dep in nodes[crate]["deps"]:
            if any(k["kind"] is None for k in dep["dep_kinds"]):
                pending.append(dep["pkg"])
    for package in data["packages"]:
        if package["id"] in used and package["source"]:
            yield package


def notices(package):
    directory = Path(package["manifest_path"]).parent
    names = ("license", "licence", "notice", "copying", "copyright")
    paths = {p for p in directory.iterdir() if p.name.lower().startswith(names)}
    if package["license_file"]:
        paths.add(directory / package["license_file"])
    for path in sorted(paths):
        if path.is_file() and not path.is_symlink():
            yield path.read_text(encoding="utf-8", errors="replace").strip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("component", choices=[
        "server", "client", "engine", "macos", "windows-client", "windows-service",
    ])
    component = parser.parse_args().component
    if component == "server":
        roots = ["server"]
    elif component == "windows-service":
        roots = ["platform/windows"]
    elif component == "windows-client":
        client = Path(".nsh/rust-describe/windows-app")
        if not (client / "Cargo.toml").is_file():
            client = Path(".nsh/rust/windows-app")
        roots = [client]
    else:
        # A fresh nsh package checkout may only contain the release workspace.
        client = Path(".nsh/rust-describe/macos-app")
        if not (client / "Cargo.toml").is_file():
            client = Path(".nsh/rust/macos-app")
        engine = "target/engine/src/meow-ios/core/rust/meow-ios-ffi"
        roots = {"client": [client], "engine": [engine], "macos": [client, engine]}[component]
    rust = subprocess.check_output(["rustc", "-vV"], text=True)
    target = next(line.split()[1] for line in rust.splitlines() if line.startswith("host:"))
    packages = {}
    for directory in roots:
        for package in dependencies(directory, target):
            label = package["name"] + " " + package["version"]
            packages[label] = package

    print("Third-party Rust dependencies of Dingo", component, "on", target)
    print("Sources and declared licenses\n")
    by_text = defaultdict(list)
    for label, package in sorted(packages.items()):
        if package["source"].startswith("registry+"):
            source = "https://crates.io/crates/{name}/{version}/download".format(**package)
        else:
            source = package["source"]
        print(label, " | ", package["license"] or "see upstream license", " | ", source)
        for notice in set(notices(package)):
            if notice:
                by_text[notice].append(label)
    for notice, labels in sorted(by_text.items(), key=lambda pair: (pair[1], pair[0])):
        print("\n" + "=" * 72)
        print(", ".join(labels) + "\n")
        print(notice)


if __name__ == "__main__":
    main()

