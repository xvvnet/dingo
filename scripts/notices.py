"""Collect Rust dependency notices from the locked native target for distribution."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import subprocess

REPO_ROOT = Path(__file__).resolve().parent.parent
LICENSE_PREFIXES = ("license", "licence", "notice", "copying", "copyright")
SKIP_DIRS = {
    ".git", "test", "tests", "testing", "bench", "benches", "benchmark", "benchmarks",
    "example", "examples", "doc", "docs", "fuzz", "html5lib-tests", "xml5lib-tests",
    "target",
}
NON_LICENSE_SUFFIXES = {
    ".rs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".m", ".mm", ".swift",
    ".py", ".sh", ".js", ".ts", ".tsx", ".go", ".java", ".rb", ".pl", ".cmake",
    ".json", ".toml", ".yaml", ".yml", ".xml", ".lock", ".in", ".am", ".ac",
    ".png", ".jpg", ".svg", ".wasm", ".a", ".o", ".so", ".dylib", ".dll", ".zst",
}


def read_pin_env():
    pins = {}
    pin_file = REPO_ROOT / "engine" / "pin.env"
    if not pin_file.is_file():
        return pins
    for raw in pin_file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        pins[key.strip()] = val.strip().strip('"').strip("'")
    return pins


def find_repo_root(directory):
    for candidate in (directory, *directory.parents):
        if (candidate / ".git").exists() or (candidate / ".cargo-ok").is_file():
            return candidate
    return None


def license_files_in_dir(directory):
    paths = set()
    if not directory.is_dir():
        return paths
    for p in directory.iterdir():
        if p.is_symlink() or not p.is_file():
            continue
        low = p.name.lower()
        if low.startswith(LICENSE_PREFIXES) and p.suffix.lower() not in NON_LICENSE_SUFFIXES:
            paths.add(p)
    return paths


def nested_license_files(root_dir):
    paths = set()

    def walk(directory):
        for p in sorted(directory.iterdir()):
            if p.is_symlink():
                continue
            low = p.name.lower()
            if p.is_dir():
                if low in SKIP_DIRS:
                    continue
                walk(p)
            elif p.is_file():
                if low.startswith(LICENSE_PREFIXES) and p.suffix.lower() not in NON_LICENSE_SUFFIXES:
                    paths.add(p)

    walk(root_dir)
    return paths


def dependencies(directory, target, *, include_engine_root=False):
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
        if package["id"] not in used:
            continue
        if package["source"]:
            yield package
        elif package["name"] == "meow-config":
            yield _vendored_meow_config(package)
        elif include_engine_root and package["name"] == "meow-ios-ffi":
            yield _meow_ios_package(package)


def _vendored_meow_config(package):
    # engine/meow-config: pinned upstream sources with Dingo changes.
    pins = read_pin_env()
    return {**package, "source": f"git+{pins['MEOW_RS_REPO'].rstrip('/')}#{pins['MEOW_RS_COMMIT']}"}


def _meow_ios_package(package):
    manifest_dir = Path(package["manifest_path"]).parent
    checkout_root = find_repo_root(manifest_dir)
    pins = read_pin_env()
    repo = pins.get("MEOW_IOS_REPO", "https://github.com/meow-rs/meow-ios.git")
    commit = pins.get("MEOW_IOS_COMMIT", "")
    if checkout_root and (checkout_root / ".git").exists():
        try:
            head = subprocess.check_output(
                ["git", "-C", str(checkout_root), "rev-parse", "HEAD"],
                text=True,
            ).strip()
            if head:
                commit = head
        except (OSError, subprocess.CalledProcessError):
            pass
    source = f"git+{repo}#{commit}" if commit else f"git+{repo}"
    version = commit[:12] if commit else package["version"]
    return {
        "name": "meow-ios",
        "version": version,
        "license": package["license"] or "MIT",
        "license_file": package["license_file"],
        "manifest_path": package["manifest_path"],
        "source": source,
    }


def apache_license_text():
    path = REPO_ROOT / "LICENSE"
    if not path.is_file() or path.is_symlink():
        return ""
    text = path.read_text(encoding="utf-8", errors="replace").strip()
    return text if "Apache License" in text and "Version 2.0" in text else ""


def notices(package):
    directory = Path(package["manifest_path"]).parent
    paths = nested_license_files(directory)
    if package.get("license_file"):
        paths.add(directory / package["license_file"])
    source = package.get("source") or ""
    if source.startswith("git+"):
        repo_root = find_repo_root(directory)
        if repo_root and repo_root != directory:
            paths.update(license_files_in_dir(repo_root))

    found_own_top_level = bool(license_files_in_dir(directory)) or bool(package.get("license_file"))
    texts = []
    for path in sorted(paths):
        if path.is_file() and not path.is_symlink():
            text = path.read_text(encoding="utf-8", errors="replace").strip()
            if text:
                texts.append(text)

    # Registry NSH crates declare Apache-2.0 without shipping a root LICENSE file.
    if not found_own_top_level and package.get("license") == "Apache-2.0":
        apache = apache_license_text()
        if apache:
            texts.append(apache)

    return texts


def default_host_target():
    rust = subprocess.check_output(["rustc", "-vV"], text=True)
    return next(line.split()[1] for line in rust.splitlines() if line.startswith("host:"))


def resolve_roots(component, engine_dir=None):
    if component == "server":
        return [Path("server")]
    if component == "windows-service":
        return [Path("platform/windows")]
    if component == "windows-client":
        client = Path(".nsh/rust-describe/windows-app")
        if not (client / "Cargo.toml").is_file():
            client = Path(".nsh/rust/windows-app")
        return [client]
    if component in ("ios-client", "ios-engine", "ios"):
        ios_client_roots = [
            Path("platform/ios/DingoIOSRuntime"),
            Path("crates/dingo-tunnel-control"),
        ]
        ios_engine = Path(engine_dir) if engine_dir else Path(
            "target/ios/engine/src/meow-ios/core/rust/meow-ios-ffi"
        )
        return {
            "ios-client": ios_client_roots,
            "ios-engine": [ios_engine],
            "ios": [*ios_client_roots, ios_engine],
        }[component]

    # A fresh nsh package checkout may only contain the release workspace.
    client = Path(".nsh/rust-describe/macos-app")
    if not (client / "Cargo.toml").is_file():
        client = Path(".nsh/rust/macos-app")
    engine = Path(engine_dir) if engine_dir else Path(
        "target/engine/src/meow-ios/core/rust/meow-ios-ffi"
    )
    return {"client": [client], "engine": [engine], "macos": [client, engine]}[component]


def _verify_engine_pins(component, packages):
    if component not in ("engine", "macos", "ios-engine", "ios"):
        return
    pins = read_pin_env()
    repo = (pins.get("MEOW_RS_REPO") or "").rstrip("/")
    tag = (pins.get("MEOW_RS_TAG") or "").strip()
    commit = (pins.get("MEOW_RS_COMMIT") or "").strip()
    if not (repo and tag and commit):
        return
    expected_version = tag.lstrip("v")
    repo_prefix = f"git+{repo}"
    matched = 0
    for package in packages.values():
        source = package.get("source") or ""
        if not source.startswith(repo_prefix):
            continue
        matched += 1
        if package.get("version") != expected_version or not source.endswith(f"#{commit}"):
            raise SystemExit(
                f"error: {component} notices found {package['name']} {package['version']} "
                f"({source}), expected meow-rs {expected_version} ({commit}) per engine/pin.env"
            )
    if matched == 0:
        raise SystemExit(
            f"error: {component} notices found no crates from {repo} matching engine/pin.env"
        )


def collect_notices(component, target, roots):
    include_engine_root = component in ("engine", "macos", "ios-engine", "ios")
    packages = {}
    for directory in roots:
        for package in dependencies(directory, target, include_engine_root=include_engine_root):
            label = package["name"] + " " + package["version"]
            packages[label] = package
    _verify_engine_pins(component, packages)

    lines = [
        f"Third-party Rust dependencies of Dingo {component} on {target}",
        "Sources and declared licenses\n",
    ]
    by_text = defaultdict(list)
    for label, package in sorted(packages.items()):
        if package["source"].startswith("registry+"):
            source = "https://crates.io/crates/{name}/{version}/download".format(**package)
        else:
            source = package["source"]
        lines.append(f"{label}  |  {package['license'] or 'see upstream license'}  |  {source}")
        for notice in sorted(set(notices(package))):
            by_text[notice].append(label)
    for notice, labels in sorted(by_text.items(), key=lambda pair: (pair[1], pair[0])):
        lines.append("\n" + "=" * 72)
        lines.append(", ".join(labels) + "\n")
        lines.append(notice)
    if component == "server":
        lines.append("\nEmbedded Dingo Admin dependencies\n")
        lines.append((REPO_ROOT / "admin-ui/dist/admin-notices.md").read_text(encoding="utf-8"))
    return "\n".join(lines) + "\n"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("component", choices=[
        "server", "client", "engine", "macos", "windows-client", "windows-service",
        "ios-client", "ios-engine", "ios",
    ])
    parser.add_argument(
        "--target",
        help="Rust target triple for cargo metadata --filter-platform "
             "(default: aarch64-apple-ios for ios* components, host rustc target otherwise)",
    )
    parser.add_argument(
        "--engine-dir",
        help="Override path to the meow-ios-ffi crate directory",
    )
    args = parser.parse_args(argv)
    target = args.target or (
        "aarch64-apple-ios" if args.component.startswith("ios") else default_host_target()
    )
    roots = resolve_roots(args.component, engine_dir=args.engine_dir)
    print(collect_notices(args.component, target, roots), end="")


if __name__ == "__main__":
    main()
