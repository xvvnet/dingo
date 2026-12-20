#!/usr/bin/env python3
"""Stage an isolated, checksum-verified iOS-only patch of nsh-platform-apple.

Extracts the locked `nsh-platform-apple` `.crate` tarball from Cargo's local
registry cache (never mutating the global Cargo registry or tracked repo
manifests/lockfiles), verifies its SHA-256 against
`platform/ios/DingoIOSRuntime/Cargo.lock`, applies the iOS-only locale patch
that removes `NSUserDefaults.standardUserDefaults().dictionaryForKey("AppleICUDateFormatStrings")`
while preserving `NSDateFormatter`, and emits a staged `Cargo.toml` + `Cargo.lock`
that builds cleanly with `cargo build --release --locked`.

NSH 0.10.0 and 0.10.1 read a system preference outside the app's defaults
domain. The upstream implementation is in crates/nsh-platform-apple/src/locale.rs
at https://github.com/longbridge/nsh/commit/ec37beb46d8571a2024846fdf6a5d96b9d3b92de.
Retire this overlay when the locked runtime uses only public formatter APIs
and the linked app and tunnel both pass verify-bundle.py without the patch.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import posixpath
import re
import shutil
import subprocess
import sys
import tarfile


CRATE_NAME = "nsh-platform-apple"
EXPECTED_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
PATCH_REL_PATH = Path("platform/ios/Patches/nsh-platform-apple-ios-locale.patch")
RUNTIME_REL_DIR = Path("platform/ios/DingoIOSRuntime")
NATIVE_REL_DIR = Path("ext/dingo-native")

LOCK_PACKAGE_RE = re.compile(
    r'(\[\[package\]\]\nname = "nsh-platform-apple"\nversion = "([^"]+)"\n)'
    r'source = "([^"]+)"\nchecksum = "([0-9a-f]{64})"\n'
)


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_locked_crate(lock_text):
    matches = list(LOCK_PACKAGE_RE.finditer(lock_text))
    if len(matches) != 1:
        raise ValueError(
            f"Expected exactly 1 locked {CRATE_NAME} entry in Cargo.lock, found {len(matches)}"
        )
    match = matches[0]
    version, source, checksum = match.group(2), match.group(3), match.group(4)
    if source != EXPECTED_SOURCE:
        raise ValueError(f"Unexpected {CRATE_NAME} registry source: {source!r}")
    return match, version, checksum


def find_cached_crate(cargo_home, version, expected_sha):
    cache_root = Path(cargo_home) / "registry" / "cache"
    archive_name = f"{CRATE_NAME}-{version}.crate"
    if not cache_root.is_dir():
        return None
    for candidate in sorted(cache_root.glob(f"*/{archive_name}")):
        if candidate.is_file() and not candidate.is_symlink():
            if sha256_file(candidate) == expected_sha:
                return candidate
    return None


def ensure_cached_crate(repo_root, cargo_home, version, expected_sha, target, allow_fetch=True):
    found = find_cached_crate(cargo_home, version, expected_sha)
    if found is not None:
        return found
    if not allow_fetch:
        raise FileNotFoundError(
            f"Locked {CRATE_NAME}-{version}.crate (sha256={expected_sha}) not found in {cargo_home}/registry/cache"
        )
    manifest = Path(repo_root) / RUNTIME_REL_DIR / "Cargo.toml"
    cmd = ["cargo", "fetch", "--locked", "--manifest-path", str(manifest)]
    if target:
        cmd.extend(["--target", target])
    subprocess.run(cmd, check=True)
    found = find_cached_crate(cargo_home, version, expected_sha)
    if found is None:
        raise FileNotFoundError(
            f"cargo fetch completed, but verified {CRATE_NAME}-{version}.crate (sha256={expected_sha}) "
            f"was not found in {cargo_home}/registry/cache"
        )
    return found


def safe_extract_crate(crate_archive, dest_parent, expected_root_dir):
    expected_prefix = expected_root_dir + "/"
    with tarfile.open(crate_archive, "r:gz") as archive:
        members = archive.getmembers()
        for member in members:
            norm = posixpath.normpath(member.name)
            if member.name.startswith("/") or norm == ".." or norm.startswith("../"):
                raise ValueError(f"Unsafe tar member path: {member.name!r}")
            if norm != expected_root_dir and not norm.startswith(expected_prefix):
                raise ValueError(f"Unexpected tar member outside {expected_root_dir}: {member.name!r}")
            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                raise ValueError(f"Refusing non-regular tar member: {member.name!r}")
        archive.extractall(dest_parent, members=members)


def build_staged_toml(orig_toml, repo_root, stage_dir, patched_dir):
    runtime_lib = Path(repo_root) / RUNTIME_REL_DIR / "src" / "lib.rs"
    native_dir = Path(repo_root) / NATIVE_REL_DIR

    rel_lib = os.path.relpath(runtime_lib, stage_dir).replace(os.sep, "/")
    rel_native = os.path.relpath(native_dir, stage_dir).replace(os.sep, "/")
    rel_patch = os.path.relpath(patched_dir, stage_dir).replace(os.sep, "/")

    staged_toml, lib_count = re.subn(
        r'(\[lib\]\nname = "dingo_ios_runtime"\n)',
        rf'\1path = "{rel_lib}"\n',
        orig_toml,
        count=1,
    )
    if lib_count != 1:
        raise ValueError("Could not locate [lib] name = \"dingo_ios_runtime\" in DingoIOSRuntime/Cargo.toml")

    native_needle = 'dingo-native = { path = "../../../ext/dingo-native" }'
    if native_needle not in staged_toml:
        raise ValueError("Could not locate dingo-native path dependency in DingoIOSRuntime/Cargo.toml")
    staged_toml = staged_toml.replace(
        native_needle,
        f'dingo-native = {{ path = "{rel_native}" }}',
        1,
    )

    if "[patch.crates-io]" in staged_toml:
        raise ValueError("DingoIOSRuntime/Cargo.toml already defines [patch.crates-io]")

    staged_toml = staged_toml.rstrip("\n") + (
        "\n\n[patch.crates-io]\n"
        f'{CRATE_NAME} = {{ path = "{rel_patch}" }}\n'
    )
    return staged_toml


def verify_patched_locale(patched_dir):
    locale_rs = Path(patched_dir) / "src" / "locale.rs"
    text = locale_rs.read_text(encoding="utf-8")
    for forbidden in ("NSUserDefaults", "standardUserDefaults", "AppleICUDateFormatStrings"):
        if forbidden in text:
            raise ValueError(f"Patched {locale_rs} still references {forbidden}")
    if "NSDateFormatter" not in text:
        raise ValueError(f"Patched {locale_rs} unexpectedly lost NSDateFormatter")


def stage_ios_runtime(
    repo_root,
    stage_dir,
    *,
    target="aarch64-apple-ios",
    cargo_home=None,
    allow_fetch=True,
):
    repo_root = Path(repo_root).resolve()
    stage_dir = Path(stage_dir).resolve()
    runtime_dir = repo_root / RUNTIME_REL_DIR
    toml_path = runtime_dir / "Cargo.toml"
    lock_path = runtime_dir / "Cargo.lock"
    patch_path = repo_root / PATCH_REL_PATH

    for required in (toml_path, lock_path, patch_path):
        if not required.is_file() or required.is_symlink():
            raise FileNotFoundError(f"Required iOS runtime patch input missing: {required}")

    lock_text = lock_path.read_text(encoding="utf-8")
    orig_toml = toml_path.read_text(encoding="utf-8")
    match, version, expected_sha = parse_locked_crate(lock_text)

    if cargo_home is None:
        cargo_home = Path(os.environ.get("CARGO_HOME") or (Path.home() / ".cargo")).resolve()
    else:
        cargo_home = Path(cargo_home).resolve()

    crate_archive = ensure_cached_crate(
        repo_root, cargo_home, version, expected_sha, target, allow_fetch=allow_fetch
    )

    patched_dir = stage_dir / "patched" / f"{CRATE_NAME}-{version}"
    staged_toml_path = stage_dir / "Cargo.toml"
    staged_lock_path = stage_dir / "Cargo.lock"
    stamp_path = stage_dir / ".stage-stamp.json"

    expected_stamp = {
        "crate": CRATE_NAME,
        "version": version,
        "crate_sha256": expected_sha,
        "toml_sha256": sha256_file(toml_path),
        "lock_sha256": sha256_file(lock_path),
        "patch_sha256": sha256_file(patch_path),
        "script_sha256": sha256_file(Path(__file__).resolve()),
        "repo_root": str(repo_root),
        "stage_dir": str(stage_dir),
    }

    if (
        stamp_path.is_file()
        and patched_dir.is_dir()
        and staged_toml_path.is_file()
        and staged_lock_path.is_file()
    ):
        try:
            current_stamp = json.loads(stamp_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            current_stamp = None
        if current_stamp == expected_stamp:
            verify_patched_locale(patched_dir)
            return staged_toml_path

    if stage_dir.is_symlink():
        raise ValueError(f"Refusing symlink stage directory: {stage_dir}")
    stage_dir.mkdir(parents=True, exist_ok=True)

    patched_parent = patched_dir.parent
    if patched_parent.exists():
        shutil.rmtree(patched_parent)
    patched_parent.mkdir(parents=True, exist_ok=True)

    safe_extract_crate(crate_archive, patched_parent, f"{CRATE_NAME}-{version}")

    # Apply the iOS-only locale patch cleanly against the locked upstream source.
    # Scrub ambient git env vars and cap directory discovery at patched_dir so git apply
    # never resolves paths relative to the enclosing Dingo repository.
    git_env = {
        k: v
        for k, v in os.environ.items()
        if k not in (
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_INDEX_FILE",
            "GIT_COMMON_DIR",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        )
    }
    git_env["GIT_CEILING_DIRECTORIES"] = str(patched_parent)
    subprocess.run(["git", "apply", "--check", str(patch_path)], cwd=patched_dir, env=git_env, check=True)
    subprocess.run(["git", "apply", str(patch_path)], cwd=patched_dir, env=git_env, check=True)
    verify_patched_locale(patched_dir)

    staged_toml = build_staged_toml(orig_toml, repo_root, stage_dir, patched_dir)
    staged_lock = lock_text[: match.start()] + match.group(1) + lock_text[match.end() :]

    staged_toml_path.write_text(staged_toml, encoding="utf-8")
    staged_lock_path.write_text(staged_lock, encoding="utf-8")
    stamp_path.write_text(json.dumps(expected_stamp, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return staged_toml_path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", default=".", help="Repository root directory")
    parser.add_argument("--stage-dir", required=True, help="Output directory for staged runtime manifest and patched crate")
    parser.add_argument("--target", default="aarch64-apple-ios", help="Rust target triple for optional cargo fetch")
    parser.add_argument("--no-fetch", action="store_true", help="Fail instead of running cargo fetch if crate is not cached")
    args = parser.parse_args(argv)

    manifest = stage_ios_runtime(
        args.repo_root,
        args.stage_dir,
        target=args.target,
        allow_fetch=not args.no_fetch,
    )
    print(manifest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
