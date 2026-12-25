"""Check the exact meow-rs sources Cargo resolved for each Dingo engine."""

import argparse
from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
REQUIRED = {"meow-config", "meow-tunnel", "meow-lwip", "meow-dns"}


def check_lock(path, version, revision):
    # Cargo emits each package's scalar metadata before its dependency list.
    # Read just those fields so the Apple build also works with system Python 3.9.
    seen = set()
    for block in path.read_text(encoding="utf-8").split("[[package]]")[1:]:
        fields = dict(re.findall(r'^(name|version|source) = "([^"\n]+)"', block, re.M))
        name = fields.get("name", "")
        if not name.startswith("meow-") or name == "meow-ios-ffi":
            continue
        source = fields.get("source", "")
        # Vendored in engine/meow-config, so Cargo records no source for it.
        if name == "meow-config" and not source:
            if fields.get("version") != version:
                raise ValueError(f"{path}: engine/meow-config must be meow-rs {version}")
            seen.add(name)
            continue
        repo = source.partition("?")[0].partition("#")[0].removesuffix(".git")
        if (repo != "git+https://github.com/meow-rs/meow-rs"
                or source.partition("#")[2] != revision or fields.get("version") != version):
            raise ValueError(f"{path}: {name} must use meow-rs {version} at {revision}")
        seen.add(name)
    missing = REQUIRED - seen
    if missing:
        raise ValueError(f"{path}: missing {', '.join(sorted(missing))}")
    print(f"{path}: {len(seen)} meow-rs crates at {version} ({revision[:12]})")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("locks", nargs="+", type=Path, help="Cargo.lock files after platform patches")
    args = parser.parse_args()
    pins = (ROOT / "engine/pin.env").read_text(encoding="utf-8")
    tag = re.search(r'^MEOW_RS_TAG="v(\d+\.\d+\.\d+)"$', pins, re.M)
    revision = re.search(r'^MEOW_RS_COMMIT="([a-f0-9]{40})"$', pins, re.M)
    if not tag or not revision:
        parser.error("missing or invalid meow-rs pin in engine/pin.env")
    for lock in args.locks:
        check_lock(lock, tag[1], revision[1])


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(str(error))
