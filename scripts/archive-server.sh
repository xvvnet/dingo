#!/bin/bash
# Extract the exact server and license notices tested in a local Docker image.
set -euo pipefail
cd "$(dirname "$0")/.."
image=${1:?usage: archive-server.sh IMAGE [OUTPUT_DIRECTORY]}
out=${2:-target/release-feed}
version=$(python3 -c 'import json; print(json.load(open("nsh.json"))["version"])')
arch=$(docker image inspect "$image" --format '{{.Architecture}}')
case "$arch" in
    amd64|arm64) ;;
    *) echo "Unsupported architecture: $arch" >&2; exit 1 ;;
esac
mkdir -p "$out"
work=$(mktemp -d "$out/.dingo-server.XXXXXXXX")
cid=
cleanup() {
    if [[ -n "$cid" ]]; then docker rm -v "$cid" >/dev/null || true; fi
    rm -rf "$work"
}
trap cleanup EXIT

platform="linux/$arch"
docker run --rm --platform "$platform" "$image" --version | grep -Fx "dingo-server $version"
cid=$(docker create --platform "$platform" "$image")
docker cp "$cid:/usr/local/bin/dingo-server" "$work/dingo-server"
docker cp "$cid:/usr/share/doc/dingo-server/THIRD_PARTY_NOTICES.txt" "$work/THIRD_PARTY_NOTICES.txt"
docker cp "$cid:/usr/share/doc/dingo-server/LICENSE" "$work/LICENSE"
python3 - "$work" <<'PY'
from pathlib import Path
import sys
import tarfile

root = Path(sys.argv[1])
def public_owner(entry):
    entry.uid = entry.gid = 0
    entry.uname = entry.gname = "root"
    return entry

with tarfile.open(root / "bundle.tar.gz", "w:gz") as archive:
    for name in ("dingo-server", "LICENSE", "THIRD_PARTY_NOTICES.txt"):
        archive.add(root / name, arcname=name, filter=public_owner)
PY
mv "$work/bundle.tar.gz" "$out/dingo-server-$version-linux-$arch.tar.gz"
