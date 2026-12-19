"""Smoke test a local image with disposable credentials and a private volume."""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import subprocess
import time
from urllib.error import HTTPError
from urllib.request import build_opener, ProxyHandler, Request

ROOT = Path(__file__).resolve().parents[1]
HTTP = build_opener(ProxyHandler({}))


def docker(*args, **env):
    return subprocess.check_output(
        ["docker", *args], env={**os.environ, **env}, timeout=60, text=True
    ).strip()


@contextmanager
def running(image, volume, **env):
    flags = [option for key in env for option in ("-e", key)]
    cid = docker("run", "-d", "-p", "127.0.0.1::8787", "-v", f"{volume}:/data",
                 *flags, image, **env)
    try:
        url = "http://" + docker("port", cid, "8787/tcp")
        for _ in range(150):
            try:
                with HTTP.open(url + "/healthz", timeout=2) as response:
                    if json.load(response)["status"] == "ok":
                        break
            except OSError:
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("Container did not become healthy")
        yield url, docker("exec", cid, "dingo-server", "key", "show")
        docker("stop", "--time", "10", cid)
        assert docker("inspect", "--format", "{{.State.ExitCode}}", cid) == "0"
    finally:
        docker("rm", "--force", cid)


def check(image):
    config = json.loads(docker("image", "inspect", image, "--format", "{{json .Config}}"))
    assert config["User"].split(":")[0] not in ("", "0", "root")
    assert not any(v.startswith("DINGO_ADMIN_TOKEN=") for v in config["Env"])
    volume = docker("volume", "create", "dingo-check-" + secrets.token_hex(8))
    token = secrets.token_hex(32)
    public_url = "https://control.example.org"
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
    settings = dict(DINGO_ADMIN_TOKEN=token, DINGO_PUBLIC_URL=public_url)
    try:
        with running(image, volume) as (url, expected_key):
            try:
                HTTP.open(url + "/admin/", timeout=3).close()
            except HTTPError as err:
                assert err.code == 404
            else:
                raise AssertionError("Admin enabled without a token")
        with running(image, volume, **settings) as (url, key):
            assert key == expected_key
            for path, asset in [
                ("/admin/", "admin-ui/dist/index.html"),
                ("/admin/assets/admin.js", "admin-ui/dist/assets/admin.js"),
                ("/admin/assets/admin.css", "admin-ui/dist/assets/admin.css"),
                ("/admin/legacy/", "admin/index.html"),
                ("/admin/editor.js", "admin/editor.js"),
            ]:
                with HTTP.open(url + path, timeout=5) as response:
                    assert response.read() == (ROOT / asset).read_bytes()
            with HTTP.open(Request(url + "/admin/api/service", headers=headers), timeout=5) as response:
                info = json.load(response)
                assert info["publicKey"] == key and info["publicUrl"] == public_url
            account = {"email": "smoke@example.org", "password": secrets.token_hex(16)}
            with HTTP.open(Request(url + "/admin/api/users", json.dumps(account).encode(), headers),
                           timeout=10) as response:
                assert response.status in (200, 201)
        with running(image, volume, **settings) as (url, key):
            assert key == expected_key
            with HTTP.open(Request(url + "/admin/api/users", headers=headers), timeout=5) as response:
                assert [u["email"] for u in json.load(response)["users"]] == [account["email"]]
    finally:
        docker("volume", "rm", volume)
    print("Verified HTTP, embedded admin, service discovery, account and signing key persistence.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    check(parser.parse_args().image)

