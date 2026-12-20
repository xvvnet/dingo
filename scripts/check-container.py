"""Smoke test a local image with disposable credentials and a private volume."""

import argparse
from contextlib import contextmanager
from html.parser import HTMLParser
import json
import os
import re
import secrets
import subprocess
import time
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

HTTP = build_opener(ProxyHandler({}))


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


NO_REDIRECT = build_opener(ProxyHandler({}), _NoRedirect())


class AdminIndex(HTMLParser):
    def __init__(self):
        super().__init__()
        self.assets = []

    def handle_starttag(self, tag, attrs):
        assert tag != "style", "Inline style in Admin entrypoint"
        if tag in ("link", "script"):
            url = dict(attrs).get("src" if tag == "script" else "href") or ""
            assert re.fullmatch(r"/admin/assets/[\w.-]+-[\w-]{8}\.\w+", url), url
            self.assets.append(url)


def parse_admin_index(html):
    assert '<div id="root"></div>' in html, "Expected an empty Admin mount point"
    parser = AdminIndex()
    parser.feed(html)
    parser.close()
    for ext in (".js", ".css"):
        assert any(url.endswith(ext) for url in parser.assets), f"Missing Admin {ext} asset"
    return parser.assets


def fetch(opener, target, timeout=5):
    try:
        with opener.open(target, timeout=timeout) as response:
            return response.status, response.headers, response.read()
    except HTTPError as err:
        try:
            body = err.read()
        finally:
            err.close()
        return err.code, err.headers, body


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
            for disabled_path in ("/admin/", "/admin/legacy/", "/admin/editor.js", "/admin/api/service"):
                status, _, _ = fetch(HTTP, url + disabled_path, timeout=3)
                assert status == 404, f"Admin path {disabled_path} enabled without token (got {status})"
        with running(image, volume, **settings) as (url, key):
            assert key == expected_key

            for source in ("/admin", "/admin/legacy", "/admin/legacy/"):
                status, resp_headers, _ = fetch(NO_REDIRECT, url + source)
                assert status in (301, 302, 307, 308), f"{source} returned {status}"
                assert resp_headers.get("Location") == "/admin/"
                assert resp_headers.get("Cache-Control") == "no-store"

            for missing_path in ("/admin/editor.js", "/admin/assets/nonexistent-00000000.js"):
                status, _, _ = fetch(HTTP, url + missing_path)
                assert status == 404, f"Expected 404 for {missing_path}, got {status}"

            status, resp_headers, html_bytes = fetch(HTTP, url + "/admin/")
            assert status == 200, f"Expected 200 for /admin/, got {status}"
            assert (resp_headers.get("Content-Type") or "").lower().startswith("text/html")
            assert resp_headers.get("Cache-Control") == "no-store"
            assert resp_headers.get("X-Content-Type-Options") == "nosniff"
            assert resp_headers.get("X-Frame-Options") == "DENY"
            assert resp_headers.get("Referrer-Policy") == "no-referrer"
            assert resp_headers.get("Access-Control-Allow-Origin") is None
            csp = resp_headers.get("Content-Security-Policy") or ""
            assert "default-src 'self'" in csp
            assert "script-src 'self'" in csp
            assert "style-src 'self'" in csp
            assert "frame-ancestors 'none'" in csp
            assert "unsafe-inline" not in csp

            assets = parse_admin_index(html_bytes.decode("utf-8"))
            for asset_path in assets:
                status, resp_headers, body = fetch(HTTP, url + asset_path)
                assert status == 200, f"Expected 200 for {asset_path}, got {status}"
                assert body, f"Empty asset body for {asset_path}"
                assert resp_headers.get("X-Content-Type-Options") == "nosniff"
                assert resp_headers.get("Access-Control-Allow-Origin") is None
                content_type = (resp_headers.get("Content-Type") or "").lower()
                assert "immutable" in resp_headers.get("Cache-Control", "")
                for ext, mime in ((".js", "javascript"), (".css", "text/css"), (".svg", "image/svg+xml")):
                    if asset_path.endswith(ext):
                        assert mime in content_type, f"Unexpected Content-Type {content_type!r} for {asset_path}"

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
