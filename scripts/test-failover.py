"""Verify an encrypted fallback group feeding the same SOCKS5 exit on macOS."""

import argparse
import ctypes
import json
import os
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.request
from contextlib import ExitStack
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


ENGINE = Path(__file__).resolve().parents[1] / "target/engine"
LOOPBACK = "127.0.0.1"


class Endpoint(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204)
        self.end_headers()

    do_HEAD = do_GET

    def log_message(self, *args):
        pass


def load_engine(root):
    library = root / "meow.dylib"
    flags = (ENGINE / "link-flags.txt").read_text().split()
    env = os.environ.copy()
    env.pop("LIBRARY_PATH", None)
    env.pop("CPATH", None)
    subprocess.run(
        ["xcrun", "clang", "-dynamiclib", "-Wl,-u,_meow_engine_start",
         str(ENGINE / "libmeow_core.a"), *flags, "-o", str(library)],
        env=env, check=True,
    )
    core = ctypes.CDLL(str(library))
    core.meow_core_last_error.restype = ctypes.c_char_p
    core.meow_core_init()
    core.meow_core_set_home_dir(os.fsencode(root))
    return core


def start_peer(cleanup, root, executable, inbound):
    tag = inbound["tag"]
    config = root / (tag + ".json")
    config.write_text(json.dumps({"inbounds": [inbound], "outbounds": [{"type": "direct"}]}))
    output = cleanup.enter_context((root / (tag + ".log")).open("w"))
    peer = subprocess.Popen(
        [executable, "run", "-c", str(config)], cwd=root,
        stdout=output, stderr=subprocess.STDOUT,
    )

    def stop():
        if peer.poll() is None:
            peer.terminate()
            try:
                peer.wait(timeout=3)
            except subprocess.TimeoutExpired:
                peer.kill()
                peer.wait()

    cleanup.callback(stop)
    return stop


def verify_request(port, endpoint):
    # macOS curl sends a plain HTTP request through meow's local mixed listener.
    result = subprocess.run(
        ["/usr/bin/curl", "-q", "--silent", "--max-time", "4", "--noproxy", "",
         "--proxy", f"socks5h://{LOOPBACK}:{port}", "--output", "/dev/null",
         "--write-out", "%{http_code}", endpoint], text=True, capture_output=True,
    )
    return result.returncode == 0 and result.stdout == "204"


def verify_route(root, tag, exit_port, target_port):
    # Verify both actual peers. A successful DIRECT request would also return 204.
    for peer, port in [(tag, exit_port), ("exit", target_port)]:
        lines = (root / (peer + ".log")).read_text().splitlines()
        matches = [line for line in lines if f"inbound connection to {LOOPBACK}:{port}" in line]
        expected = 2 if peer == "exit" and tag == "hysteria2" else 1
        if len(matches) < expected:
            raise RuntimeError(f"{peer} did not receive the expected connection to port {port}")


def published_profile(server, root, primary, backup, exit_port, probe_port, password):
    """Route this test through the management API and a disposable client account."""
    admin = secrets.token_urlsafe(36)
    login_password = secrets.token_urlsafe(24)
    account = {"email": "failover@dingo.test", "password": login_password}
    data = root / "server"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(path, payload, token=admin, method="POST"):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = "Bearer " + token
        body = None if payload is None else json.dumps(payload).encode()
        req = urllib.request.Request(url + path, data=body, headers=headers, method=method)
        with opener.open(req, timeout=8) as response:
            return json.load(response)

    nodes = [
        dict(name=name, type=kind, server=LOOPBACK, port=port, password=password,
             sni="localhost", skipCertVerify=True)
        for name, kind, port in [("Primary", "anytls", primary), ("Secondary", "hysteria2", backup)]
    ]
    nodes.append(dict(name="Exit", type="socks5", server=LOOPBACK, port=exit_port, dialerProxy="Entry"))
    config = dict(
        nodes=nodes,
        groups=[dict(name="Entry", type="fallback", proxies=["Primary", "Secondary"],
                     url=f"http://{LOOPBACK}:{probe_port}/probe", interval=1)],
        ruleSets=[dict(name="Loopback", type="inline", behavior="ipcidr", payload=["127.0.0.1/32"])],
        rules=[dict(type="RULE-SET", value="Loopback", target="Exit", noResolve=True)],
        fallback="REJECT",
        ipv6=False,
    )
    command = [str(server), "--data-dir", str(data), "serve", "--bind", f"{LOOPBACK}:0"]
    with subprocess.Popen(command, env=dict(os.environ, DINGO_ADMIN_TOKEN=admin),
                          stdout=subprocess.PIPE, text=True) as process:
        try:
            announcement = process.stdout.readline().strip()
            if not announcement.startswith(f"dingo-server listening on http://{LOOPBACK}:"):
                raise RuntimeError("Control service did not start on loopback")
            url = announcement.split()[-1]
            request("/admin/api/users", account)
            draft = request("/admin/api/config", {"version": 0, "config": config}, method="PUT")
            preview = request("/admin/api/config/preview", {"config": config})
            request("/admin/api/config/publish", {"version": draft["version"], "emails": [account["email"]]})
            client = request("/v1/login", dict(account, deviceId="failover-test"), None)
            profile = request("/v1/config", None, client["token"], "GET")
            if profile["yaml"] != preview["yaml"] or not profile["signature"]:
                raise RuntimeError("Delivered profile did not match the preview")
            print("PASS  management draft → preview → publish → client profile")
            return profile["yaml"]
        finally:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()


def exercise(executable, root, cleanup, server=None):
    core = load_engine(root)
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=localhost", "-keyout", "key.pem", "-out", "cert.pem"],
        cwd=root, check=True, stderr=subprocess.PIPE,
    )
    password = secrets.token_hex(24)
    probe = cleanup.enter_context(ThreadingHTTPServer((LOOPBACK, 0), Endpoint))
    target = cleanup.enter_context(ThreadingHTTPServer((LOOPBACK, 0), Endpoint))
    for endpoint in (probe, target):
        threading.Thread(target=endpoint.serve_forever, daemon=True).start()
        cleanup.callback(endpoint.shutdown)

    # Reserve all ports together to avoid duplicates across temporary listeners.
    with ExitStack() as ports:
        def reserve(kind=socket.SOCK_STREAM):
            sock = ports.enter_context(socket.socket(type=kind))
            sock.bind((LOOPBACK, 0))
            return sock.getsockname()[1]

        mixed, dns, primary, backup, exit_port = (
            reserve(), reserve(socket.SOCK_DGRAM), reserve(), reserve(socket.SOCK_DGRAM), reserve()
        )

    stop_peer = {}
    for kind, port in [("anytls", primary), ("hysteria2", backup), ("socks", exit_port)]:
        tag = "exit" if kind == "socks" else kind
        inbound = dict(type=kind, tag=tag, listen=LOOPBACK, listen_port=port)
        if kind != "socks":
            inbound["users"] = [dict(name="test", password=password)]
            inbound["tls"] = dict(enabled=True, server_name="localhost",
                                  key_path="key.pem", certificate_path="cert.pem")
        stop_peer[tag] = start_peer(cleanup, root, executable, inbound)

    # The self-signed certificate and skip-cert-verify exist only in the loopback test.
    yaml = f"""mode: rule
log-level: error
proxies:
  - name: Primary
    type: anytls
    server: {LOOPBACK}
    port: {primary}
    password: "{password}"
    sni: localhost
    skip-cert-verify: true
  - name: Secondary
    type: hysteria2
    server: {LOOPBACK}
    port: {backup}
    password: "{password}"
    sni: localhost
    skip-cert-verify: true
  - name: Exit
    type: socks5
    server: {LOOPBACK}
    port: {exit_port}
    dialer-proxy: Entry
proxy-groups:
  - name: Entry
    type: fallback
    proxies: [Primary, Secondary]
    url: http://{LOOPBACK}:{probe.server_port}/probe
    interval: 1
    lazy: false
rules:
  - MATCH,Exit
"""
    if server:
        yaml = published_profile(server, root, primary, backup, exit_port, probe.server_port, password)
    patched = ctypes.create_string_buffer(65536)
    size = core.meow_patch_config(yaml.encode(), mixed, 0, dns, patched, len(patched))
    if size < 0 or size >= len(patched):
        raise RuntimeError(core.meow_core_last_error())
    config = root / "engine.yaml"
    config.write_bytes(patched.value)
    if core.meow_engine_start(os.fsencode(config)) != 0:
        raise RuntimeError(core.meow_core_last_error())
    cleanup.callback(core.meow_engine_stop)
    for tag in ("anytls", "hysteria2"):
        time.sleep(2)  # Allow two scheduled probes to observe the current group.
        deadline = time.monotonic() + 10
        while not verify_request(mixed, f"http://{LOOPBACK}:{target.server_port}/test"):
            if time.monotonic() >= deadline:
                raise RuntimeError(f"No response through {tag} and SOCKS5")
            time.sleep(0.25)
        verify_route(root, tag, exit_port, target.server_port)
        print(f"PASS  {tag} → SOCKS5 → HTTP 204")
        stop_peer[tag]()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sing-box", default="sing-box", help="Local test peer executable")
    parser.add_argument("--server", type=Path, help="Exercise profiles published by this dingo-server binary")
    args = parser.parse_args()
    binary = shutil.which(args.sing_box)
    if not binary:
        parser.error("Supply a sing-box executable with --sing-box")
    with tempfile.TemporaryDirectory(prefix="dingo-failover-") as directory, ExitStack() as stack:
        exercise(str(Path(binary).resolve()), Path(directory), stack, args.server)
