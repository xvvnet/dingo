"""Validate the optional public defaults in a disposable macOS release checkout."""

import base64
import json
import os
from pathlib import Path
from urllib.parse import urlsplit


def release_pair(url_name, key_name):
    url = os.environ.get(url_name, "")
    key = os.environ.get(key_name, "")
    if not url and not key:
        return None
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.query or parsed.fragment or url.endswith("/")
            or any(c.isspace() for c in url) or parsed.port == 0):
        raise ValueError(f"Supply a public HTTPS URL in {url_name} with no trailing slash")
    if not key or key.strip() != key:
        raise ValueError(f"Supply {key_name} together with {url_name}")
    return {"url": url, "publicKey": key}


operator = release_pair("DINGO_API_URL", "DINGO_CONFIG_KEY")
if operator and len(base64.b64decode(operator["publicKey"], validate=True)) != 32:
    raise ValueError("DINGO_CONFIG_KEY must encode a 32-byte Ed25519 public key")
updater = release_pair("DINGO_UPDATE_URL", "DINGO_UPDATE_KEY")
if updater:
    path = Path("nsh.json")
    app = json.loads(path.read_text(encoding='utf-8'))
    # "runtime": a configured Dingo server may serve the same signed manifest (src/update.ts); the
    # packaged key still verifies it, and without a server the packaged official URL is used.
    app["updater"] = {**updater, "source": "runtime"}
    path.write_text(json.dumps(app, indent=2) + "\n", encoding='utf-8')

