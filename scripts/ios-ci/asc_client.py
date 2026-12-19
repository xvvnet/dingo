#!/usr/bin/env python3
"""Minimal App Store Connect REST API v1 client using stdlib + OpenSSL ES256 JWT."""

import base64
import json
import os
import re
import subprocess
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen


DEFAULT_BASE_URL = "https://api.appstoreconnect.apple.com"
RETRYABLE_STATUSES = {429, 500, 502, 503, 504}


def distribution_group(client, app_id, distribution, external_group):
    internal = distribution == "internal-only"
    name = "Dingo Internal" if internal else external_group.strip()
    group = client.find_beta_group(app_id, name)
    if (group.get("attributes") or {}).get("isInternalGroup") is not internal:
        raise ValueError(f"TestFlight group '{name}' has the wrong or unknown type for {distribution}")
    return group


class AscApiError(RuntimeError):
    """Sanitized App Store Connect API error (never contains tokens or private keys)."""

    def __init__(self, status, method, path, errors=None, message=None):
        self.status = status
        self.method = method
        self.path = path
        self.errors = errors or []
        summary = message or "; ".join(
            part for part in (
                f"{e.get('code', '')}: {e.get('title', '')} ({e.get('detail', '')})".strip(": ()")
                for e in self.errors
            )
            if part
        ) or f"HTTP {status}"
        super().__init__(f"App Store Connect {method} {path} failed (HTTP {status}): {summary}")


def _b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode_p8_pem(raw):
    """Accept raw PEM or base64-encoded PEM PKCS#8 .p8 key bytes without echoing input."""
    text = (raw or "").strip()
    if not text:
        raise ValueError("App Store Connect private key is empty")
    if text.startswith("-----BEGIN "):
        pem = text.replace("\r\n", "\n").replace("\r", "\n")
        if not pem.endswith("\n"):
            pem += "\n"
        decoded = pem.encode("utf-8")
    else:
        compact = "".join(text.split())
        try:
            decoded = base64.b64decode(compact, validate=True)
        except Exception as exc:
            raise ValueError(
                "App Store Connect private key must be raw PEM or valid base64-encoded PEM"
            ) from exc
        decoded = decoded.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
        if not decoded.endswith(b"\n"):
            decoded += b"\n"

    if b"-----BEGIN " not in decoded or b"PRIVATE KEY-----" not in decoded:
        raise ValueError("App Store Connect private key does not contain a valid PEM private key")
    return decoded


def _read_der_length(buf, offset):
    if offset >= len(buf):
        raise ValueError("Truncated DER length")
    first = buf[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    num_bytes = first & 0x7F
    if num_bytes == 0 or num_bytes > 4 or offset + num_bytes > len(buf):
        raise ValueError("Invalid DER length encoding")
    length = int.from_bytes(buf[offset:offset + num_bytes], "big")
    return length, offset + num_bytes


def der_ecdsa_to_raw(der, size=32):
    """Convert ASN.1 DER ECDSA signature SEQUENCE(INTEGER r, INTEGER s) to raw r||s."""
    if not der or der[0] != 0x30:
        raise ValueError("Invalid DER ECDSA signature: expected SEQUENCE")
    seq_len, pos = _read_der_length(der, 1)
    if pos + seq_len != len(der):
        raise ValueError("Invalid DER ECDSA signature: sequence length mismatch")

    parts = []
    for _ in range(2):
        if pos >= len(der) or der[pos] != 0x02:
            raise ValueError("Invalid DER ECDSA signature: expected INTEGER")
        int_len, pos = _read_der_length(der, pos + 1)
        if int_len <= 0 or pos + int_len > len(der):
            raise ValueError("Invalid DER ECDSA signature: integer out of bounds")
        val = der[pos:pos + int_len]
        pos += int_len
        while len(val) > 1 and val[0] == 0x00:
            val = val[1:]
        if len(val) > size:
            raise ValueError(f"ECDSA integer larger than {size} bytes")
        parts.append(val.rjust(size, b"\x00"))

    if pos != len(der):
        raise ValueError("Invalid DER ECDSA signature: trailing bytes")
    return parts[0] + parts[1]


def es256_jwt(key_id, issuer_id, pem_bytes, *, now=None, lifetime=600):
    """Create a short-lived ES256 App Store Connect API JWT using OpenSSL."""
    key_id = (key_id or "").strip()
    issuer_id = (issuer_id or "").strip()
    if not key_id or not issuer_id:
        raise ValueError("App Store Connect key ID and issuer ID are required")
    if not (1 <= lifetime <= 1200):
        raise ValueError("App Store Connect JWT lifetime must be between 1 and 1200 seconds")

    iat = int(time.time()) if now is None else int(now)
    exp = iat + int(lifetime)
    header = json.dumps({"alg": "ES256", "kid": key_id, "typ": "JWT"}, separators=(",", ":")).encode("utf-8")
    payload = json.dumps(
        {"iss": issuer_id, "iat": iat, "exp": exp, "aud": "appstoreconnect-v1"},
        separators=(",", ":"),
    ).encode("utf-8")
    signing_input = f"{_b64url(header)}.{_b64url(payload)}".encode("ascii")

    fd, key_path = tempfile.mkstemp(prefix="asc-key-", suffix=".p8")
    try:
        os.chmod(key_path, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(pem_bytes)
            handle.flush()
        proc = subprocess.run(
            ["openssl", "dgst", "-sha256", "-sign", key_path],
            input=signing_input,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"OpenSSL failed to sign App Store Connect JWT (exit {proc.returncode})")
        raw_sig = der_ecdsa_to_raw(proc.stdout, size=32)
    finally:
        try:
            with open(key_path, "r+b") as handle:
                size = os.path.getsize(key_path)
                handle.write(b"\x00" * size)
                handle.flush()
        except OSError:
            pass
        try:
            os.unlink(key_path)
        except OSError:
            pass

    return f"{signing_input.decode('ascii')}.{_b64url(raw_sig)}"


def parse_build_int(version_str):
    """Parse numeric CFBundleVersion safely (handles pure integers and dotted fallbacks)."""
    text = (version_str or "").strip()
    if re.fullmatch(r"[0-9]+", text):
        return int(text)
    match = re.fullmatch(r"([0-9]+)(?:\.[0-9]+)+", text)
    if match:
        return int(match.group(1))
    return None


class AscClient:
    """Thin, retrying App Store Connect REST API client."""

    def __init__(
        self,
        key_id,
        issuer_id,
        private_key_raw,
        *,
        base_url=DEFAULT_BASE_URL,
        timeout=30,
        max_retries=5,
        sleep_fn=time.sleep,
        clock_fn=time.time,
        opener=urlopen,
    ):
        self.key_id = (key_id or "").strip()
        self.issuer_id = (issuer_id or "").strip()
        self._pem_bytes = decode_p8_pem(private_key_raw)
        self.base_url = base_url.rstrip("/")
        self._base_origin = (urlsplit(self.base_url).scheme, urlsplit(self.base_url).netloc)
        self.timeout = timeout
        self.max_retries = max_retries
        self._sleep = sleep_fn
        self._clock = clock_fn
        self._opener = opener
        self._token = None
        self._token_exp = 0

    def _bearer_token(self):
        now = int(self._clock())
        if not self._token or now >= self._token_exp - 60:
            lifetime = 600
            self._token = es256_jwt(self.key_id, self.issuer_id, self._pem_bytes, now=now, lifetime=lifetime)
            self._token_exp = now + lifetime
        return self._token

    def _resolve_url(self, path_or_url, params=None):
        if path_or_url.startswith(("http://", "https://")):
            url = path_or_url
            parsed = urlsplit(url)
            if (parsed.scheme, parsed.netloc) != self._base_origin:
                raise ValueError("Refusing to send App Store Connect credentials to unexpected origin")
        else:
            path = path_or_url if path_or_url.startswith("/") else "/" + path_or_url
            url = self.base_url + path
        if params:
            sep = "&" if "?" in url else "?"
            url = url + sep + urlencode(params)
        return url

    def request(self, method, path_or_url, *, params=None, body=None):
        url = self._resolve_url(path_or_url, params=params)
        sanitized_path = urlsplit(url).path
        data = None if body is None else json.dumps(body).encode("utf-8")

        for attempt in range(self.max_retries):
            headers = {
                "Authorization": f"Bearer {self._bearer_token()}",
                "Accept": "application/json",
            }
            if data is not None:
                headers["Content-Type"] = "application/json"
            req = Request(url, data=data, headers=headers, method=method)
            try:
                with self._opener(req, timeout=self.timeout) as resp:
                    raw = resp.read()
                    if not raw:
                        return {}
                    return json.loads(raw.decode("utf-8"))
            except HTTPError as err:
                status = err.code
                raw_err = b""
                try:
                    raw_err = err.read()
                except Exception:
                    pass
                errors = []
                if raw_err:
                    try:
                        parsed = json.loads(raw_err.decode("utf-8", errors="replace"))
                        if isinstance(parsed, dict) and isinstance(parsed.get("errors"), list):
                            errors = parsed["errors"]
                    except Exception:
                        pass
                if status in RETRYABLE_STATUSES and attempt + 1 < self.max_retries:
                    retry_after = err.headers.get("Retry-After") if err.headers else None
                    delay = min(60, 2 ** attempt)
                    if retry_after and retry_after.isdigit():
                        delay = min(60, max(1, int(retry_after)))
                    self._sleep(delay)
                    continue
                raise AscApiError(status, method, sanitized_path, errors=errors) from None
            except URLError as err:
                if attempt + 1 < self.max_retries:
                    self._sleep(min(30, 2 ** attempt))
                    continue
                raise RuntimeError(
                    f"App Store Connect {method} {sanitized_path} transport error: {err.reason}"
                ) from None
        raise RuntimeError(f"App Store Connect {method} {sanitized_path} exhausted retries")

    def paginate(self, path, *, params=None):
        items = []
        next_url = path
        next_params = params
        while next_url:
            page = self.request("GET", next_url, params=next_params)
            next_params = None
            data = page.get("data")
            if isinstance(data, list):
                items.extend(data)
            next_url = (page.get("links") or {}).get("next")
        return items

    def find_app_by_bundle_id(self, bundle_id):
        apps = self.paginate(
            "/v1/apps",
            params={"filter[bundleId]": bundle_id, "fields[apps]": "bundleId,name", "limit": "50"},
        )
        matches = [a for a in apps if (a.get("attributes") or {}).get("bundleId") == bundle_id]
        if len(matches) != 1:
            raise RuntimeError(
                f"Expected exactly 1 App Store Connect app for bundle ID '{bundle_id}', found {len(matches)}"
            )
        return matches[0]

    def list_builds(self, app_id, *, pre_release_version=None, build_version=None):
        params = {
            "filter[app]": app_id,
            "fields[builds]": "version,processingState,uploadedDate,usesNonExemptEncryption,expired",
            "limit": "200",
        }
        if pre_release_version is not None:
            params["filter[preReleaseVersion.version]"] = str(pre_release_version)
        if build_version is not None:
            params["filter[version]"] = str(build_version)
        return self.paginate("/v1/builds", params=params)

    def max_build_number(self, app_id):
        builds = self.list_builds(app_id)
        highest = 0
        for build in builds:
            ver = (build.get("attributes") or {}).get("version")
            parsed = parse_build_int(ver)
            if parsed is not None and parsed > highest:
                highest = parsed
        return highest, len(builds)

    def find_beta_group(self, app_id, name):
        groups = self.paginate(
            f"/v1/apps/{app_id}/betaGroups",
            params={"fields[betaGroups]": "name,isInternalGroup", "limit": "50"},
        )
        matches = [g for g in groups if (g.get("attributes") or {}).get("name") == name]
        if len(matches) != 1:
            raise RuntimeError(
                f"Expected exactly 1 TestFlight beta group named '{name}', found {len(matches)}"
            )
        return matches[0]

    def get_build_beta_detail(self, build_id):
        resp = self.request("GET", f"/v1/builds/{build_id}/buildBetaDetail")
        data = resp.get("data")
        if not isinstance(data, dict) or not data.get("id"):
            raise RuntimeError(f"Missing buildBetaDetail for build {build_id}")
        return data

    def patch_build_beta_detail(self, detail_id, *, auto_notify_enabled):
        resp = self.request(
            "PATCH",
            f"/v1/buildBetaDetails/{detail_id}",
            body={
                "data": {
                    "type": "buildBetaDetails",
                    "id": detail_id,
                    "attributes": {"autoNotifyEnabled": bool(auto_notify_enabled)},
                }
            },
        )
        return resp.get("data") or {}

    def patch_build_encryption(self, build_id, *, uses_non_exempt_encryption):
        resp = self.request(
            "PATCH",
            f"/v1/builds/{build_id}",
            body={
                "data": {
                    "type": "builds",
                    "id": build_id,
                    "attributes": {"usesNonExemptEncryption": bool(uses_non_exempt_encryption)},
                }
            },
        )
        return resp.get("data") or {}

    def upsert_what_to_test(self, build_id, locale, whats_new):
        existing = self.paginate(
            f"/v1/builds/{build_id}/betaBuildLocalizations",
            params={"fields[betaBuildLocalizations]": "locale,whatsNew", "limit": "50"},
        )
        for item in existing:
            if (item.get("attributes") or {}).get("locale") == locale:
                resp = self.request(
                    "PATCH",
                    f"/v1/betaBuildLocalizations/{item['id']}",
                    body={
                        "data": {
                            "type": "betaBuildLocalizations",
                            "id": item["id"],
                            "attributes": {"whatsNew": whats_new},
                        }
                    },
                )
                return resp.get("data") or {}
        resp = self.request(
            "POST",
            "/v1/betaBuildLocalizations",
            body={
                "data": {
                    "type": "betaBuildLocalizations",
                    "attributes": {"locale": locale, "whatsNew": whats_new},
                    "relationships": {
                        "build": {"data": {"type": "builds", "id": build_id}},
                    },
                }
            },
        )
        return resp.get("data") or {}

    def list_beta_group_build_ids(self, group_id):
        builds = self.paginate(
            f"/v1/betaGroups/{group_id}/builds",
            params={"fields[builds]": "version", "limit": "200"},
        )
        return {b["id"] for b in builds if b.get("id")}

    def add_build_to_beta_group(self, group_id, build_id):
        self.request(
            "POST",
            f"/v1/betaGroups/{group_id}/relationships/builds",
            body={"data": [{"type": "builds", "id": build_id}]},
        )

    def submit_beta_app_review(self, build_id):
        resp = self.request(
            "POST",
            "/v1/betaAppReviewSubmissions",
            body={
                "data": {
                    "type": "betaAppReviewSubmissions",
                    "relationships": {
                        "build": {"data": {"type": "builds", "id": build_id}},
                    },
                }
            },
        )
        return resp.get("data") or {}
