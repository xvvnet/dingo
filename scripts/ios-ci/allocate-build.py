#!/usr/bin/env python3
"""Monotonically reserve an integer iOS CFBundleVersion across reruns and failed uploads.

Combines:
1. App Store Connect maximum existing build number across all builds (all states).
2. Durable GitHub ledger stored in a hidden git ref (`refs/notes/dingo-ios-testflight`)
   updated atomically with non-force fast-forward CAS using built-in `GITHUB_TOKEN`.
3. Optional read-only floor (`DINGO_IOS_MIN_BUILD`).
"""

import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from asc_client import AscClient


BUNDLE_ID = "net.xvv.dingo.ios"
DEFAULT_LEDGER_REF = "refs/notes/dingo-ios-testflight"
LEDGER_FILENAME = "ledger.json"
MAX_RESERVATION_HISTORY = 50
RETRYABLE_GITHUB_STATUSES = {429, 500, 502, 503, 504}


class LedgerConflictError(RuntimeError):
    """Raised when a concurrent update moved the ledger ref before our CAS write."""


class GitHubApiError(RuntimeError):
    """Sanitized GitHub API error (never contains tokens)."""

    def __init__(self, status, method, path, message=""):
        self.status = status
        self.method = method
        self.path = path
        super().__init__(f"GitHub API {method} {path} failed (HTTP {status}): {message}")


def empty_ledger(bundle_id=BUNDLE_ID):
    return {
        "schema": 1,
        "bundleId": bundle_id,
        "highestReservedBuild": 0,
        "trains": {},
    }


def _max_ledger_build(ledger, apple_version):
    highest = int(ledger.get("highestReservedBuild") or 0)
    trains = ledger.get("trains") or {}
    for train_data in trains.values():
        if isinstance(train_data, dict):
            highest = max(highest, int(train_data.get("lastReservedBuild") or 0))
            for item in train_data.get("reservations") or []:
                if isinstance(item, dict) and isinstance(item.get("build"), int):
                    highest = max(highest, item["build"])
    train_entry = trains.get(apple_version)
    if isinstance(train_entry, dict):
        highest = max(highest, int(train_entry.get("lastReservedBuild") or 0))
    return highest


class GitHubLedgerClient:
    """Reads and atomically updates `ledger.json` on a hidden Git notes ref via REST API."""

    def __init__(
        self,
        repo,
        token,
        *,
        ref=DEFAULT_LEDGER_REF,
        api_url="https://api.github.com",
        timeout=30,
        max_retries=4,
        sleep_fn=time.sleep,
        opener=urlopen,
    ):
        self.repo = (repo or "").strip()
        self._token = (token or "").strip()
        self.ref = (ref or DEFAULT_LEDGER_REF).strip()
        if not self.repo or "/" not in self.repo:
            raise ValueError("Invalid GITHUB_REPOSITORY")
        if not self._token:
            raise ValueError("GITHUB_TOKEN is required to update the iOS build ledger")
        if not self.ref.startswith("refs/notes/"):
            raise ValueError("Ledger ref must stay under refs/notes/ to avoid branches and tags")
        self.ref_suffix = self.ref[len("refs/"):]
        self.api_url = api_url.rstrip("/")
        self._origin = (urlsplit(self.api_url).scheme, urlsplit(self.api_url).netloc)
        self.timeout = timeout
        self.max_retries = max_retries
        self._sleep = sleep_fn
        self._opener = opener

    def _request(self, method, path, *, body=None, allow_statuses=()):
        url = self.api_url + path
        parsed = urlsplit(url)
        if (parsed.scheme, parsed.netloc) != self._origin:
            raise ValueError("Refusing to send GitHub token to unexpected origin")
        data = None if body is None else json.dumps(body).encode("utf-8")

        for attempt in range(self.max_retries):
            headers = {
                "Authorization": f"Bearer {self._token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "dingo-ios-ci",
            }
            if data is not None:
                headers["Content-Type"] = "application/json"
            req = Request(url, data=data, headers=headers, method=method)
            try:
                with self._opener(req, timeout=self.timeout) as resp:
                    raw = resp.read()
                    payload = json.loads(raw.decode("utf-8")) if raw else {}
                    return resp.status, payload
            except HTTPError as err:
                status = err.code
                raw_err = b""
                try:
                    raw_err = err.read()
                except Exception:
                    pass
                msg = ""
                parsed_err = {}
                if raw_err:
                    try:
                        parsed_err = json.loads(raw_err.decode("utf-8", errors="replace"))
                        if isinstance(parsed_err, dict):
                            msg = str(parsed_err.get("message") or "")
                    except Exception:
                        pass
                if status in allow_statuses:
                    return status, parsed_err
                if status in RETRYABLE_GITHUB_STATUSES and attempt + 1 < self.max_retries:
                    self._sleep(min(30, 2 ** attempt))
                    continue
                raise GitHubApiError(status, method, parsed.path, msg) from None
            except URLError as err:
                if attempt + 1 < self.max_retries:
                    self._sleep(min(30, 2 ** attempt))
                    continue
                raise RuntimeError(f"GitHub API {method} {parsed.path} transport error: {err.reason}") from None
        raise RuntimeError(f"GitHub API {method} {parsed.path} exhausted retries")

    def read_ledger(self, bundle_id=BUNDLE_ID):
        status, data = self._request(
            "GET",
            f"/repos/{self.repo}/git/ref/{self.ref_suffix}",
            allow_statuses=(404, 409),
        )
        if status in (404, 409):
            return None, empty_ledger(bundle_id)

        ref_obj = None
        if isinstance(data, dict) and data.get("ref") == self.ref:
            ref_obj = data
        elif isinstance(data, list):
            for item in data:
                if isinstance(item, dict) and item.get("ref") == self.ref:
                    ref_obj = item
                    break
        if not ref_obj:
            return None, empty_ledger(bundle_id)

        commit_sha = (ref_obj.get("object") or {}).get("sha")
        if not commit_sha:
            raise RuntimeError("Ledger ref exists without a valid commit SHA")

        _, commit = self._request("GET", f"/repos/{self.repo}/git/commits/{commit_sha}")
        tree_sha = (commit.get("tree") or {}).get("sha")
        if not tree_sha:
            raise RuntimeError("Ledger commit missing tree SHA")

        _, tree = self._request("GET", f"/repos/{self.repo}/git/trees/{tree_sha}")
        blob_sha = None
        for entry in tree.get("tree") or []:
            if entry.get("path") == LEDGER_FILENAME and entry.get("type") == "blob":
                blob_sha = entry.get("sha")
                break
        if not blob_sha:
            raise RuntimeError(f"Ledger commit {commit_sha} does not contain {LEDGER_FILENAME}")

        _, blob = self._request("GET", f"/repos/{self.repo}/git/blobs/{blob_sha}")
        encoding = blob.get("encoding")
        content = blob.get("content") or ""
        if encoding == "base64":
            raw = base64.b64decode(content)
        elif encoding == "utf-8":
            raw = content.encode("utf-8")
        else:
            raise RuntimeError(f"Unsupported ledger blob encoding: {encoding}")

        ledger = json.loads(raw.decode("utf-8"))
        if not isinstance(ledger, dict) or ledger.get("schema") != 1:
            raise RuntimeError("Invalid iOS build ledger schema")
        return commit_sha, ledger

    def write_ledger(self, parent_sha, ledger, message):
        encoded = json.dumps(ledger, indent=2, sort_keys=True) + "\n"
        _, blob = self._request(
            "POST",
            f"/repos/{self.repo}/git/blobs",
            body={"content": encoded, "encoding": "utf-8"},
        )
        blob_sha = blob["sha"]

        _, tree = self._request(
            "POST",
            f"/repos/{self.repo}/git/trees",
            body={
                "tree": [
                    {
                        "path": LEDGER_FILENAME,
                        "mode": "100644",
                        "type": "blob",
                        "sha": blob_sha,
                    }
                ]
            },
        )
        tree_sha = tree["sha"]

        commit_body = {
            "message": message,
            "tree": tree_sha,
            "parents": [parent_sha] if parent_sha else [],
        }
        _, commit = self._request("POST", f"/repos/{self.repo}/git/commits", body=commit_body)
        new_sha = commit["sha"]

        if parent_sha is None:
            status, payload = self._request(
                "POST",
                f"/repos/{self.repo}/git/refs",
                body={"ref": self.ref, "sha": new_sha},
                allow_statuses=(422,),
            )
            if status == 422:
                raise LedgerConflictError(str(payload.get("message") or "Ledger ref already created"))
        else:
            status, payload = self._request(
                "PATCH",
                f"/repos/{self.repo}/git/refs/{self.ref_suffix}",
                body={"sha": new_sha, "force": False},
                allow_statuses=(422,),
            )
            if status == 422:
                raise LedgerConflictError(str(payload.get("message") or "Ledger ref moved concurrently"))

        return new_sha


def reserve_build(
    asc_client,
    ledger_client,
    *,
    bundle_id=BUNDLE_ID,
    apple_version="0.1.0",
    product_version="0.0.0",
    sha="",
    run_id="",
    run_attempt=1,
    min_build_floor=0,
    distribution="upload-only",
    external_group="",
    max_cas_attempts=5,
    sleep_fn=time.sleep,
    now_fn=None,
):
    """Validate ASC app/group and atomically reserve the next monotonic integer build."""
    app = asc_client.find_app_by_bundle_id(bundle_id)
    app_id = app["id"]

    # Validate external beta group BEFORE consuming a build number or launching macOS.
    if distribution == "external-group":
        group = asc_client.find_beta_group(app_id, external_group)
        if (group.get("attributes") or {}).get("isInternalGroup", False):
            raise ValueError(
                f"Beta group '{external_group}' is an internal group; "
                "use distribution='internal-only' or specify an external beta group"
            )

    asc_max, asc_build_count = asc_client.max_build_number(app_id)
    floor = max(0, int(min_build_floor))
    now_iso = (
        now_fn()
        if now_fn is not None
        else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    )

    for attempt in range(max_cas_attempts):
        parent_sha, ledger = ledger_client.read_ledger(bundle_id=bundle_id)
        ledger_prev = _max_ledger_build(ledger, apple_version)
        next_build = max(asc_max, ledger_prev, floor) + 1

        trains = ledger.setdefault("trains", {})
        train = trains.setdefault(apple_version, {"lastReservedBuild": 0, "reservations": []})
        reservations = list(train.get("reservations") or [])
        reservations.append(
            {
                "build": next_build,
                "appleVersion": apple_version,
                "productVersion": product_version,
                "sha": sha,
                "runId": str(run_id),
                "runAttempt": int(run_attempt),
                "ascMaxObserved": asc_max,
                "reservedAt": now_iso,
            }
        )
        train["lastReservedBuild"] = next_build
        train["reservations"] = reservations[-MAX_RESERVATION_HISTORY:]
        ledger["schema"] = 1
        ledger["bundleId"] = bundle_id
        ledger["highestReservedBuild"] = max(int(ledger.get("highestReservedBuild") or 0), next_build)

        message = f"Reserve iOS TestFlight build {apple_version} ({next_build}) for product {product_version}"
        try:
            commit_sha = ledger_client.write_ledger(parent_sha, ledger, message)
            return {
                "build_number": str(next_build),
                "app_id": str(app_id),
                "asc_max": str(asc_max),
                "asc_build_count": str(asc_build_count),
                "ledger_prev": str(ledger_prev),
                "ledger_commit": commit_sha,
                "run_attempt": str(int(run_attempt)),
            }
        except LedgerConflictError:
            if attempt + 1 >= max_cas_attempts:
                raise RuntimeError("Failed to reserve iOS build after repeated ledger CAS conflicts") from None
            sleep_fn(min(5, attempt + 1))

    raise RuntimeError("Unreachable")


def main():
    env = os.environ
    min_floor_raw = (env.get("DINGO_IOS_MIN_BUILD") or "0").strip()
    if not re.fullmatch(r"[0-9]+", min_floor_raw):
        raise ValueError(f"DINGO_IOS_MIN_BUILD must be a non-negative integer, got '{min_floor_raw}'")

    asc = AscClient(
        key_id=env.get("ASC_KEY_ID", ""),
        issuer_id=env.get("ASC_ISSUER_ID", ""),
        private_key_raw=env.get("ASC_PRIVATE_KEY", ""),
    )
    ledger = GitHubLedgerClient(
        repo=env.get("GITHUB_REPOSITORY", ""),
        token=env.get("GITHUB_TOKEN", ""),
        ref=env.get("DINGO_IOS_LEDGER_REF", DEFAULT_LEDGER_REF),
        api_url=env.get("GITHUB_API_URL", "https://api.github.com"),
    )

    result = reserve_build(
        asc,
        ledger,
        bundle_id=BUNDLE_ID,
        apple_version=(env.get("APPLE_VERSION") or "0.1.0").strip(),
        product_version=(env.get("PRODUCT_VERSION") or "").strip(),
        sha=(env.get("GITHUB_SHA") or "").strip(),
        run_id=(env.get("GITHUB_RUN_ID") or "").strip(),
        run_attempt=int((env.get("GITHUB_RUN_ATTEMPT") or "1").strip()),
        min_build_floor=int(min_floor_raw),
        distribution=(env.get("INPUT_DISTRIBUTION") or "upload-only").strip(),
        external_group=(env.get("INPUT_EXTERNAL_GROUP") or "").strip(),
    )

    print(
        f"Reserved iOS build #{result['build_number']} "
        f"(ASC max={result['asc_max']} across {result['asc_build_count']} builds, "
        f"ledger prev={result['ledger_prev']})"
    )

    output_path = env.get("GITHUB_OUTPUT")
    if output_path:
        with open(output_path, "a", encoding="utf-8") as output:
            for key, value in result.items():
                print(f"{key}={value}", file=output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
