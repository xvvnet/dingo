#!/usr/bin/env python3
"""Verify an NSH 0.10.0 artifact carries the exact capabilities declared in nsh.json.

NSH 0.10.0 reads ``capabilities.json`` next to ``bundle.nshc`` and treats a
missing file as "no declaration" (unrestricted).  This check fails closed when
the declaration or artifact file is missing, malformed, narrower than declared,
or grants anything beyond the declaration.

Supported targets:
  nsh      a directory or file from ``nsh build`` (capabilities.json)
  macos    ``<App>.app/Contents/Resources/nsh/capabilities.json``
  ios      ``<App>.app/nsh/capabilities.json``
  windows  ``<App>/nsh/capabilities.json``
  linux    ``<App>/nsh/capabilities.json``
  android  an APK (``assets/nsh/capabilities.json``) or generated assets dir
"""

import argparse
import json
from pathlib import Path
import sys
import zipfile


KNOWN_KEYS = frozenset(
    {
        "network",
        "webview",
        "statusBar",
        "clipboard",
        "picker",
        "share",
        "speech",
        "notifications",
        "audio",
        "mediaLibrary",
        "application",
        "homeDir",
        "host",
        "openUrl",
        "windows",
        "process",
        "fs",
    }
)


def _object(value, what):
    if not isinstance(value, dict):
        raise ValueError(f"{what} must be an object")
    return value


def _strings(value, what):
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        raise ValueError(f"{what} must be an array of strings")
    return list(value)


def _boolean(value, what):
    if not isinstance(value, bool):
        raise ValueError(f"{what} must be a boolean")
    return value


def _reject_unknown(obj, what, allowed):
    unknown = sorted(set(obj) - set(allowed))
    if unknown:
        raise ValueError(f"{what} has unknown key(s): {', '.join(unknown)}")


def _normalize_http_rule(rule, index):
    what = f"capabilities.network.http[{index}]"
    rule = _object(rule, what)
    _reject_unknown(rule, what, ("host", "methods", "schemes", "port", "paths", "pathPrefix", "pathPrefixes", "path_prefixes"))
    out = {}
    if "host" not in rule or not isinstance(rule["host"], str) or not rule["host"]:
        raise ValueError(f"{what}.host must be a non-empty string")
    out["host"] = rule["host"]
    if "methods" in rule and rule["methods"]:
        out["methods"] = _strings(rule["methods"], f"{what}.methods")
    if "schemes" in rule:
        schemes = rule["schemes"]
        if isinstance(schemes, str):
            out["schemes"] = [schemes]
        elif schemes:
            out["schemes"] = _strings(schemes, f"{what}.schemes")
    if "port" in rule and rule["port"] is not None:
        port = rule["port"]
        if isinstance(port, bool) or not isinstance(port, int) or not 0 < port <= 65535:
            raise ValueError(f"{what}.port must be a port number")
        out["port"] = port
    if "paths" in rule and rule["paths"]:
        out["paths"] = _strings(rule["paths"], f"{what}.paths")
    prefixes = []
    for key in ("pathPrefix", "pathPrefixes", "path_prefixes"):
        value = rule.get(key)
        if value is None:
            continue
        if key == "pathPrefix":
            if not isinstance(value, str):
                raise ValueError(f"{what}.pathPrefix must be a string")
            prefixes.append(value)
        else:
            prefixes.extend(_strings(value, f"{what}.{key}"))
    if prefixes:
        out["pathPrefixes"] = prefixes
    return out


def normalize_capabilities(declared):
    """Return the JSON NSH 0.10.0 writes to capabilities.json for ``declared``."""
    declared = _object(declared, "nsh.json capabilities")
    _reject_unknown(declared, "nsh.json capabilities", KNOWN_KEYS)

    network_in = _object(declared.get("network", {}), "capabilities.network")
    _reject_unknown(network_in, "capabilities.network", ("hosts", "http", "sockets"))
    network = {
        "hosts": _strings(network_in.get("hosts", []), "capabilities.network.hosts"),
        "http": [
            _normalize_http_rule(rule, i)
            for i, rule in enumerate(network_in.get("http", []))
        ],
    }
    if network_in.get("sockets"):
        network["sockets"] = _strings(network_in["sockets"], "capabilities.network.sockets")

    process_in = _object(declared.get("process", {}), "capabilities.process")
    _reject_unknown(process_in, "capabilities.process", ("execute", "exit", "env"))
    process = {
        "execute": _strings(process_in.get("execute", []), "capabilities.process.execute"),
        "exit": _boolean(process_in.get("exit", False), "capabilities.process.exit"),
        "env": _strings(process_in.get("env", []), "capabilities.process.env"),
    }

    fs_in = _object(declared.get("fs", {}), "capabilities.fs")
    _reject_unknown(fs_in, "capabilities.fs", ("read", "write"))
    fs = {
        "read": _strings(fs_in.get("read", []), "capabilities.fs.read"),
        "write": _strings(fs_in.get("write", []), "capabilities.fs.write"),
    }

    out = {"network": network, "process": process, "fs": fs}

    if "webview" in declared:
        webview_in = _object(declared["webview"], "capabilities.webview")
        _reject_unknown(webview_in, "capabilities.webview", ("hosts", "input", "runtimeOrigin", "media"))
        webview = {"hosts": _strings(webview_in.get("hosts", []), "capabilities.webview.hosts")}
        if _boolean(webview_in.get("input", False), "capabilities.webview.input"):
            webview["input"] = True
        if _boolean(webview_in.get("runtimeOrigin", False), "capabilities.webview.runtimeOrigin"):
            webview["runtimeOrigin"] = True
        media = webview_in.get("media", [])
        if media:
            webview["media"] = _strings(media, "capabilities.webview.media")
        out["webview"] = webview

    out["statusBar"] = _boolean(declared.get("statusBar", False), "capabilities.statusBar")
    out["clipboard"] = _boolean(declared.get("clipboard", False), "capabilities.clipboard")
    out["picker"] = _boolean(declared.get("picker", False), "capabilities.picker")

    for key in ("share", "speech", "notifications", "audio", "mediaLibrary", "application", "homeDir"):
        if _boolean(declared.get(key, False), f"capabilities.{key}"):
            out[key] = True

    if "host" in declared:
        host = declared["host"]
        if isinstance(host, bool):
            hosts = ["*"] if host else []
        else:
            hosts = _strings(host, "capabilities.host")
        if hosts:
            out["host"] = hosts

    if "openUrl" not in declared:
        out["openUrl"] = False
    else:
        open_url = declared["openUrl"]
        if isinstance(open_url, bool):
            out["openUrl"] = open_url
        else:
            open_url = _object(open_url, "capabilities.openUrl")
            _reject_unknown(open_url, "capabilities.openUrl", ("schemes",))
            schemes = _strings(open_url.get("schemes", []), "capabilities.openUrl.schemes")
            out["openUrl"] = True if not schemes else {"schemes": schemes}

    if "windows" in declared:
        windows = declared["windows"]
        if isinstance(windows, bool):
            if windows:
                out["windows"] = {}
        else:
            windows = _object(windows, "capabilities.windows")
            _reject_unknown(windows, "capabilities.windows", ("kinds", "levels", "max", "overlay"))
            grant = {}
            kinds = windows.get("kinds", [])
            if kinds:
                grant["kinds"] = _strings(kinds, "capabilities.windows.kinds")
            levels = windows.get("levels", [])
            if levels:
                grant["levels"] = _strings(levels, "capabilities.windows.levels")
            if "max" in windows and windows["max"] is not None:
                maximum = windows["max"]
                if isinstance(maximum, bool) or not isinstance(maximum, int) or maximum < 0:
                    raise ValueError("capabilities.windows.max must be a whole number")
                grant["max"] = maximum
            if _boolean(windows.get("overlay", False), "capabilities.windows.overlay"):
                grant["overlay"] = True
            out["windows"] = grant

    return out


def declared_capabilities(nsh_json_path):
    """Return normalized capabilities when ``nsh.json`` declares them, else ``None``."""
    path = Path(nsh_json_path)
    if not path.is_file():
        return None
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ValueError(f"Invalid nsh.json: {exc}") from exc
    config = _object(config, "nsh.json")
    if "capabilities" not in config:
        return None
    return normalize_capabilities(config["capabilities"])


def expected_capabilities(nsh_json_path):
    path = Path(nsh_json_path)
    if not path.is_file():
        raise ValueError(f"nsh.json not found: {path}")
    expected = declared_capabilities(path)
    if expected is None:
        raise ValueError("nsh.json declares no capabilities; packaged apps would be unrestricted")
    return expected


def _candidate_paths(artifact, target):
    p = Path(artifact)
    if target == "nsh":
        return [p] if p.is_file() else [p / "capabilities.json"]
    if target == "macos":
        if p.is_file():
            return [p]
        return [
            p / "Contents/Resources/nsh/capabilities.json",
            p / "Resources/nsh/capabilities.json",
            p / "nsh/capabilities.json",
        ]
    if target == "ios":
        return [p] if p.is_file() else [p / "nsh/capabilities.json", p / "capabilities.json"]
    if target in ("windows", "linux"):
        if p.is_file():
            return [p.parent / "nsh/capabilities.json", p]
        return [p / "nsh/capabilities.json"]
    if target == "android":
        return [p] if p.is_file() else [p / "assets/nsh/capabilities.json", p / "nsh/capabilities.json"]
    raise ValueError(f"Unsupported target: {target}")


def read_artifact_capabilities(artifact, target):
    """Return ``(location, bytes)`` for the artifact's capabilities.json."""
    p = Path(artifact)
    if target == "android" and p.is_file():
        if not zipfile.is_zipfile(p):
            raise ValueError(f"Android artifact is not an APK/ZIP: {p}")
        with zipfile.ZipFile(p, "r") as zf:
            try:
                data = zf.read("assets/nsh/capabilities.json")
            except KeyError as exc:
                raise ValueError(
                    f"APK missing assets/nsh/capabilities.json (NSH 0.10.0 would run unrestricted): {p}"
                ) from exc
        if not data:
            raise ValueError(f"APK has an empty assets/nsh/capabilities.json: {p}")
        return "assets/nsh/capabilities.json", data

    candidates = _candidate_paths(p, target)
    for candidate in candidates:
        if candidate.is_file():
            data = candidate.read_bytes()
            if not data:
                raise ValueError(f"capabilities.json is empty: {candidate}")
            return str(candidate), data
    expected = ", ".join(str(c) for c in candidates)
    raise ValueError(
        f"Missing capabilities.json for target {target} (NSH 0.10.0 would run unrestricted); expected: {expected}"
    )


def _difference(expected, actual, prefix="capabilities"):
    """Describe the first differences between two normalized capability objects."""
    diffs = []
    if isinstance(expected, dict) and isinstance(actual, dict):
        for key in sorted(set(expected) | set(actual)):
            if key not in actual:
                diffs.append(f"{prefix}.{key} missing (expected {expected[key]!r})")
            elif key not in expected:
                diffs.append(f"{prefix}.{key} granted but not declared ({actual[key]!r})")
            else:
                diffs.extend(_difference(expected[key], actual[key], f"{prefix}.{key}"))
        return diffs
    if expected != actual:
        diffs.append(f"{prefix} expected {expected!r}, got {actual!r}")
    return diffs


def verify_capabilities(artifact, *, target, nsh_json="nsh.json", expected=None, if_declared=False):
    """Verify ``artifact`` has exactly ``nsh.json``'s declared capabilities.

    With ``if_declared``, a missing ``nsh.json`` or one without a ``capabilities``
    key is treated as "no declaration" and returns ``None``; a present but
    malformed declaration still raises ``ValueError``.
    """
    if expected is None:
        if if_declared:
            expected = declared_capabilities(nsh_json)
            if expected is None:
                return None
        else:
            expected = expected_capabilities(nsh_json)
    location, data = read_artifact_capabilities(artifact, target)
    try:
        actual = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"Invalid capabilities.json at {location}: {exc}") from exc
    actual = _object(actual, f"capabilities.json at {location}")
    if actual != expected:
        diffs = _difference(expected, actual)
        raise ValueError(
            f"capabilities.json at {location} does not match nsh.json declaration:\n  - "
            + "\n  - ".join(diffs)
        )
    return {
        "target": target,
        "artifact": str(artifact),
        "capabilities_path": location,
        "capabilities": actual,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", help="App bundle, package directory, APK, or nsh build output")
    parser.add_argument(
        "--target",
        required=True,
        choices=("nsh", "macos", "ios", "windows", "linux", "android"),
        help="Artifact layout to inspect",
    )
    parser.add_argument("--nsh-json", default="nsh.json", help="Path to the app's nsh.json declaration")
    parser.add_argument(
        "--if-declared",
        action="store_true",
        help="Skip when nsh.json is absent or declares no capabilities (malformed declarations still fail)",
    )
    parser.add_argument("--json", action="store_true", help="Print the verification summary as JSON")
    args = parser.parse_args(argv)
    try:
        summary = verify_capabilities(
            args.artifact,
            target=args.target,
            nsh_json=args.nsh_json,
            if_declared=args.if_declared,
        )
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    if summary is None:
        print(
            f"Skipped {args.target} capabilities check: {args.nsh_json} declares no capabilities",
        )
        return 0
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(
            f"Verified {summary['target']} capabilities at {summary['capabilities_path']}: "
            "matches nsh.json declaration"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
