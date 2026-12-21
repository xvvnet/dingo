#!/usr/bin/env python3
"""Run `nsh test` once and write sanitized JUnit, LCOV and optional trace reports.

The default report directory is `target/test-reports` (already ignored by git). Reports never include
source text, environment values, on-screen dumps or unredacted credential-like values; raw reports are
kept in a temporary directory and the raw LCOV file is removed before the command exits.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REPORT_DIR = Path("target/test-reports")

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
SECRET_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key|authorization|cookie|credentials?)\b"
    r"([\"']?[ \t]*[:=][ \t]*)"
    r"(\"[^\"\n]*\"|'[^'\n]*'|(?:(?:bearer|basic)[ \t]+)?[^\s,;\"']+)"
)
COOKIE_RE = re.compile(r"(?i)\b(cookie)\b([\"']?[ \t]*[:=][ \t]*)[^\n]+")
BEARER_RE = re.compile(r"(?i)\b(bearer)[ \t]+[A-Za-z0-9._~+/=-]{4,}")
LONG_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=])")
SCREEN_RE = re.compile(r"(?is)\n?\s*on screen:.*$")
HOME_RE = re.compile(r"(?i)(?:/home/|/Users/|/root/)[^/\\\s]+")
WINDOWS_HOME_RE = re.compile(r"(?i)C:\\Users\\[^\\\s]+")
QUOTED_RE = re.compile(r'"(?:\\.|[^"\\])*"')
TRACE_BRACKET_RE = re.compile(r"\[[^\]]*\]")
TRACE_SELECTOR_RE = re.compile(r"(?i)\b(label|text):[^,)]+")


def _redact_secret(match: re.Match[str]) -> str:
    key, separator, value = match.group(1), match.group(2), match.group(3)
    if len(value) >= 2 and value[0] in "\"'" and value[-1] == value[0]:
        return f"{key}{separator}{value[0]}<redacted>{value[0]}"
    return f"{key}{separator}<redacted>"


def redact(text: str) -> str:
    """Remove on-screen state dumps and redact common sensitive-looking values."""
    text = SCREEN_RE.sub("\n<on-screen details redacted>", text)
    text = EMAIL_RE.sub("<redacted-email>", text)
    text = SECRET_RE.sub(_redact_secret, text)
    text = COOKIE_RE.sub(r"\1\2<redacted>", text)
    text = BEARER_RE.sub(r"\1 <redacted>", text)
    text = LONG_TOKEN_RE.sub("<redacted-token>", text)
    text = HOME_RE.sub("/home/<user>", text)
    text = WINDOWS_HOME_RE.sub(r"C:\\Users\\<user>", text)
    return text


def sanitize_junit(source: Path, target: Path) -> tuple[int, int, int, int]:
    tree = ET.parse(source)
    root = tree.getroot()
    for element in root.iter():
        if element.tag in {"system-out", "system-err"}:
            element.clear()
            element.text = None
            continue
        for name, value in list(element.attrib.items()):
            element.set(name, redact(value))
        if element.text:
            element.text = redact(element.text)
    ET.indent(tree, space="  ")
    target.parent.mkdir(parents=True, exist_ok=True)
    tree.write(target, encoding="utf-8", xml_declaration=True)
    tests = int(root.attrib.get("tests", "0") or 0)
    failures = int(root.attrib.get("failures", "0") or 0)
    errors = int(root.attrib.get("errors", "0") or 0)
    skipped = int(root.attrib.get("skipped", "0") or 0)
    return tests, failures, errors, skipped


def sanitize_lcov(source: Path, target: Path) -> int:
    lines = source.read_text(encoding="utf-8", errors="replace").splitlines()
    out: list[str] = []
    root_prefix = str(ROOT).rstrip("/") + "/"
    sources = 0
    for line in lines:
        if line.startswith("SF:"):
            sources += 1
            path = line[3:]
            if path.startswith(root_prefix):
                path = path[len(root_prefix) :]
            path = path.removeprefix("./")
            line = "SF:" + redact(path)
        out.append(redact(line))
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(out) + ("\n" if out else ""), encoding="utf-8")
    return sources


def sanitize_trace(source: Path, target: Path) -> None:
    """Keep trace structure and geometry, but redact quoted payloads and selector labels."""
    lines = source.read_text(encoding="utf-8", errors="replace").splitlines()
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("w", encoding="utf-8") as handle:
        for line in lines:
            line = QUOTED_RE.sub('"<redacted>"', line)
            if line.startswith("── "):
                line = TRACE_BRACKET_RE.sub("[<redacted>]", line)
                line = TRACE_SELECTOR_RE.sub(lambda match: f"{match.group(1)}:<redacted>", line)
            handle.write(redact(line) + "\n")


def clean_outputs(report_dir: Path) -> None:
    for name in ("junit.xml", "lcov.info", "trace.log", "summary.txt"):
        path = report_dir / name
        if path.exists():
            path.unlink()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", nargs="?", default=".", help="test file or directory passed to nsh test (default: .)")
    parser.add_argument("--filter", help="run only tests whose name contains this")
    parser.add_argument("-j", "--jobs", type=int, help="how many test files run at once")
    parser.add_argument("--trace", action="store_true", help="also save a sanitized mount trace")
    parser.add_argument(
        "--report-dir",
        type=Path,
        default=DEFAULT_REPORT_DIR,
        help="directory for the sanitized reports (default: target/test-reports)",
    )
    args = parser.parse_args(argv)

    report_dir = args.report_dir
    if not report_dir.is_absolute():
        report_dir = ROOT / report_dir
    report_dir.mkdir(parents=True, exist_ok=True)
    clean_outputs(report_dir)

    coverage = ROOT / ".nsh" / "coverage" / "lcov.info"
    coverage.unlink(missing_ok=True)
    nsh = shutil.which("nsh")
    if nsh is None:
        print("nsh not found on PATH", file=sys.stderr)
        return 127

    try:
        with tempfile.TemporaryDirectory(prefix="nsh-test-reports-") as tmp:
            tmp_dir = Path(tmp)
            raw_junit = tmp_dir / "junit.raw.xml"
            raw_trace = tmp_dir / "trace.raw.log"
            command = [nsh, "test"]
            if args.filter:
                command += ["--filter", args.filter]
            if args.jobs is not None:
                command += ["-j", str(args.jobs)]
            if args.trace:
                command += ["--trace"]
            command += ["--coverage", "--junit", str(raw_junit), args.path]

            stdout_target = raw_trace.open("wb") if args.trace else None
            try:
                result = subprocess.run(
                    command,
                    cwd=ROOT,
                    stdout=stdout_target if stdout_target is not None else None,
                    check=False,
                )
            finally:
                if stdout_target is not None:
                    stdout_target.close()

            status = result.returncode
            report_error = False
            summary: list[str] = [f"exit={status}"]

            if raw_junit.is_file():
                try:
                    tests, failures, errors, skipped = sanitize_junit(raw_junit, report_dir / "junit.xml")
                    summary.append(f"tests={tests} failures={failures} errors={errors} skipped={skipped}")
                    if failures or errors:
                        report_error = True
                except Exception as error:  # noqa: BLE001 - report failure should be visible, not crash
                    print(f"failed to sanitize JUnit report: {error}", file=sys.stderr)
                    report_error = True
            else:
                print("nsh test did not write a JUnit report", file=sys.stderr)
                report_error = status == 0

            if coverage.is_file():
                try:
                    sources = sanitize_lcov(coverage, report_dir / "lcov.info")
                    summary.append(f"coverage_sources={sources}")
                    if sources == 0:
                        print("nsh test wrote an empty LCOV report", file=sys.stderr)
                        report_error = True
                except Exception as error:  # noqa: BLE001
                    print(f"failed to sanitize LCOV report: {error}", file=sys.stderr)
                    report_error = True
            else:
                print("nsh test did not write .nsh/coverage/lcov.info", file=sys.stderr)
                report_error = status == 0

            if args.trace:
                if raw_trace.is_file() and raw_trace.stat().st_size > 0:
                    try:
                        sanitize_trace(raw_trace, report_dir / "trace.log")
                        summary.append("trace=trace.log")
                    except Exception as error:  # noqa: BLE001
                        print(f"failed to sanitize trace: {error}", file=sys.stderr)
                        report_error = True
                else:
                    print("nsh test did not write a trace", file=sys.stderr)
                    report_error = status == 0

            (report_dir / "summary.txt").write_text("\n".join(summary) + "\n", encoding="utf-8")
            try:
                shown = report_dir.relative_to(ROOT)
            except ValueError:
                shown = report_dir
            print(f"nsh test reports: {shown}", file=sys.stderr)
            if report_error and status == 0:
                return 1
            return status
    finally:
        coverage.unlink(missing_ok=True)
        try:
            coverage.parent.rmdir()
        except OSError:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
