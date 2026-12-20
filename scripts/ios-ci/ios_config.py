"""Read the Xcode marketing version independently of the Dingo product and build numbers."""

from pathlib import Path
import re


def marketing_version(repo_root=Path(__file__).resolve().parents[2]):
    config = Path(repo_root) / "platform/ios/Config/Shared.xcconfig"
    values = re.findall(r"(?m)^[ \t]*MARKETING_VERSION[ \t]*=(.*)$", config.read_text(encoding="utf-8"))
    if len(values) != 1:
        raise ValueError(f"Expected one MARKETING_VERSION in {config}")
    version = values[0].split("//", 1)[0].strip()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise ValueError(f"Invalid MARKETING_VERSION in {config}")
    return version


if __name__ == "__main__":
    print(marketing_version())
