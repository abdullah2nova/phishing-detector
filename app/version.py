"""The release version: the ``VERSION`` file at the repository root.

The API image copies the same file, so a running instance reports the
release it was built from (``phishguard_build_info{version=...}`` on
``/metrics``) and an operator can confirm a deploy or a rollback took
effect. Anything that is not a plain release version reads as ``unknown``:
the value becomes a metric label and must stay a small, fixed string.
"""

from __future__ import annotations

import re
from pathlib import Path

VERSION_FILE = Path(__file__).resolve().parent.parent / "VERSION"
VERSION_PATTERN = re.compile(r"(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})(-(alpha|beta|rc)\.[1-9]\d{0,2})?")


def read_version(path: Path = VERSION_FILE) -> str:
    try:
        value = path.read_text(encoding="utf-8").strip()
    except OSError:
        return "unknown"
    return value if VERSION_PATTERN.fullmatch(value) else "unknown"


__version__ = read_version()
