"""Turn CI results into workflow annotations (shown on the run's summary page).

    annotate.py junit REPORT.xml        failures/errors as errors, skips as warnings;
                                        exit 1 if anything failed or was skipped
    annotate.py gitleaks REPORT.json    one error per finding (the report is redacted)
    annotate.py logs TITLE < TEXT       the text as one error annotation

Every known secret of the run (values of .env.production and passwords in the
TEST_*/CI_* database URLs) is replaced with *** before anything is printed.
"""

from __future__ import annotations

import json
import os
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from urllib.parse import urlsplit

MAX_CHARS = 4000


def _secrets() -> list[str]:
    values: set[str] = set()
    env_file = Path(".env.production")
    if env_file.exists():
        for line in env_file.read_text(encoding="utf-8").splitlines():
            name, sep, value = line.partition("=")
            if sep and value.strip() and not name.startswith("#") and name.strip() != "DB_IDENTITY_KEY_ID":
                values.add(value.strip())
    for name, value in os.environ.items():
        if name.startswith(("TEST_", "CI_")) and "://" in value:
            password = urlsplit(value).password
            if password:
                values.add(password)
    return sorted((v for v in values if len(v) >= 8), key=len, reverse=True)


SECRETS = _secrets()


def _clean(text: str) -> str:
    for secret in SECRETS:
        text = text.replace(secret, "***")
    return text


def _escape(text: str, *, property_value: bool = False) -> str:
    text = text.replace("%", "%25").replace("\r", "").replace("\n", "%0A")
    if property_value:
        text = text.replace(":", "%3A").replace(",", "%2C")
    return text


def annotate(level: str, title: str, message: str, **props: str | int) -> None:
    fields = {"title": title, **{k: str(v) for k, v in props.items()}}
    rendered = ",".join(f"{k}={_escape(_clean(v), property_value=True)}" for k, v in fields.items())
    body = _clean(message)
    if len(body) > MAX_CHARS:
        body = "…" + body[-MAX_CHARS:]
    print(f"::{level} {rendered}::{_escape(body)}")


def junit(path: str) -> int:
    root = ET.parse(path).getroot()
    bad = 0
    for case in root.iter("testcase"):
        name = f"{case.get('classname')}::{case.get('name')}"
        for kind in ("failure", "error", "skipped"):
            element = case.find(kind)
            if element is None:
                continue
            bad += 1
            message = element.get("message") or ""
            if kind != "skipped":
                message = f"{message}\n{(element.text or '')[-MAX_CHARS:]}"
            annotate("warning" if kind == "skipped" else "error", f"{kind}: {name}", message)
    suites = [root] if root.tag == "testsuite" else list(root)
    total = sum(int(s.get("tests", 0)) for s in suites)
    print(f"{total} tests; {bad} failed, errored or skipped")
    return 1 if bad else 0


def gitleaks(path: str) -> int:
    report = Path(path)
    findings = json.loads(report.read_text(encoding="utf-8")) if report.exists() and report.stat().st_size else []
    for finding in findings:
        annotate(
            "error",
            f"gitleaks: {finding.get('RuleID')}",
            f"Possible secret ({finding.get('Description')}) in commit {str(finding.get('Commit'))[:7]}, "
            f"{finding.get('File')}:{finding.get('StartLine')} (value redacted)",
        )
    print(f"{len(findings)} gitleaks finding(s)")
    return 1 if findings else 0


def logs(title: str) -> int:
    annotate("error", title, sys.stdin.read())
    return 0


if __name__ == "__main__":
    mode, argument = sys.argv[1], sys.argv[2]
    sys.exit({"junit": junit, "gitleaks": gitleaks, "logs": logs}[mode](argument))
