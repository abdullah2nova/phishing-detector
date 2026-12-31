"""Operator-local immutable artifact registry. Selection is for fixture trials only.

No application restart, network calls, production promotion, path from requests,
or automatic activation. Integrate with an explicitly reviewed external rollout.
"""
from __future__ import annotations

import argparse
import json
import math
import os
import secrets
import stat
from contextlib import contextmanager
from pathlib import Path

from app.ml_shadow import HEX, MAX_ARTIFACT, SCHEMA, SOURCE, parse_candidate

MAX_REPORT = 64 * 1024
STATE = "selection.json"


def bounded_read(path: Path, limit: int) -> bytes:
    # Local operator-owned path. Reject symlinks and special files.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) |
                 getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as fh:
        info = os.fstat(fh.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ValueError("Not a bounded regular file")
        data = fh.read(limit + 1)
    if not data or len(data) > limit:
        raise ValueError("Invalid file length")
    return data


def verify(raw: bytes, report_raw: bytes, digest: str):
    candidate = parse_candidate(raw, digest)
    report = json.loads(report_raw)
    if (report.get("schema") != SCHEMA or report.get("cohort") != SOURCE
            or report.get("artifact_sha256") != digest
            or report.get("artifact_bytes") != len(raw)
            or report.get("source_sha256") != candidate.source_sha256
            or report.get("validation_shadow_gate") is not True
            or report.get("production_promotion_allowed") is not False):
        raise ValueError("Report does not match candidate or local shadow gate")
    parity = report.get("max_margin_error")
    if type(parity) not in (int, float) or not math.isfinite(parity) or not 0 <= parity <= 1e-9:
        raise ValueError("Export parity evidence missing or invalid")
    v = report["metrics"]["val"]["candidate"]
    tp, fp, fn, tn = (v[k] for k in ("tp", "fp", "fn", "tn"))
    if any(type(x) is not int or x < 0 for x in (tp, fp, fn, tn)):
        raise ValueError("Invalid validation counts")
    if v["n"] != tp + fp + fn + tn or not (tp + fp and tp + fn):
        raise ValueError("Inconsistent validation counts")
    precision, recall = tp / (tp + fp), tp / (tp + fn)
    if min(precision, recall) < .85 or abs(v["precision"] - precision) > 1e-12 or abs(v["recall"] - recall) > 1e-12:
        raise ValueError("Validation gate failed")
    return candidate


@contextmanager
def locked(root: Path):
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock = root / ".writer-lock"
    try:
        lock.mkdir(mode=0o700)
    except FileExistsError as e:
        raise RuntimeError("Registry busy; review stale lock manually") from e
    try:
        yield
    finally:
        lock.rmdir()


def version(root: Path, digest: str) -> Path:
    if not HEX.fullmatch(digest):
        raise ValueError("Expected lowercase SHA-256")
    return root / "versions" / digest


def private_write(path: Path, raw: bytes):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())


def register(root: Path, artifact: Path, report: Path, digest: str):
    raw, evidence = bounded_read(artifact, MAX_ARTIFACT), bounded_read(report, MAX_REPORT)
    verify(raw, evidence, digest)
    target = version(root, digest)
    with locked(root):
        target.parent.mkdir(mode=0o700, exist_ok=True)
        if target.exists():
            # Idempotent only when exact artifact and report bytes match.
            if bounded_read(target / "model.json", MAX_ARTIFACT) != raw or bounded_read(target / "report.json", MAX_REPORT) != evidence:
                raise ValueError("Immutable registry version already exists with different bytes")
            return digest
        tmp = target.parent / (".pending-" + secrets.token_hex(8))
        tmp.mkdir(mode=0o700)
        try:
            private_write(tmp / "model.json", raw)
            private_write(tmp / "report.json", evidence)
            tmp.rename(target)
        finally:
            if tmp.exists():
                for p in (tmp / "model.json", tmp / "report.json"):
                    p.unlink(missing_ok=True)
                tmp.rmdir()
    return digest


def state(root: Path):
    path = root / STATE
    if not path.exists():
        return {"current": None, "previous": None}
    result = json.loads(bounded_read(path, 4096))
    if set(result) != {"current", "previous"} or any(v is not None and (not isinstance(v, str) or not HEX.fullmatch(v)) for v in result.values()):
        raise ValueError("Invalid registry state")
    return result


def verified_version(root: Path, digest: str):
    path = version(root, digest)
    verify(bounded_read(path / "model.json", MAX_ARTIFACT), bounded_read(path / "report.json", MAX_REPORT), digest)
    return path


def write_state(root: Path, value):
    tmp = root / (".state-" + secrets.token_hex(8))
    try:
        private_write(tmp, (json.dumps(value, sort_keys=True) + "\n").encode())
        os.replace(tmp, root / STATE)
    finally:
        tmp.unlink(missing_ok=True)


def select(root: Path, digest: str):
    with locked(root):
        verified_version(root, digest)
        old = state(root)
        if old["current"] != digest:
            write_state(root, {"current": digest, "previous": old["current"]})
    return status(root)


def rollback(root: Path):
    with locked(root):
        old = state(root)
        if old["previous"] is None:
            raise ValueError("No previous selected candidate")
        verified_version(root, old["previous"])
        write_state(root, {"current": old["previous"], "previous": old["current"]})
    return status(root)


def status(root: Path):
    old = state(root)
    path = None if old["current"] is None else str(verified_version(root, old["current"]) / "model.json")
    return {**old, "selected_model_path": path, "scope": "LOCAL_FIXTURES_ONLY",
            "live_activation": False, "production_promotion_allowed": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, required=True)
    sub = p.add_subparsers(dest="op", required=True)
    reg = sub.add_parser("register")
    reg.add_argument("--model", type=Path, required=True)
    reg.add_argument("--report", type=Path, required=True)
    reg.add_argument("--sha256", required=True)
    sel = sub.add_parser("select")
    sel.add_argument("--sha256", required=True)
    sub.add_parser("rollback")
    sub.add_parser("status")
    a = p.parse_args()
    if a.op == "register":
        result = {"registered": register(a.root, a.model, a.report, a.sha256)}
    elif a.op == "select":
        result = select(a.root, a.sha256)
    elif a.op == "rollback":
        result = rollback(a.root)
    else:
        result = status(a.root)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
