"""Bounded, dependency-free inference for an optional observational candidate.

Only the deterministic engine controls the security decision. No model output
or message is stored, returned, or sent over the network here.
"""
from __future__ import annotations

import hashlib
import hmac
import html
import json
import math
import os
import re
import stat
import unicodedata
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

SCHEMA = "pg-hashed-linear-v1"
DIM = 16384
MAX_INPUT = 1024
MAX_TOKEN = 256
MAX_ARTIFACT = 1024 * 1024
SOURCE = "latin-ham-smishing"
HEX = re.compile(r"[0-9a-f]{64}\Z")
EMAIL = re.compile(r"(?i)\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b")
URL = re.compile(r"(?i)(?:https?://|www\.)[^\s<>]+|\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>]*)?")
NUMBER = re.compile(r"\d+(?:[\s()+.,-]*\d+)*")
RULE_LEVELS = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def features(text: str) -> dict[int, float] | None:
    """Fixed hashed word-boundary character 3–5 grams; no fitted vocabulary.

    Skip long, non-Latin or unsupported input. The conservative input and
    post-normalization limits also bound regex/hash work per request.
    """
    if not isinstance(text, str) or not 0 < len(text) <= MAX_INPUT:
        return None
    text = unicodedata.normalize("NFKC", html.unescape(text)).casefold()
    if len(text) > MAX_INPUT or sum(c.isascii() and c.isalpha() for c in text) < 3:
        return None
    if any(c.isalpha() and not c.isascii() for c in text):
        return None
    # Avoid quadratic work on very long unbroken strings in text masking.
    if any(len(token) > MAX_TOKEN for token in text.split()):
        return None
    text = EMAIL.sub(" emailtoken ", text)
    text = URL.sub(" urltoken ", text)
    text = NUMBER.sub(" numtoken ", text)
    if len(text) > 2 * MAX_INPUT:
        return None
    words = re.findall(r"[a-z]+", text)
    bins: Counter[int] = Counter()
    for word in words:
        padded = " " + word + " "
        for n in (3, 4, 5):
            for i in range(len(padded) - n + 1):
                digest = hashlib.blake2b(padded[i:i+n].encode("ascii"), digest_size=8,
                                         person=b"pg-char-v1").digest()
                bins[int.from_bytes(digest, "little") % DIM] += 1
    weights = {i: math.log1p(v) for i, v in bins.items()}
    norm = math.sqrt(math.fsum(v * v for v in weights.values()))
    return {i: v / norm for i, v in weights.items()} if norm else None


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate model field")
        result[key] = value
    return result


def _number(v) -> float:
    if type(v) not in (int, float) or not math.isfinite(v) or abs(v) > 1000:
        raise ValueError("Invalid model parameter")
    return float(v)


@dataclass(frozen=True)
class Candidate:
    weights: tuple[float, ...]
    intercept: float
    source_sha256: str

    def margin(self, text: str) -> float | None:
        vec = features(text)
        return None if vec is None else self.intercept + math.fsum(self.weights[i] * v for i, v in vec.items())

    def predict(self, text: str) -> bool | None:
        margin = self.margin(text)
        return None if margin is None else margin > 0


def parse_candidate(raw: bytes, expected_sha256: str, *, allow_fixture: bool = False) -> Candidate:
    """Accept only a pinned, bounded JSON numeric artifact, never pickle/joblib.

    A digest pins bytes selected by the operator; it is not a signature or
    proof of model quality. The production caller never allows fixtures.
    """
    if not raw or len(raw) > MAX_ARTIFACT or not HEX.fullmatch(expected_sha256):
        raise ValueError("Invalid model size or digest")
    if not hmac.compare_digest(hashlib.sha256(raw).hexdigest(), expected_sha256):
        raise ValueError("Model digest mismatch")
    data = json.loads(raw, object_pairs_hook=_unique_object)
    if not isinstance(data, dict) or set(data) != {"schema", "dimension", "cohort", "source_sha256", "weights", "intercept"}:
        raise ValueError("Invalid model schema")
    allowed = {SOURCE, "synthetic-fixture"} if allow_fixture else {SOURCE}
    if (data["schema"] != SCHEMA or type(data["dimension"]) is not int
            or data["dimension"] != DIM or data["cohort"] not in allowed
            or not isinstance(data["source_sha256"], str) or not HEX.fullmatch(data["source_sha256"])
            or not isinstance(data["weights"], list) or len(data["weights"]) != DIM):
        raise ValueError("Invalid model metadata")
    return Candidate(tuple(_number(v) for v in data["weights"]), _number(data["intercept"]), data["source_sha256"])


def load_candidate(path: str | Path, digest: str) -> Candidate:
    # Nonblocking open + fstat rejects pipes, devices and oversized files.
    # Paths/digests are operator-provided, never request parameters.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_ARTIFACT:
            raise ValueError("Model must be a bounded regular file")
        return parse_candidate(stream.read(MAX_ARTIFACT + 1), digest)


def observe(candidate: Candidate | None, message: str, rule_level: str | None) -> str:
    """Fixed telemetry categories. No verdict is returned or mutated."""
    if candidate is None or rule_level not in RULE_LEVELS:
        return "unavailable"
    try:
        flag = candidate.predict(message)
        if flag is None:
            return "unsupported"
        rule = rule_level != "LOW"
        if flag == rule:
            return "agree_flag" if flag else "agree_clear"
        return "ml_only" if flag else "rules_only"
    except Exception:
        return "unavailable"


def init_shadow(app) -> None:
    if app.config.get("ML_SHADOW_ENABLED") is not True:
        return
    candidate = None
    try:
        candidate = load_candidate(app.config["ML_SHADOW_MODEL_PATH"], app.config["ML_SHADOW_MODEL_SHA256"])
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError):
        # Never put filename or exception text in logs.
        app.logger.warning("ml_shadow_artifact_unavailable")
    app.extensions["ml_shadow"] = candidate
