"""Fail-closed comparison of operator-attested, aggregate shadow windows.

Nothing is collected from live requests here. A comparison is an outcome
mix shift, not feature drift, concept drift, accuracy, or a production SLO.
"""
from __future__ import annotations

from datetime import datetime
import hashlib
import json
import math

from app.ml_shadow import HEX
from pg_lab.monitor import OUTCOMES, compare

MAX_COUNT = 1_000_000_000
MIN_WINDOW = 100
MIN_COVERED = 50
JSD_REVIEW = .10


def _digest(value):
    return isinstance(value, str) and HEX.fullmatch(value) is not None


def _instant(value):
    if not isinstance(value, str) or len(value) != 20:
        raise ValueError("Expected UTC timestamp YYYY-MM-DDTHH:MM:SSZ")
    instant = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    if instant.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
        raise ValueError("Noncanonical UTC timestamp")
    return instant


def _window(value, digest):
    fields = {"model_sha256", "collection_sha256", "start_utc", "end_utc", "counts"}
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError("Unexpected window shape")
    if value["model_sha256"] != digest or not _digest(value["collection_sha256"]):
        raise ValueError("Mismatched model or invalid collection identity")
    start, end = _instant(value["start_utc"]), _instant(value["end_utc"])
    if start >= end:
        raise ValueError("Window must have positive duration")
    counts = value["counts"]
    if (not isinstance(counts, dict) or set(counts) != set(OUTCOMES)
            or any(type(x) is not int or not 0 <= x <= MAX_COUNT for x in counts.values())
            or sum(counts.values()) > MAX_COUNT):
        raise ValueError("Invalid aggregate shadow counts")
    return start, end, counts


def _wilson(success, total):
    if total == 0:
        return None
    p, z = success / total, 1.959963984540054
    denominator = 1 + z * z / total
    center = (p + z * z / (2 * total)) / denominator
    radius = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denominator
    return [max(0., center - radius), min(1., center + radius)]


def _jsd(a, b):
    """Jensen-Shannon divergence (base 2, bounded 0..1); no smoothing."""
    if not sum(a.values()) or not sum(b.values()):
        return None
    p = [a[k] / sum(a.values()) for k in OUTCOMES]
    q = [b[k] / sum(b.values()) for k in OUTCOMES]
    def kl_half(first, second):
        return .5 * math.fsum(x * math.log2(x / ((x + y) / 2))
                              for x, y in zip(first, second) if x)
    return min(1., max(0., kl_half(p, q) + kl_half(q, p)))


def demo_manifest(digest):
    """Explicitly synthetic counts, never a production observation."""
    collection = "d" * 64
    return {"schema": "pg-shadow-windows-v1", "provenance": "synthetic_demo",
            "baseline": {"model_sha256": digest, "collection_sha256": collection,
                         "start_utc": "2000-01-01T00:00:00Z", "end_utc": "2000-01-02T00:00:00Z",
                         "counts": dict(zip(OUTCOMES, (700, 160, 45, 45, 40, 10)))},
            "recent": {"model_sha256": digest, "collection_sha256": collection,
                       "start_utc": "2000-01-02T00:00:00Z", "end_utc": "2000-01-03T00:00:00Z",
                       "counts": dict(zip(OUTCOMES, (350, 160, 240, 65, 160, 25)))}}


def assess_windows(manifest, digest, *, synthetic=False):
    if not _digest(digest):
        raise ValueError("Invalid candidate identity")
    if not isinstance(manifest, dict) or set(manifest) != {"schema", "provenance", "baseline", "recent"}:
        raise ValueError("Unexpected window manifest")
    expected = "synthetic_demo" if synthetic else "operator_attested_aggregate"
    if manifest["schema"] != "pg-shadow-windows-v1" or manifest["provenance"] != expected:
        raise ValueError("Window provenance mismatch")
    _, base_end, base = _window(manifest["baseline"], digest)
    recent_start, _, recent = _window(manifest["recent"], digest)
    if (base_end > recent_start
            or manifest["baseline"]["collection_sha256"] != manifest["recent"]["collection_sha256"]):
        raise ValueError("Overlapping windows or different collection identity")
    result = compare(base, recent, min_n=MIN_WINDOW)
    for name in ("baseline", "recent"):
        summary = result[name]
        c = summary["counts"]
        summary["coverage_wilson95_descriptive"] = _wilson(summary["covered"], summary["n"])
        summary["disagreement_wilson95_descriptive"] = _wilson(
            c["ml_only"] + c["rules_only"], summary["covered"])
    sufficient = min(result[k]["n"] for k in ("baseline", "recent")) >= MIN_WINDOW and min(
        result[k]["covered"] for k in ("baseline", "recent")) >= MIN_COVERED
    divergence = _jsd(base, recent) if sufficient else None
    if divergence is not None and divergence > JSD_REVIEW:
        result["review"].append("shadow_outcome_js_divergence_above_demo_threshold")
        result["status"] = "review"
    return {**result, "provenance": expected, "outcome_js_divergence_bits": divergence,
            "manifest_sha256": hashlib.sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
            "window_identity": {name: {key: manifest[name][key] for key in ("start_utc", "end_utc", "collection_sha256")}
                                for name in ("baseline", "recent")},
            "demo_thresholds": {"min_window": MIN_WINDOW, "min_covered": MIN_COVERED,
                                "js_divergence": JSD_REVIEW},
            "limits": "Operator-attested counter deltas, not authenticated telemetry. "
                      "Wilson intervals assume independent Bernoulli observations; descriptive only. "
                      "Outcome-mix shift and demo thresholds do not establish concept drift, accuracy or SLO compliance.",
            "production_promotion_allowed": False}
