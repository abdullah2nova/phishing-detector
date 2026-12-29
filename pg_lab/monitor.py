"""Offline shadow telemetry window analysis. No network or payload collection."""
from __future__ import annotations

import argparse
import json
import math
import re
from pathlib import Path

OUTCOMES = ("agree_clear", "agree_flag", "ml_only", "rules_only", "unsupported", "unavailable")
LINE = re.compile(r'^phishguard_ml_shadow_total\{outcome="([a-z_]+)"\}\s+([0-9.eE+\-]+)(?:\s+\d+)?$')
MAX_SCRAPE = 2 * 1024 * 1024


def parse_scrape(text: str):
    found = {}
    for line in text.splitlines():
        if not line.startswith("phishguard_ml_shadow_total{"):
            continue
        match = LINE.fullmatch(line)
        if not match or match[1] not in OUTCOMES or match[1] in found:
            raise ValueError("Unexpected or duplicate shadow counter")
        number = float(match[2])
        if not math.isfinite(number) or number < 0 or not number.is_integer():
            raise ValueError("Invalid counter")
        found[match[1]] = int(number)
    return {k: found.get(k, 0) for k in OUTCOMES}


def delta(before, after):
    result = {k: after[k] - before[k] for k in OUTCOMES}
    if min(result.values()) < 0:
        raise ValueError("Counter reset or different instance: start a new window")
    return result


def summarize(counts):
    if set(counts) != set(OUTCOMES) or any(type(n) is not int or n < 0 for n in counts.values()):
        raise ValueError("Invalid count window")
    n = sum(counts.values())
    covered = n - counts["unsupported"] - counts["unavailable"]
    return {"n": n, "covered": covered, "coverage": covered / n if n else None,
            "unavailable_fraction": counts["unavailable"] / n if n else None,
            "disagreement_fraction": (counts["ml_only"] + counts["rules_only"]) / covered if covered else None,
            "counts": counts}


def compare(base, recent, min_n=100):
    a, b = summarize(base), summarize(recent)
    review = []
    if min(a["n"], b["n"]) < min_n or min(a["covered"], b["covered"]) < 50:
        return {"status": "insufficient_observations", "baseline": a, "recent": b, "review": review}
    if b["unavailable_fraction"] > .01:
        review.append("unavailable_fraction_above_1_percent")
    if b["coverage"] < .90:
        review.append("coverage_below_90_percent")
    if abs(b["disagreement_fraction"] - a["disagreement_fraction"]) > .10:
        review.append("disagreement_changed_over_10_percentage_points")
    return {"status": "review" if review else "no_demo_threshold_crossed",
            "baseline": a, "recent": b, "review": review,
            "limits": "Demonstration thresholds, not production SLOs; counters lack ground truth and cannot measure accuracy or establish concept drift."}


def read(path):
    if path.stat().st_size > MAX_SCRAPE:
        raise ValueError("Scrape too large")
    return parse_scrape(path.read_text(encoding="utf-8"))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("baseline-start", "baseline-end", "recent-start", "recent-end"):
        p.add_argument("--"+arg, type=Path, required=True)
    a = p.parse_args()
    print(json.dumps(compare(delta(read(a.baseline_start), read(a.baseline_end)),
                             delta(read(a.recent_start), read(a.recent_end))), indent=2))


if __name__ == "__main__":
    main()
