"""The synthetic demo and evaluation dataset (app/demo/dataset.json).

Every text in it was written for PhishGuard: no real messages, people,
credentials or live malicious links. Samples marked ``demo`` are served by
GET /api/samples for the guided demo; the whole set is the labelled input
of scripts/evaluate_rules.py and tests/test_demo_dataset.py.

The dataset only supplies text. Analysing a sample goes through the same
endpoints, authentication, rate limits and AI budget as any other input,
and its result is computed, never stored here.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

DATASET_PATH = Path(__file__).with_name("dataset.json")

KINDS = frozenset({"message", "url"})
LABELS = frozenset({"phishing", "suspicious", "legitimate"})
LANGUAGES = frozenset({"ar-msa", "ar-gulf", "arabizi", "mixed", "en", "none"})


@lru_cache(maxsize=1)
def load_dataset() -> dict[str, Any]:
    with DATASET_PATH.open(encoding="utf-8") as handle:
        return json.load(handle)


def demo_samples() -> list[dict[str, Any]]:
    """The samples shown in the guided demo, without the evaluation-only fields."""
    return [
        {key: sample[key] for key in ("id", "kind", "label", "scenario", "language", "title", "text")}
        for sample in load_dataset()["samples"]
        if sample.get("demo")
    ]
