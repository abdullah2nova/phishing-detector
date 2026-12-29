"""Local exact additive explanation of the existing hashed linear margin.

Buckets are not semantic words, can collide, and do not prove malicious intent.
Never called from the API. No input text or feature tokens are returned.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

from app.ml_shadow import MAX_INPUT, features, load_candidate


def explain(candidate, text: str, *, top: int = 5):
    if type(top) is not int or not 1 <= top <= 20:
        raise ValueError("top must be between 1 and 20")
    vector = features(text)
    if vector is None:
        return {"status": "unsupported"}
    terms = [(i, candidate.weights[i] * x) for i, x in vector.items()]
    positive = sorted((t for t in terms if t[1] > 0), key=lambda t: (-t[1], t[0]))[:top]
    negative = sorted((t for t in terms if t[1] < 0), key=lambda t: (t[1], t[0]))[:top]
    selected = {i for i, _ in positive + negative}
    residual = math.fsum(v for i, v in terms if i not in selected)
    margin = candidate.margin(text)
    reconstructed = candidate.intercept + math.fsum(v for _, v in positive + negative) + residual
    return {"status": "shadow_diagnostic", "margin": margin, "intercept": candidate.intercept,
            "flag": margin > 0, "positive_buckets": [{"bucket": i, "contribution": v} for i, v in positive],
            "negative_buckets": [{"bucket": i, "contribution": v} for i, v in negative],
            "other_contributions": residual, "reconstruction_error": abs(reconstructed - margin),
            "limits": "Hash-bucket attribution, not semantic evidence, causal rationale, or probability."}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--model", required=True, type=Path)
    p.add_argument("--model-sha256", required=True)
    p.add_argument("--top", type=int, default=5)
    a = p.parse_args()
    # Bounded stdin, not a shell argument or a request log.
    text = sys.stdin.read(MAX_INPUT + 1)
    print(json.dumps(explain(load_candidate(a.model, a.model_sha256), text, top=a.top), indent=2))


if __name__ == "__main__":
    main()
