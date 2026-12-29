"""Offline Platt-style calibration experiment, never a live probability."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
from scipy.special import expit
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import brier_score_loss, log_loss

from app.ml_shadow import load_candidate
from pg_lab.data import sms_corpus


def reliability(y, probabilities):
    p = np.asarray(probabilities, dtype=float)
    y = np.asarray(y, dtype=int)
    if len(y) == 0 or len(p) != len(y) or not np.isfinite(p).all() or np.any((p < 0) | (p > 1)):
        raise ValueError("Invalid reliability inputs")
    if not set(y) <= {0, 1}:
        raise ValueError("Nonbinary outcomes")
    bins, ece = [], 0.
    for i in range(10):
        low, high = i / 10, (i + 1) / 10
        mask = (p >= low) & ((p <= high) if i == 9 else (p < high))
        if not np.any(mask):
            continue
        observed, mean = float(y[mask].mean()), float(p[mask].mean())
        count = int(mask.sum())
        ece += count / len(p) * abs(observed - mean)
        bins.append({"bin": i, "n": count, "mean_prediction": mean, "observed_fraction": observed})
    return {"n": len(y), "brier": float(brier_score_loss(y, p)),
            "log_loss": float(log_loss(y, p, labels=[0, 1])), "ece_10bins": ece, "bins": bins}


def calibrate(rows, candidate):
    parts = {}
    for name in ("val", "test"):
        pairs = [(r.label, candidate.margin(r.text)) for r in rows if r.split == name]
        retained = [(y, m) for y, m in pairs if m is not None]
        labels, margins = zip(*retained)
        if set(labels) != {0, 1}:
            raise ValueError("Calibration split needs both classes")
        parts[name] = (np.array(labels), np.array(margins).reshape(-1, 1), len(pairs) - len(retained))
    y_val, x_val, _ = parts["val"]
    # Only the validation split fits the mapping. The candidate itself stays frozen.
    calibrator = LogisticRegression(C=1.0, random_state=42, max_iter=1000).fit(x_val, y_val)
    results = {}
    for name, (y, x, excluded) in parts.items():
        results[name] = {"abstained": excluded,
                         "unfitted_sigmoid_reference_not_probability": reliability(y, expit(x.ravel())),
                         "fitted_sigmoid": reliability(y, calibrator.predict_proba(x)[:, 1])}
    return results


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--sms", type=Path, required=True)
    p.add_argument("--model", type=Path, required=True)
    p.add_argument("--model-sha256", required=True)
    p.add_argument("--report", type=Path, required=True)
    a = p.parse_args()
    rows, meta = sms_corpus(a.sms)
    model = load_candidate(a.model, a.model_sha256)
    if meta["git_blob"] != meta["expected_mirror_blob"] or model.source_sha256 != meta["source_sha256"]:
        p.error("Model/source identity mismatch")
    results = {"source_sha256": meta["source_sha256"], "model_sha256": a.model_sha256,
               "method": "one-dimensional logistic mapping fit on existing validation margins only",
               "limitations": ["Reuses Phase 2/3 validation and held-out corpus; not a fresh independent calibration assessment.",
                               "Reported held-out results are descriptive within this research distribution; unknown real traffic base rate.",
                               "No coefficients exported, no live probability or threshold change."],
               "results": calibrate(rows, model), "production_promotion_allowed": False}
    with a.report.open("x", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()
