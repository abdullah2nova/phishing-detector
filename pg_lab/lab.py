"""Reproducible offline model comparison using the current deterministic engine."""
from __future__ import annotations

import hashlib
import json
import platform
from collections import Counter
from collections.abc import Callable
from time import perf_counter_ns

import numpy as np
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score
from sklearn.pipeline import make_pipeline
from sklearn.svm import LinearSVC

from pg_lab.data import PARTS, Row, audit, normalize

SEED = 42
RULE_NAME = "Current rules"
HYBRID_NAME = "Hybrid (OR)"
FLAGGED = {"MEDIUM", "HIGH", "CRITICAL"}


def rule_flag(text: str) -> int:
    from app.engine.assessment import assess
    return int(assess(text).level in FLAGGED)


def models():
    # Independent vectorizers, fitted on TRAIN only. Holdout labels never enter fit.
    definitions = {
        "Logistic Regression": LogisticRegression(class_weight="balanced", max_iter=1000, random_state=SEED),
        "Random Forest": RandomForestClassifier(n_estimators=120, min_samples_leaf=2,
                                                class_weight="balanced_subsample",
                                                random_state=SEED, n_jobs=1),
        "Linear SVM": LinearSVC(class_weight="balanced", random_state=SEED, max_iter=5000),
    }
    return {name: make_pipeline(
        TfidfVectorizer(preprocessor=normalize, analyzer="char_wb", ngram_range=(3, 5),
                        max_features=30000, sublinear_tf=True),
        clf,
    ) for name, clf in definitions.items()}


def ratios(tn: int, fp: int, fn: int, tp: int) -> dict:
    def divide(n, d):
        return n / d if d else None
    return {"n": tn + fp + fn + tp, "tn": tn, "fp": fp, "fn": fn, "tp": tp,
            "accuracy": divide(tn + tp, tn + fp + fn + tp),
            "precision": divide(tp, tp + fp), "recall": divide(tp, tp + fn),
            "fpr": divide(fp, fp + tn), "f1": divide(2 * tp, 2 * tp + fp + fn)}


def metrics(y, p):
    return ratios(*map(int, confusion_matrix(y, p, labels=[0, 1]).ravel()))


def shadow_flag(text: str, verdict: int, model) -> dict:
    """Candidate flag is observational. Never downgrade or change the live verdict."""
    try:
        prediction = int(model.predict([text])[0])
        if prediction not in (0, 1):
            raise ValueError("Non-binary prediction")
    except Exception:
        return {"decision": verdict, "ml": None, "hybrid": verdict, "status": "unavailable"}
    return {"decision": verdict, "ml": prediction, "hybrid": max(verdict, prediction), "status": "shadow"}


def paired_interval(rows, y, baseline, candidate, n_resamples=1000):
    """Paired cluster bootstrap of delta F1, conditional on the fitted models."""
    if n_resamples < 1:
        raise ValueError("Expected bootstrap resamples")
    group_ids = sorted({r.group for r in rows})
    by_group = {g: i for i, g in enumerate(group_ids)}
    a, b = np.zeros((len(group_ids), 4), dtype=int), np.zeros((len(group_ids), 4), dtype=int)
    for row, truth, x, z in zip(rows, y, baseline, candidate):
        i = by_group[row.group]
        a[i, int(truth) * 2 + int(x)] += 1
        b[i, int(truth) * 2 + int(z)] += 1
    rng = np.random.default_rng(SEED)
    samples = []
    for _ in range(n_resamples):
        idx = rng.integers(0, len(group_ids), len(group_ids))
        x = ratios(*map(int, a[idx].sum(axis=0)))["f1"]
        z = ratios(*map(int, b[idx].sum(axis=0)))["f1"]
        if x is not None and z is not None:
            samples.append(z - x)
    observed = metrics(y, candidate)["f1"] - metrics(y, baseline)["f1"]
    return {"delta_f1": observed, "ci95": list(map(float, np.quantile(samples, [0.025, 0.975]))) if samples else None,
            "resamples_used": len(samples), "test_groups": len(group_ids)}


def benchmark(rows: list[Row], rule: Callable[[str], int] = rule_flag) -> dict:
    audit(rows)
    split = {part: [r for r in rows if r.split == part] for part in PARTS}
    validation = {}
    trained = models()
    for name, model in trained.items():
        model.fit([r.text for r in split["train"]], [r.label for r in split["train"]])
        pred = model.predict([r.text for r in split["val"]])
        validation[name] = float(f1_score([r.label for r in split["val"]], pred, zero_division=0))
    selected = max(validation, key=validation.get)
    test = split["test"]
    y = np.array([r.label for r in test], dtype=int)
    lang = np.array([r.language for r in test])
    outputs, latency = {}, {}
    for name, model in trained.items():
        values, times = [], []
        for r in test:
            start = perf_counter_ns()
            pred = int(model.predict([r.text])[0])
            times.append((perf_counter_ns() - start) / 1e6)
            values.append(pred)
        outputs[name], latency[name] = np.array(values), np.array(times)
    # Warm the deterministic engine outside timing to avoid measuring lazy data load.
    rule("Meeting scheduled")
    values, times = [], []
    for r in test:
        start = perf_counter_ns()
        values.append(rule(r.text))
        times.append((perf_counter_ns() - start) / 1e6)
    outputs[RULE_NAME], latency[RULE_NAME] = np.array(values, dtype=int), np.array(times)
    if not set(values) <= {0, 1}:
        raise ValueError("Baseline must return binary flags")
    outputs[HYBRID_NAME] = np.maximum(outputs[RULE_NAME], outputs[selected])
    latency[HYBRID_NAME] = latency[RULE_NAME] + latency[selected]
    results = {}
    for name, p in outputs.items():
        masks = {"all": np.ones(len(test), dtype=bool), **{s: lang == s for s in sorted(set(lang))}}
        results[name] = {key: metrics(y[mask], p[mask]) for key, mask in masks.items()}
        results[name]["latency_ms"] = {"median": float(np.median(latency[name])),
                                       "p95": float(np.percentile(latency[name], 95))}
    assert np.all(outputs[HYBRID_NAME] >= outputs[RULE_NAME])
    # No text, per-message content, URLs, or source row identities in the report.
    digest = hashlib.sha256(json.dumps(
        {"truth": y.tolist(), "predictions": {k: v.tolist() for k, v in outputs.items()}},
        sort_keys=True).encode()).hexdigest()
    return {
        "versions": {"python": platform.python_version(), "sklearn": sklearn.__version__, "numpy": np.__version__},
        "seed": SEED, "split": {part: {"n": len(items), "labels": dict(Counter(str(r.label) for r in items)),
                                       "groups": len({r.group for r in items})} for part, items in split.items()},
        "validation_f1": validation, "selected_on_validation": selected,
        "results": results, "prediction_digest": digest,
        "paired_delta_f1": {k: paired_interval(test, y, outputs[RULE_NAME], outputs[k])
                            for k in [selected, HYBRID_NAME]},
    }
