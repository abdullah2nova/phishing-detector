"""Train/export one bounded shadow candidate. Source CSVs stay outside git.

This is a new hashed linear model, not the Phase 2 TF-IDF SVM. It is compared
independently so the deployed numeric implementation can be verified exactly.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
from collections import Counter
from pathlib import Path
from time import perf_counter

import numpy as np
import scipy.sparse as sp
import sklearn
from sklearn.svm import LinearSVC

from app.ml_shadow import DIM, SCHEMA, SOURCE, features, parse_candidate
from pg_lab.data import PARTS, fixture, sms_corpus
from pg_lab.lab import metrics, rule_flag

SEED = 42


def matrix(vectors):
    indices, values, indptr = [], [], [0]
    for vec in vectors:
        for idx, value in sorted(vec.items()):
            indices.append(idx)
            values.append(value)
        indptr.append(len(indices))
    return sp.csr_matrix((values, indices, indptr), shape=(len(vectors), DIM))


def train(rows, *, cohort: str, source_sha256: str):
    splits = {p: [] for p in PARTS}
    excluded = Counter()
    for row in rows:
        v = features(row.text)
        if v is None:
            excluded[row.split] += 1
        else:
            splits[row.split].append((row, v))
    for name, items in splits.items():
        if {r.label for r, _ in items} != {0, 1}:
            raise ValueError(f"Missing class after filtering {name}")
    train_rows = splits["train"]
    clf = LinearSVC(class_weight="balanced", C=1.0, random_state=SEED, max_iter=5000)
    clf.fit(matrix([v for _, v in train_rows]), [r.label for r, _ in train_rows])
    artifact = {
        "schema": SCHEMA, "dimension": DIM, "cohort": cohort,
        "source_sha256": source_sha256, "weights": clf.coef_[0].tolist(),
        "intercept": float(clf.intercept_[0]),
    }
    raw = json.dumps(artifact, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    sha = hashlib.sha256(raw).hexdigest()
    exported = parse_candidate(raw, sha, allow_fixture=cohort == "synthetic-fixture")
    report = {"schema": SCHEMA, "cohort": cohort, "source_sha256": source_sha256,
              "artifact_sha256": sha, "artifact_bytes": len(raw),
              "versions": {"python": platform.python_version(), "numpy": np.__version__, "sklearn": sklearn.__version__},
              "excluded_by_inference_gate": dict(excluded), "split": {}, "metrics": {},
              "promotion": "shadow-only; no decision integration; independent Arabic smishing evidence missing"}
    max_error = 0.0
    for name, items in splits.items():
        y = [r.label for r, _ in items]
        x = matrix([v for _, v in items])
        ref = clf.decision_function(x)
        start = perf_counter()
        actual = np.array([exported.margin(r.text) for r, _ in items])
        elapsed = perf_counter() - start
        error = float(np.max(np.abs(ref - actual)))
        max_error = max(max_error, error)
        reference_predictions = clf.predict(x)
        candidate = (actual > 0).astype(int)
        if error > 1e-9 or not np.array_equal(reference_predictions, candidate):
            raise ValueError("Exported candidate differs from fitted model")
        report["split"][name] = {"n": len(items), "positive": int(sum(y)), "groups": len({r.group for r, _ in items})}
        report["metrics"][name] = {"candidate": metrics(y, candidate), "mean_inference_ms": elapsed * 1000 / len(items)}
        if name == "test":
            rules = np.array([rule_flag(r.text) for r, _ in items])
            report["metrics"][name]["masked_rules"] = metrics(y, rules)
            report["metrics"][name]["or_experiment_not_deployed"] = metrics(y, np.maximum(rules, candidate))
    report["max_margin_error"] = max_error
    report["validation_shadow_gate"] = bool(report["metrics"]["val"]["candidate"]["precision"] is not None
        and report["metrics"]["val"]["candidate"]["precision"] >= .85
        and report["metrics"]["val"]["candidate"]["recall"] >= .85)
    report["production_promotion_allowed"] = False
    return raw, report


def private_write(path: Path, data: bytes) -> None:
    # No existing artifact is overwritten; operator controls the directory.
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    src = parser.add_mutually_exclusive_group(required=True)
    src.add_argument("--sms", type=Path)
    src.add_argument("--fixture", action="store_true")
    parser.add_argument("--artifact", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if args.artifact.resolve() == args.report.resolve():
        parser.error("Artifact and report paths must differ")
    if args.sms:
        rows, source = sms_corpus(args.sms)
        if source["git_blob"] != source["expected_mirror_blob"]:
            parser.error("SMS input must match the audited mirror")
        cohort = SOURCE
        digest = source["source_sha256"]
    else:
        rows = fixture()
        cohort = "synthetic-fixture"
        digest = hashlib.sha256(Path(__file__).with_name("fixtures.txt").read_bytes()).hexdigest()
    raw, report = train(rows, cohort=cohort, source_sha256=digest)
    # Never emit a candidate artifact on a failed real validation gate.
    if cohort == SOURCE and not report["validation_shadow_gate"]:
        private_write(args.report, (json.dumps(report, indent=2) + "\n").encode())
        raise SystemExit("Candidate did not meet predeclared shadow validation floor")
    private_write(args.artifact, raw)
    private_write(args.report, (json.dumps(report, indent=2) + "\n").encode())
    print(f"Artifact digest: {report['artifact_sha256']} | test n={report['split']['test']['n']}")


if __name__ == "__main__":
    main()
