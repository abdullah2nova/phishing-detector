"""Phase 4.1: offline, source-balanced Latin SVM + bilingual evidence transfer.

No runtime integration or model export. The IMC challenge is reused for
comparability, never fitted or used for threshold/model selection.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
from collections import Counter
from pathlib import Path

import numpy as np
import sklearn
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC

from app.engine.assessment import assess
from app.engine.catalog import GOALS
from app.engine.evidence import CATEGORIES
from app.ml_shadow import features, load_candidate
from pg_lab.arabic_eval import arabic_corpus
from pg_lab.candidate import matrix, private_write
from pg_lab.data import MAX_CHARS, fixture, near_groups, normalize, redact, sms_corpus
from pg_lab.external_eval import cluster_interval, dedup_sample, overlap, sample_fingerprint
from pg_lab.lab import metrics

NCSU_BLOB = "cc997c305ea6fba930fdeb314b80a35688f8869c"
NCSU_SAMPLE_SHA = "2018a6cd7c44513483796ee0b20ab3c48151e2c0d991e1e3e9112258051c23c4"
IMC_SAMPLE_SHA = "3662722282006ecba3d0718d780da9f7ccd06ab0315b5b0e6bf10ab1e624be20"
BASE_SHA = "e30b7920fbac3e25700ef77a348fd0098f4934e9062828ddf555951fcfb58897"
FEATURE_NAMES = (
    "risk_score", *("category:" + c for c in CATEGORIES),
    *("goal:" + g for g in GOALS if g != "none"),
    "risk_groups", "mitigation_groups", "protective_advice", "awareness_context",
    "request_count", "claim_count",
)


def evidence_features(text):
    """Bounded bilingual engine evidence, no raw text, source, script or ID bins."""
    if not isinstance(text, str) or not 0 < len(text) <= MAX_CHARS:
        raise ValueError("Invalid evidence input")
    a = assess(text)
    goals = set(a.goals())
    items = [a.evidence[i] for i in a.scored.counted]
    vector = [
        a.score / 100,
        *(a.scored.category_scores.get(c, 0) / 100 for c in CATEGORIES),
        *(int(g in goals) for g in GOALS if g != "none"),
        min(8, sum(e.polarity == "risk" for e in items)) / 8,
        min(8, sum(e.polarity == "mitigating" for e in items)) / 8,
        int(bool(a.language.protective)),
        int(any(e.code == "awareness_context" for e in a.language.evidence)),
        min(8, len(a.language.requests)) / 8,
        min(8, len(a.language.claims)) / 8,
    ]
    assert len(vector) == len(FEATURE_NAMES) and all(0 <= v <= 1 for v in vector)
    return vector


def source_weights(sources, masses):
    """Equal total weight per declared cohort mass, independent of sample size."""
    counts = Counter(sources)
    if set(counts) != set(masses) or any(v <= 0 for v in masses.values()) or not np.isclose(sum(masses.values()), 1):
        raise ValueError("Invalid source balancing configuration")
    return np.array([len(sources) * masses[s] / counts[s] for s in sources])


def clean_aux(items, references):
    audit = Counter(sampled=len(items))
    unique = {}
    for item in items:
        if set(item) != {"language", "text"} or item["language"] != "latin" or not isinstance(item["text"], str):
            raise ValueError("Unexpected auxiliary sample schema")
        t = redact(item["text"])
        k = normalize(t)
        if not k or features(t) is None:
            audit["unsupported"] += 1
        elif k in unique:
            audit["exact_duplicate"] += 1
        else:
            unique[k] = t
    keys = sorted(unique)
    for name, values in references.items():
        hit = overlap(keys, values)
        audit[name + "_overlap_excluded"] = len(hit)
        keys = [k for i, k in enumerate(keys) if i not in hit]
    if not keys:
        raise ValueError("No independent auxiliary examples")
    # Cap identical/near-duplicate campaign templates to one representative.
    chosen = {}
    for key, group in zip(keys, near_groups(keys)):
        chosen.setdefault(group, unique[key])
    audit["within_source_template_excluded"] = len(keys) - len(chosen)
    audit["retained"] = len(chosen)
    return list(chosen.values()), dict(audit)


def train_models(prior, aux):
    # Prior class and auxiliary source balancing: 50% negatives, 25% each positive cohort.
    latin = [r for r in prior if r.split == "train" and features(r.text) is not None]
    texts = [r.text for r in latin] + aux
    y = [r.label for r in latin] + [1] * len(aux)
    sources = ["prior_positive" if r.label else "prior_negative" for r in latin] + ["aux_positive"] * len(aux)
    weights = source_weights(sources, {"prior_negative": .5, "prior_positive": .25, "aux_positive": .25})
    svm = LinearSVC(C=1, max_iter=5000, random_state=42)
    svm.fit(matrix([features(t) for t in texts]), y, sample_weight=weights)

    # Transfer model deliberately uses no real Arabic dataset for fitting: there
    # are no Arabic auxiliary positives. Synthetic paired TRAIN fixtures provide
    # limited native-script examples, with <=10% total training mass.
    synthetic = [r for r in fixture() if r.split == "train" and r.language == "ar"]
    et = texts + [r.text for r in synthetic]
    ey = y + [r.label for r in synthetic]
    es = sources + ["fixture_positive" if r.label else "fixture_negative" for r in synthetic]
    ew = source_weights(es, {"prior_negative": .45, "prior_positive": .225,
                             "aux_positive": .225, "fixture_negative": .05, "fixture_positive": .05})
    transfer = LogisticRegression(C=1, max_iter=1000, random_state=42)
    transfer.fit(np.array([evidence_features(t) for t in et]), ey, sample_weight=ew)
    return svm, transfer, dict(Counter(sources)), dict(Counter(es))


def predict_svm(model, text):
    v = features(text)
    return None if v is None else bool(model.decision_function(matrix([v]))[0] > 0)


def predict_transfer(model, text):
    return bool(model.decision_function([evidence_features(text)])[0] > 0)


def positive_or_negative_cohort(flags, groups, *, positive):
    if not flags or len(flags) != len(groups):
        raise ValueError("Empty or invalid cohort")
    n = len(flags)
    covered = sum(x is not None for x in flags)
    flagged = sum(x is True for x in flags)
    return {"n": n, "covered": covered, "abstained": n - covered, "flagged": flagged,
            "coverage": covered / n,
            ("positive_flag_rate" if positive else "negative_flag_rate"): flagged / n,
            "conditional_flag_rate": flagged / covered if covered else None,
            "cluster_ci95_all": cluster_interval([x is True for x in flags], groups)}


def compare_binary(rows, predictions):
    y = [r.label for r in rows]
    return {name: metrics(y, [int(fn(r.text)) for r in rows]) for name, fn in predictions.items()}


def experiment(prior, ar, challenge, aux, baseline):
    values, challenge_audit = dedup_sample(challenge)
    prior_keys = [normalize(r.text) for r in prior]
    challenge_keys = [k for lang in values.values() for k in lang]
    ar_keys = [normalize(r.text) for r in ar]
    synthetic_keys = [normalize(r.text) for r in fixture()]
    clean, audit = clean_aux(aux, {
        "prior": prior_keys, "reused_challenge": challenge_keys,
        "arabic_source": ar_keys, "fixture": synthetic_keys,
    })
    svm, transfer, latin_counts, transfer_counts = train_models(prior, clean)
    models = {
        "rules": lambda t: assess(t).level != "LOW",
        "phase3": baseline.predict,
        "source_balanced_svm": lambda t: predict_svm(svm, t),
        "bilingual_evidence_transfer": lambda t: predict_transfer(transfer, t),
    }
    result = {
        "auxiliary_audit": audit, "train_counts_svm": latin_counts,
        "train_counts_transfer": transfer_counts, "evidence_feature_names": FEATURE_NAMES,
        "latin_binary": {}, "imc25_reused_positive_only": {},
        "arabic_ham_negative_only": {}, "arabic_fixture_binary": {},
    }
    for part in ("val", "test"):
        rows = [r for r in prior if r.split == part and features(r.text) is not None]
        result["latin_binary"][part] = compare_binary(rows, models)
    for lang, val in values.items():
        keys = sorted(val)
        hit = overlap(keys, prior_keys)
        retained = [k for i, k in enumerate(keys) if i not in hit]
        texts = [val[k] for k in retained]
        groups = near_groups(retained)
        result["imc25_reused_positive_only"][lang] = {
            "audit": {**dict(challenge_audit[lang]), "prior_overlap": len(hit), "retained": len(texts)},
            "models": {name: positive_or_negative_cohort([fn(t) for t in texts], groups, positive=True)
                       for name, fn in models.items()},
        }
    for part in ("val", "test"):
        # Generic Arabic spam is excluded, never used as phishing ground truth.
        rows = [r for r in ar if r.split == part and r.label == 0]
        result["arabic_ham_negative_only"][part] = {
            name: positive_or_negative_cohort([fn(r.text) for r in rows], [r.group for r in rows], positive=False)
            for name, fn in models.items()
        }
        rows = [r for r in fixture() if r.split == part and r.language == "ar"]
        result["arabic_fixture_binary"][part] = compare_binary(rows, {
            k: fn for k, fn in models.items() if k in ("rules", "bilingual_evidence_transfer")
        })
    result["validation_floor_latin"] = {
        name: bool(vals["precision"] is not None and vals["precision"] >= .85 and vals["recall"] >= .85)
        for name, vals in result["latin_binary"]["val"].items()
    }
    result["production_promotion_allowed"] = False
    return result


def load_jsonl(path, sha, *, canonical=False):
    raw = path.read_bytes()
    items = [json.loads(line) for line in raw.splitlines()]
    actual = sample_fingerprint(items) if canonical else hashlib.sha256(raw).hexdigest()
    if actual != sha:
        raise ValueError("Unexpected input sample digest")
    return items


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("prior-sms", "arabic-sms", "aux-sample", "imc-sample", "baseline", "report"):
        p.add_argument("--" + name, type=Path, required=True)
    a = p.parse_args()
    prior, prior_meta = sms_corpus(a.prior_sms)
    if prior_meta["git_blob"] != prior_meta["expected_mirror_blob"]:
        p.error("Unexpected prior SMS blob")
    ar, ar_meta = arabic_corpus(a.arabic_sms)
    aux = load_jsonl(a.aux_sample, NCSU_SAMPLE_SHA)
    challenge = load_jsonl(a.imc_sample, IMC_SAMPLE_SHA, canonical=True)
    baseline = load_candidate(a.baseline, BASE_SHA)
    if baseline.source_sha256 != prior_meta["source_sha256"]:
        p.error("Baseline source mismatch")
    report = {
        "schema": "pg-phase41-v1", "versions": {"python": platform.python_version(), "numpy": np.__version__, "sklearn": sklearn.__version__},
        "provenance": {"aux_source": "Nahapetyan et al., IEEE S&P 2024, DOI 10.1109/SP54263.2024.00169",
                       "aux_url": "https://github.com/wspr-ncsu/sms-phishing",
                       "aux_blob": NCSU_BLOB, "aux_sample_sha256": NCSU_SAMPLE_SHA,
                       "aux_full_blob_verified_at_intake": True,
                       "aux_parsed_records": 68029, "aux_latin_eligible_records": 40600,
                       "aux_unique_masked_latin": 15466, "aux_arabic_eligible_records": 0,
                       "imc_sample_sha256": IMC_SAMPLE_SHA, "baseline_sha256": BASE_SHA,
                       "prior_sha256": prior_meta["source_sha256"], "arabic_sha256": ar_meta["sha256"]},
        "limitations": [
            "No new verified native Arabic smishing training data. Transfer is rule-derived + small synthetic Arabic TRAIN fixtures, not a native Arabic classifier.",
            "Auxiliary positives only; prior ham differs in source. Source and URL-placeholder confounding are possible.",
            "IMC25 challenge and prior test were observed in earlier phases; reuse is diagnostic, not independent prospective validation.",
            "Exact and cosine >=0.85 overlap exclusions are heuristic; campaign independence is not guaranteed.",
            "Arabic source ham and IMC Arabic positives reported separately. Arabic F1/precision/accuracy cannot be estimated across these sources.",
            "Masked input, no live requests, no new runtime artifact or model promotion.",
        ],
        **experiment(prior, ar, challenge, aux, baseline),
    }
    private_write(a.report, (json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode())
    print("Phase 4.1 report written; release HOLD")


if __name__ == "__main__":
    main()
