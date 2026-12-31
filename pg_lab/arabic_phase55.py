"""Phase 5.5: predeclared Arabic contrast-learning and independent holdout protocol.

Offline on CPU only: no runtime/threshold changes, model export, API calls,
external weights, or per-record result retention.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import platform
import re
import unicodedata

import numpy as np
from scipy import sparse
import scipy
import sklearn
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline

from pg_lab.arabic_validation import cross_split_audit, fixture_rows as legacy_rows, choose_policy, decisions, triage
from pg_lab.candidate import private_write
from pg_lab.data import Row, normalize
from pg_lab.external_eval import overlap
from pg_lab.generalization import evidence_features
from pg_lab.lab import metrics, paired_interval, rule_flag

FIXTURE = Path(__file__).with_name("arabic_phase55.tsv")
FIXTURE_SHA = "177a4657335faaaaae5f5044ec7c22a536fb20168d92c3a29a455641ab3fb713"
ROOT = Path(__file__).resolve().parents[1]
PARTS = ("train", "val", "test")
REGISTERS = ("msa", "saudi", "gulf", "mixed")
GROUPS = {"train": 10, "val": 4, "test": 6}
SEED = 42
CHOSEN = "contrast_hybrid"
ARABIC_FOLD = str.maketrans({"أ": "ا", "إ": "ا", "آ": "ا", "ٱ": "ا", "ى": "ي"})


def arabic_normalize(text):
    """Fixed script normalization for the lexical research branch only."""
    text = unicodedata.normalize("NFKC", text).translate(ARABIC_FOLD)
    text = "".join(c for c in text if c != "ـ" and unicodedata.category(c) not in ("Mn", "Cf"))
    return normalize(text)


def fixture(path=FIXTURE):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != FIXTURE_SHA:
        raise ValueError("Phase 5.5 fixture digest mismatch")
    rows = []
    for line in raw.decode("utf-8").splitlines():
        if line.startswith("#"):
            continue
        part, family, register, label, text = line.split("|")
        if (part not in PARTS or register not in REGISTERS or label not in ("0", "1")
                or not re.fullmatch(r"[a-z_]{3,32}", family)):
            raise ValueError("Invalid fixed fixture")
        rows.append(Row(text, int(label), register, family, part))
    cross_split_audit(rows)
    if len({arabic_normalize(r.text) for r in rows}) != len(rows):
        raise ValueError("Duplicate after candidate normalization")
    # Audit candidate-normalized inputs too: leakage can emerge after folding.
    cross_split_audit([Row(arabic_normalize(r.text), r.label, r.language, r.group, r.split) for r in rows])
    for part in PARTS:
        selected = [r for r in rows if r.split == part]
        families = {r.group for r in selected}
        counts = Counter((r.group, r.language, r.label) for r in selected)
        if len(families) != GROUPS[part] or counts != Counter(
                (g, reg, label) for g in families for reg in REGISTERS for label in (0, 1)):
            raise ValueError("Fixture must contain exactly one pair per register and family")
    return rows


def _head():
    return LogisticRegression(C=1., max_iter=1000, random_state=SEED, class_weight="balanced")


def _texts(rows):
    return [r.text for r in rows]


def _labels(rows):
    return np.asarray([r.label for r in rows], dtype=int)


def _scores(model, x):
    values = model.predict_proba(x)[:, 1]
    if len(values) != x.shape[0] or not np.isfinite(values).all() or np.any((values < 0) | (values > 1)):
        raise ValueError("Invalid model scores")
    return values


@dataclass
class ContrastModel:
    chars: TfidfVectorizer
    words: TfidfVectorizer
    char_head: LogisticRegression
    hybrid_head: LogisticRegression

    def lexical(self, rows):
        text = _texts(rows)
        chars = self.chars.transform(text)
        words = self.words.transform(text)
        evidence = sparse.csr_matrix(np.asarray([evidence_features(t) for t in text], dtype=float))
        return chars, sparse.hstack((chars, words, evidence), format="csr")

    def score(self, rows):
        chars, both = self.lexical(rows)
        return {"contrast_char": _scores(self.char_head, chars), CHOSEN: _scores(self.hybrid_head, both)}


def fit_contrast(train):
    # The public API accepts train rows only. No validation/test inputs or labels.
    if not train or any(r.split != "train" for r in train) or set(_labels(train)) != {0, 1}:
        raise ValueError("Contrast fitting requires binary train-only rows")
    chars = TfidfVectorizer(preprocessor=arabic_normalize, analyzer="char_wb",
                             ngram_range=(3, 5), sublinear_tf=True, max_features=30000)
    words = TfidfVectorizer(preprocessor=arabic_normalize, analyzer="word",
                             ngram_range=(1, 2), token_pattern=r"(?u)\b\w+\b",
                             sublinear_tf=True, max_features=20000)
    text = _texts(train)
    x, w = chars.fit_transform(text), words.fit_transform(text)
    e = sparse.csr_matrix(np.asarray([evidence_features(t) for t in text], dtype=float))
    y = _labels(train)
    return ContrastModel(chars, words, _head().fit(x, y),
                         _head().fit(sparse.hstack((x, w, e), format="csr"), y))


def fit_legacy(rows):
    train = [r for r in rows if r.split == "train"]
    if not train:
        raise ValueError("Missing legacy train rows")
    # Exactly the Phase 4.2 character-logistic configuration and train split.
    return make_pipeline(TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5),
                                         min_df=1, sublinear_tf=True), _head()).fit(_texts(train), _labels(train))


def _pair_summary(rows, scores, flags):
    pairs = {}
    for i, row in enumerate(rows):
        pairs.setdefault((row.group, row.language), {})[row.label] = i
    if any(set(x) != {0, 1} for x in pairs.values()):
        raise ValueError("Fixed fixture pair incomplete")
    ranked, both_correct, ties = 0, 0, 0
    for pair in pairs.values():
        n, p = pair[0], pair[1]
        both_correct += int(flags[n] == 0 and flags[p] == 1)
        if scores is not None:
            ranked += int(scores[p] > scores[n])
            ties += int(scores[p] == scores[n])
    return {"pairs": len(pairs), "both_correct": both_correct,
            "both_correct_rate": both_correct / len(pairs),
            "positive_scores_higher": ranked if scores is not None else None,
            "score_ties": ties if scores is not None else None}


def evaluate(rows, model, legacy, policy):
    truth = _labels(rows)
    scores = {**model.score(rows),
              "phase42_char": legacy.predict_proba(_texts(rows))[:, 1]}
    preds = {"rules": np.asarray([rule_flag(r.text) for r in rows]),
             **{key: (values >= .5).astype(int) for key, values in scores.items()}}
    def slice_report(mask):
        return {key: metrics(truth[mask], val[mask]) for key, val in preds.items()}
    by_register = {}
    for register in REGISTERS:
        mask = np.array([r.language == register for r in rows])
        by_register[register] = slice_report(mask)
    return {"overall": slice_report(np.ones(len(rows), dtype=bool)),
            "by_register": by_register,
            "contrasts": {key: _pair_summary(rows, scores.get(key), values)
                          for key, values in preds.items()},
            "selective_policy": triage(truth, decisions(scores[CHOSEN], policy)),
            "paired_delta_f1_vs_rules": {key: paired_interval(rows, truth, preds["rules"], values)
                                         for key, values in preds.items() if key != "rules"}}


def perturb(text):
    # Formatting only; no generated attack variants or live-message testing.
    return re.sub(r"([\u0621-\u064a])(?=[\u0621-\u064a])", r"\1ـ", text).replace(" ", "\u2003 ")


def formatting_check(rows, model):
    altered = [Row(perturb(r.text), r.label, r.language, r.group, r.split) for r in rows]
    before, after = model.score(rows), model.score(altered)
    return {key: {"n": len(rows), "flag_flips": int(np.sum((before[key] >= .5) != (after[key] >= .5))),
                  "max_absolute_score_change": float(np.max(np.abs(before[key] - after[key])))}
            for key in before}


def _protocol_fingerprint():
    paths = [Path(__file__), ROOT / "pg_lab" / "arabic_native_holdout.py",
             ROOT / "pg_lab" / "arabic_validation.py", ROOT / "pg_lab" / "generalization.py",
             ROOT / "pg_lab" / "data.py", ROOT / "pg_lab" / "lab.py",
             ROOT / "pg_lab" / "external_eval.py", ROOT / "app" / "services" / "url_analyzer.py",
             *[p for p in (ROOT / "app" / "engine").rglob("*") if p.is_file()
               and "__pycache__" not in p.parts and p.suffix in (".py", ".json", ".dat")]]
    digest = hashlib.sha256(FIXTURE_SHA.encode())
    for path in sorted(set(paths)):
        content = path.read_bytes().replace(b"\r\n", b"\n")
        digest.update((path.relative_to(ROOT).as_posix() + "\0" + hashlib.sha256(content).hexdigest() + "\n").encode())
    # Different exact software versions intentionally require new attestation.
    digest.update((platform.python_version() + "|" + sklearn.__version__ + "|" + np.__version__ + "|" + scipy.__version__).encode())
    return digest.hexdigest()


def model_fingerprint(model, policy, protocol):
    digest = hashlib.sha256(protocol.encode())
    # Weights and tokens are hashed locally only, never written to reports.
    for vectorizer in (model.chars, model.words):
        digest.update(json.dumps({key: int(value) for key, value in vectorizer.vocabulary_.items()}, sort_keys=True, separators=(",", ":")).encode())
        digest.update(np.asarray(vectorizer.idf_, dtype="<f8").tobytes())
    for head in (model.char_head, model.hybrid_head):
        digest.update(np.asarray(head.coef_, dtype="<f8").tobytes())
        digest.update(np.asarray(head.intercept_, dtype="<f8").tobytes())
    # Include exact selected validation-only policy.
    digest.update(json.dumps(list(policy)).encode())
    return digest.hexdigest()


def frozen_experiment():
    rows, old = fixture(), legacy_rows()
    # Baseline is trained on Phase 4.2 train only. Reject near/exact overlap
    # between that training corpus and the fresh fixed test/validation.
    old_train = [normalize(r.text) for r in old if r.split == "train"]
    new_heldout = [normalize(r.text) for r in rows if r.split != "train"]
    if overlap(new_heldout, old_train):
        raise ValueError("Legacy training overlap with new held-out fixture")
    train, val, test = ([r for r in rows if r.split == part] for part in PARTS)
    model, baseline = fit_contrast(train), fit_legacy(old)
    policy = choose_policy(_labels(val), model.score(val)[CHOSEN])
    protocol = _protocol_fingerprint()
    digest = model_fingerprint(model, policy, protocol)
    return rows, old, model, baseline, policy, protocol, digest


def run():
    rows, _, model, baseline, policy, protocol, digest = frozen_experiment()
    test = [r for r in rows if r.split == "test"]
    results = {part: evaluate([r for r in rows if r.split == part], model, baseline, policy)
               for part in ("val", "test")}
    return {"schema": "pg-phase55-arabic-v1", "cohort": "fixed_synthetic_contrast_scenarios",
            "fixture_sha256": FIXTURE_SHA, "protocol_sha256": protocol, "model_fingerprint": digest,
            "versions": {"python": platform.python_version(), "numpy": np.__version__, "sklearn": sklearn.__version__, "scipy": scipy.__version__},
            "splits": {part: {"n": GROUPS[part] * 8, "families": GROUPS[part],
                              "positive": GROUPS[part] * 4, "negative": GROUPS[part] * 4}
                       for part in PARTS},
            "candidate": CHOSEN, "training": "fixed train only; legacy Phase 4.2 train only; no test selection",
            "policy": {"thresholds_from_validation_only": list(policy),
                       "scores_are_calibrated_probabilities": False},
            "results": results, "formatting_check": formatting_check(test, model),
            "native_holdout": {"status": "not_run", "reason": "no_approved_independent_native_corpus"},
            "release": "HOLD", "production_promotion_allowed": False,
            "limitations": ["Authored synthetic scenarios, not received SMS, representative dialects or independent real data.",
                            "Shared words and explicit narrative framing may inflate results. Small family-cluster intervals are descriptive.",
                            "Scores not calibrated on representative data. Triage review is unresolved, not a successful flag or clear.",
                            "No artifact export, automatic promotion, runtime integration or data collection."]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--report", required=True, type=Path)
    p.add_argument("--native-holdout", type=Path)
    p.add_argument("--approved-native-holdout", action="store_true")
    p.add_argument("--expected-model-fingerprint")
    p.add_argument("--frozen-before-month")
    a = p.parse_args()
    try:
        native_options = (a.native_holdout, a.approved_native_holdout, a.expected_model_fingerprint, a.frozen_before_month)
        if any(native_options) and not all(native_options):
            raise ValueError("Approved native data, pinned model fingerprint and prospective cutoff required")
        if a.native_holdout:
            from pg_lab.arabic_native_holdout import evaluate_native
            if a.native_holdout.resolve().is_relative_to(ROOT) or a.report.resolve().is_relative_to(ROOT):
                raise ValueError("Keep native corpus and native report outside the repository")
            result = evaluate_native(a.native_holdout, a.expected_model_fingerprint, a.frozen_before_month)
        else:
            result = run()
        private_write(a.report, (json.dumps(result, indent=2, allow_nan=False) + "\n").encode("utf-8"))
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError) as exc:
        p.exit(2, "Phase 5.5 rejected: " + type(exc).__name__ + "\n")
    print("Phase 5.5 aggregate report written; HOLD")


if __name__ == "__main__":
    main()
