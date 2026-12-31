"""Frozen-model external positive-only evaluation (IMC 2025 reported smishing).

No source text, URLs, row IDs or per-message labels/predictions in output.
Not a binary balanced benchmark: no negative ground truth in this source.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
from collections import Counter
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import HashingVectorizer

from app.ml_shadow import load_candidate
from pg_lab.data import MAX_CHARS, near_groups, normalize, redact, sms_corpus
from pg_lab.lab import rule_flag

IMC_BLOB = "c16a7d40c19624ffa8c63ad4872fbb0c62d6faa6"
IMC_ROWS = 33869
EN_ROWS, AR_ROWS = 22078, 58
STEP = 11


def git_blob(path: Path) -> str:
    size = path.stat().st_size
    h = hashlib.sha1(b"blob " + str(size).encode() + b"\0")
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sample_full(path: Path):
    if git_blob(path) != IMC_BLOB:
        raise ValueError("Unexpected IMC corpus Git blob")
    count, selected = Counter(), []
    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not {"text", "language"} <= set(reader.fieldnames or ()):
            raise ValueError("Invalid IMC schema")
        for row in reader:
            lang = (row["language"] or "").strip().lower()
            count[lang] += 1
            if lang == "arabic" or lang == "english" and (count[lang] - 1) % STEP == 0:
                selected.append({"language": lang, "text": row["text"] or ""})
    if sum(count.values()) != IMC_ROWS or count["english"] != EN_ROWS or count["arabic"] != AR_ROWS:
        raise ValueError("Unexpected corpus counts")
    return selected


def sample_fingerprint(rows):
    # Canonical UTF-8 JSON lines, includes only the selected text and language;
    # publish the aggregate digest, not the raw content.
    h = hashlib.sha256()
    for row in rows:
        h.update((json.dumps({"language": row["language"], "text": row["text"]},
                             ensure_ascii=False, separators=(",", ":")) + "\n").encode())
    return h.hexdigest()


def dedup_sample(items):
    audit = {"english": Counter(), "arabic": Counter()}
    values = {"english": {}, "arabic": {}}
    for item in items:
        lang = item["language"]
        if lang not in values or not isinstance(item["text"], str):
            raise ValueError("Unexpected sampled record")
        audit[lang]["sampled"] += 1
        text = redact(item["text"])
        key = normalize(text)
        if len(key) < 3 or len(text) > MAX_CHARS:
            audit[lang]["invalid_length"] += 1
            continue
        if key in values[lang]:
            audit[lang]["duplicates"] += 1
            continue
        values[lang][key] = text
    if (audit["english"]["sampled"], audit["arabic"]["sampled"]) != (math.ceil(EN_ROWS / STEP), AR_ROWS):
        raise ValueError("Sample counts do not match predeclared design")
    return values, audit


def overlap(keys, reference, threshold=.85):
    if not keys:
        return set()
    # Fitted on neither labels nor text. Compare against the *entire* audited
    # prior corpus (including its validation/test), a conservative exclusion.
    v = HashingVectorizer(analyzer="char", ngram_range=(3, 5), n_features=2**18,
                          alternate_sign=False, norm="l2")
    ref = v.transform(reference).tocsr()
    cur = v.transform(keys).tocsr()
    hit = set()
    existing = set(reference)
    for i in range(0, len(keys), 128):
        m = (cur[i:i+128] @ ref.T).tocoo()
        hit.update(i + int(j) for j, val in zip(m.row, m.data) if val >= threshold)
    hit.update(i for i, key in enumerate(keys) if key in existing)
    return hit


def cluster_interval(flags, groups):
    ids = sorted(set(groups))
    by_group = {g: [] for g in ids}
    for flag, group in zip(flags, groups):
        by_group[group].append(int(flag))
    tallies = np.array([(sum(v), len(v)) for v in by_group.values()])
    if not len(ids):
        return None
    rng = np.random.default_rng(42)
    values = []
    for _ in range(1000):
        sampled = tallies[rng.integers(0, len(ids), len(ids))].sum(axis=0)
        values.append(sampled[0] / sampled[1])
    return list(map(float, np.quantile(values, [.025, .975])))


def evaluate(items, prior, candidate):
    values, audit = dedup_sample(items)
    ref = [normalize(r.text) for r in prior]
    report = {}
    for lang, value in values.items():
        keys = sorted(value)
        hit = overlap(keys, ref)
        audit[lang]["prior_corpus_overlap"] = len(hit)
        retained = [key for i, key in enumerate(keys) if i not in hit]
        if not retained:
            raise ValueError("No evaluation rows left")
        texts = [value[k] for k in retained]
        groups = near_groups(retained)
        rules = [rule_flag(t) for t in texts]
        pred = [candidate.predict(t) for t in texts]
        covered = sum(p is not None for p in pred)
        positives = sum(p is True for p in pred)
        audit[lang]["retained"] = len(texts)
        report[lang] = {
            "audit": dict(audit[lang]), "template_groups": len(set(groups)),
            "current_rules": {"flagged": sum(rules), "n": len(texts),
                              "reported_positive_flag_rate": sum(rules) / len(texts),
                              "cluster_bootstrap_ci95": cluster_interval(rules, groups)},
            "candidate": {"covered": covered, "abstained": len(texts) - covered,
                          "flagged": positives, "coverage": covered / len(texts),
                          "conditional_positive_flag_rate": positives / covered if covered else None,
                          "all_positive_flag_rate": positives / len(texts),
                          "cluster_bootstrap_ci95_all": cluster_interval([p is True for p in pred], groups)},
        }
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--imc", type=Path, help="Full official research CSV")
    source.add_argument("--verified-sample", type=Path, help="Derived JSONL, only after independently checking source blob and sampling")
    parser.add_argument("--sample-sha256", help="Canonical sample SHA-256; required for preselected JSONL")
    parser.add_argument("--prior-sms", type=Path, required=True)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--model-sha256", required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if args.imc:
        items = sample_full(args.imc)
    else:
        items = [json.loads(line) for line in args.verified_sample.read_text(encoding="utf-8").splitlines()]
        if not args.sample_sha256 or sample_fingerprint(items) != args.sample_sha256:
            parser.error("Derived sample digest mismatch")
    fingerprint = sample_fingerprint(items)
    prior, meta = sms_corpus(args.prior_sms)
    if meta["git_blob"] != meta["expected_mirror_blob"]:
        parser.error("Prior SMS blob mismatch")
    candidate = load_candidate(args.model, args.model_sha256)
    if candidate.source_sha256 != meta["source_sha256"]:
        parser.error("Candidate training source does not match the audited prior corpus")
    report = {
        "source": "Agarwal, Papasavva, Suarez-Tangil and Vasek (2025), ACM IMC, DOI 10.1145/3730567.3764431",
        "source_url": "https://github.com/reportsmishing/Smishing-Dataset-IMC25",
        "license": "CC BY 4.0", "source_git_blob": IMC_BLOB, "source_total": IMC_ROWS,
        "source_language_counts": {"english": EN_ROWS, "arabic": AR_ROWS},
        "sampling": "all Arabic, every 11th English entry from the first, before model evaluation",
        "sample_sha256": fingerprint, "sample_source_check": "full Git blob verified externally" if args.verified_sample else "full Git blob checked at intake",
        "prior_source_sha256": meta["source_sha256"], "model_sha256": args.model_sha256,
        "limitations": ["Reported smishing positives only (no verified negatives); flag rate is not precision, F1, or production accuracy.",
                        "Language labels are from source authors, not independently adjudicated; Arabic subset is small and not verified Saudi dialect.",
                        "Authors redacted PII including URLs; we further mask URL/email/numbers. Existing rules are not evaluated on original unmasked inputs.",
                        "Exact and hashed cosine >=0.85 overlap with prior audited corpus excluded; campaign independence not proven.",
                        "No training or threshold selection on these data. Cluster intervals conditional on heuristic template groups."],
        "results": evaluate(items, prior, candidate),
        "production_promotion_allowed": False,
    }
    with args.report.open("x", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
        f.write("\n")


if __name__ == "__main__":
    main()
