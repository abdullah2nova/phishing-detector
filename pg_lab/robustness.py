"""Paired formatting stability tests. No transformed SMS text is exported."""
from __future__ import annotations

import argparse
import hashlib
import json
import unicodedata
from collections import Counter
from pathlib import Path

from app.ml_shadow import load_candidate
from pg_lab.data import Row, fixture, normalize, sms_corpus
from pg_lab.external_eval import dedup_sample, overlap, sample_fingerprint, sample_full
from pg_lab.lab import rule_flag

# Formatting-only transformations; these are not proven meaning-preserving.
VARIANTS = {"unicode_normalization": lambda s: unicodedata.normalize("NFKC", s),
            "letter_case": str.swapcase,
            "whitespace": lambda s: "  ".join(s.split()),
            "line_breaks": lambda s: "\n".join(s.split()),
            "compatibility_width": lambda s: "".join(chr(ord(c)+0xFEE0) if "!" <= c <= "~" else c for c in s),
            "remove_combining_marks": lambda s: "".join(c for c in s if not unicodedata.combining(c))}


def evaluate(rows, candidate, rules=rule_flag):
    result = {}
    for lang in sorted({row.language for row in rows}):
        subset = [row for row in rows if row.language == lang]
        base_rule = [rules(row.text) for row in subset]
        base_ml = [candidate.predict(row.text) for row in subset]
        outcomes = {}
        for name, transform in VARIANTS.items():
            changed = [transform(row.text) for row in subset]
            alt_rule = [rules(text) for text in changed]
            alt_ml = [candidate.predict(text) for text in changed]
            paired = [(a, b) for a, b in zip(base_ml, alt_ml) if a is not None and b is not None]
            outcomes[name] = {
                "n": len(subset), "text_changed": sum(row.text != alt for row, alt in zip(subset, changed)),
                "rules_decision_changed": sum(a != b for a, b in zip(base_rule, alt_rule)),
                "candidate_both_supported": len(paired),
                "candidate_decision_changed": sum(a != b for a, b in paired),
                "candidate_coverage_changed": sum((a is None) != (b is None) for a, b in zip(base_ml, alt_ml)),
            }
        result[lang] = {"n": len(subset), "labels": dict(Counter(str(r.label) for r in subset)),
                        "candidate_baseline_covered": sum(x is not None for x in base_ml), "variants": outcomes}
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--model", type=Path, required=True)
    p.add_argument("--model-sha256", required=True)
    p.add_argument("--report", type=Path, required=True)
    src = p.add_mutually_exclusive_group()
    src.add_argument("--imc", type=Path)
    src.add_argument("--verified-sample", type=Path)
    p.add_argument("--sample-sha256")
    p.add_argument("--prior-sms", type=Path)
    a = p.parse_args()
    model = load_candidate(a.model, a.model_sha256)
    rows = [r for r in fixture() if r.split == "test"]
    report = {"cohort": "synthetic Phase 2 held-out fixtures; not real attacks or accuracy",
              "model_sha256": a.model_sha256, "variants": list(VARIANTS), "results": evaluate(rows, model),
              "limits": "Formatting-stability smoke test only; not a claim of adversarial robustness."}
    if a.imc or a.verified_sample:
        if not a.prior_sms:
            p.error("--prior-sms required for external overlap checks")
        if a.imc:
            items = sample_full(a.imc)
        else:
            items = [json.loads(line) for line in a.verified_sample.read_text(encoding="utf-8").splitlines()]
            if sample_fingerprint(items) != a.sample_sha256:
                p.error("Sample digest mismatch")
        prior, meta = sms_corpus(a.prior_sms)
        if meta["git_blob"] != meta["expected_mirror_blob"] or model.source_sha256 != meta["source_sha256"]:
            p.error("Prior source identity mismatch")
        reference = [normalize(r.text) for r in prior]
        values, _ = dedup_sample(items)
        external = []
        for lang, v in values.items():
            keys = sorted(v)
            hits = overlap(keys, reference)
            remaining = [k for i, k in enumerate(keys) if i not in hits]
            # Frozen deterministic hash order; all Arabic, up to 100 English.
            chosen = sorted(remaining, key=lambda k: hashlib.sha256(k.encode()).digest())
            if lang == "english":
                chosen = chosen[:100]
            external.extend(Row(v[key], 1, lang, f"{lang}-{i}", "test") for i, key in enumerate(chosen))
        report["external_positive_formatting"] = {"sample_sha256": sample_fingerprint(items),
            "method": "all retained Arabic, up to 100 retained English by fixed normalized-text SHA-256 order",
            "results": evaluate(external, model),
            "limits": "Reported positive-only, masked, paired formatting changes. No precision or attack robustness claim."}
    with a.report.open("x", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()
