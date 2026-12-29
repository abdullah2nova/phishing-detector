"""Offline dual-review metadata intake; never stores messages or auto-retrains.

A manifest is a human attestation workflow, not proof that consent was obtained.
Opaque IDs refer to locally controlled records and provenance held separately.
"""
from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter
from pathlib import Path

FIELDS = ("case_id", "provenance_id", "rights_basis", "language", "dialect", "channel",
          "campaign_id", "split", "reviewer_a", "reviewer_b", "label_a", "label_b")
OPAQUE = re.compile(r"[0-9a-f]{32}\Z")
LABELS = {"ham", "smishing", "spam", "uncertain"}
ENUMS = {"rights_basis": {"consented", "public_research_licensed"},
         "language": {"ar", "en", "mixed", "other"},
         "dialect": {"saudi", "gulf_other", "msa", "other", "unknown", "not_applicable"},
         "channel": {"sms", "email", "chat", "other"},
         "split": {"train", "val", "test"}, "label_a": LABELS, "label_b": LABELS}
MAX_BYTES = 2 * 1024 * 1024


def assess_manifest(rows):
    seen, campaigns, counts, ready = set(), {}, Counter(), Counter()
    for row in rows:
        if set(row) != set(FIELDS) or any(not isinstance(row[k], str) for k in FIELDS):
            raise ValueError("Manifest schema mismatch")
        if not all(OPAQUE.fullmatch(row[k]) for k in ("case_id", "provenance_id", "campaign_id", "reviewer_a", "reviewer_b")):
            raise ValueError("Only opaque random identifiers accepted; no PII or text")
        if row["case_id"] in seen:
            raise ValueError("Duplicate case ID")
        seen.add(row["case_id"])
        for k, allowed in ENUMS.items():
            if row[k] not in allowed:
                raise ValueError("Invalid metadata category")
        if row["reviewer_a"] == row["reviewer_b"]:
            raise ValueError("Two distinct reviewer IDs required")
        if campaigns.setdefault(row["campaign_id"], row["split"]) != row["split"]:
            raise ValueError("Campaign split leakage")
        counts["total"] += 1
        if row["label_a"] != row["label_b"]:
            counts["second_review_disagreement"] += 1
            continue
        label = row["label_a"]
        if label == "uncertain":
            counts["uncertain"] += 1
            continue
        if label == "spam":
            counts["generic_spam_not_smishing"] += 1
            continue
        counts["binary_review_agreement"] += 1
        ready[(row["language"], row["split"], label)] += 1
    return {"counts": dict(counts), "campaign_groups": len(campaigns),
            "binary_agreement_only": [{"language": l, "split": s, "label": y, "n": n}
                                      for (l, s, y), n in sorted(ready.items())],
            "scope": "metadata only; operator must separately validate consent/provenance, adjudication and group independence",
            "training_authorized": False, "production_promotion_allowed": False}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--manifest", required=True, type=Path)
    p.add_argument("--report", required=True, type=Path)
    a = p.parse_args()
    if a.manifest.stat().st_size > MAX_BYTES:
        p.error("Manifest too large")
    with a.manifest.open(encoding="utf-8-sig", newline="") as f:
        r = csv.DictReader(f)
        if tuple(r.fieldnames or ()) != FIELDS:
            p.error("Use the metadata-only example header")
        report = assess_manifest(r)
    with a.report.open("x", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()
