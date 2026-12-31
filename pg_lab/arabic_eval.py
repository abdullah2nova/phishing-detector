"""Separate Arabic SMS spam/ham evaluation, never a smishing-label substitute."""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections import Counter
from pathlib import Path

import numpy as np
from sklearn.model_selection import StratifiedGroupKFold

from pg_lab.data import Row, audit, near_groups, normalize, redact, ARABIC, MAX_CHARS
from pg_lab.lab import benchmark

EXPECTED_BLOB = "4fcd0d5af0b483e4a10bda7d9a44f9a808ef9ecf"


def arabic_corpus(path: Path):
    raw = path.read_bytes()
    blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    if blob != EXPECTED_BLOB:
        raise ValueError("Input does not match the audited public dataset")
    counts = Counter()
    unique = {}
    conflicts = set()
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if set(reader.fieldnames or ()) != {"SMS", "Sentiment"}:
            raise ValueError("Unexpected CSV columns")
        for item in reader:
            counts["raw"] += 1
            label, original = (item["Sentiment"] or "").strip(), item["SMS"] or ""
            if label not in ("0", "1"):
                counts["invalid_label"] += 1
                continue
            counts["raw_ham" if label == "0" else "raw_spam"] += 1
            if len(ARABIC.findall(original)) < 3:
                counts["excluded_script"] += 1
                continue
            text = redact(original)
            key = normalize(text)
            if len(key) < 3 or len(text) > MAX_CHARS:
                counts["excluded_length"] += 1
                continue
            if key in unique:
                counts["duplicate_rows"] += 1
                if unique[key][1] != int(label):
                    conflicts.add(key)
                continue
            unique[key] = text, int(label)
    counts["conflicting_groups_removed"] = len(conflicts)
    keys, texts, labels = zip(*[(k, *unique[k]) for k in sorted(unique) if k not in conflicts])
    groups = near_groups(list(keys))
    parts = [""] * len(keys)
    splitter = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    for fold, (_, indices) in enumerate(splitter.split(np.zeros(len(keys)), labels, groups)):
        for i in indices:
            parts[i] = "test" if fold == 0 else "val" if fold == 1 else "train"
    rows = [Row(t, y, "ar", g, s) for t, y, g, s in zip(texts, labels, groups, parts)]
    audit(rows)
    counts["retained"] = len(rows)
    counts["template_groups"] = len(set(groups))
    return rows, {"git_blob": blob, "sha256": hashlib.sha256(raw).hexdigest(),
                  "source": "Khalid Alsantali et al., Arabic-SMS-Spam-Data",
                  "source_url": "https://github.com/KhalidAlsantali/Arabic-SMS-Spam-Data",
                  "license": "GPL-3.0 per repository metadata; aggregate metrics only",
                  "labels": {"0": "ham", "1": "spam (mixed phishing and unsolicited advertising; not smishing ground truth)"},
                  "audit": dict(counts)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--csv", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    rows, source = arabic_corpus(args.csv)
    result = benchmark(rows)
    report = {"source": source, "task": "Arabic spam vs ham (NOT smishing evaluation)",
              "limits": ["Research authors report Saudi-relevant collected messages; collection/consent not independently verified.",
                         "Rules flag rate on spam is not phishing recall. Ham FPR is descriptive for this cohort.",
                         "Masked input; no claim about production traffic or native dialect balance.",
                         "The runtime Latin shadow candidate abstains on Arabic and is not trained on these messages."],
              **result}
    with args.report.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


if __name__ == "__main__":
    main()
