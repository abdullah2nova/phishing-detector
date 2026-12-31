"""Dataset intake and deterministic, group-aware splits.

No network access. Never write source messages or redacted messages to reports.
"""
from __future__ import annotations

import csv
import hashlib
import html
import re
import unicodedata
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.model_selection import StratifiedGroupKFold

ROOT = Path(__file__).resolve().parent
MAX_CHARS = 4096
SOURCE_BLOB = "30aa7accdb18d8d932f296c70f95090d46eb7c39"
PARTS = ("train", "val", "test")
# Placeholders are plain text. No link is opened or passed to a network client.
EMAIL = re.compile(r"(?i)\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b")
URL = re.compile(r'(?i)(?:https?://|www\.)[^\s<>]+|\b(?:[a-z0-9-]+\.)+[a-z]{2,}(?:/[^\s<>]*)?')
NUMBER = re.compile(r"\d+(?:[\s()+.,-]*\d+)*")
ARABIC = re.compile(r"[\u0600-\u06ff\u0750-\u077f\u08a0-\u08ff]")
LATIN = re.compile(r"[a-zA-Z]")


@dataclass(frozen=True)
class Row:
    text: str
    label: int
    language: str
    group: str
    split: str


def normalize(text: str) -> str:
    return " ".join(re.sub(r"[\W_]+", " ", unicodedata.normalize("NFKC", text).casefold()).split())


def redact(text: str) -> str:
    text = unicodedata.normalize("NFKC", html.unescape(text))
    text = EMAIL.sub(" EMAILTOKEN ", text)
    text = URL.sub(" URLTOKEN ", text)
    text = NUMBER.sub(" NUMTOKEN ", text)
    return " ".join(text.split())


def fixture() -> list[Row]:
    rows = []
    for i, line in enumerate((ROOT / "fixtures.txt").read_text(encoding="utf-8").splitlines()):
        part, *texts = line.split("|")
        if len(texts) != 4:
            raise ValueError("Invalid fixture")
        for j, text in enumerate(texts):
            rows.append(Row(text, j // 2, ("en", "ar")[j % 2], f"f{i}", part))
    audit(rows)
    return rows


def audit(rows: list[Row]) -> None:
    if not rows:
        raise ValueError("Empty data")
    groups: dict[str, str] = {}
    seen: set[str] = set()
    labels: dict[str, set[int]] = defaultdict(set)
    for row in rows:
        key = normalize(row.text)
        if (row.split not in PARTS or not row.group or row.label not in (0, 1)
                or not key or len(row.text) > MAX_CHARS):
            raise ValueError("Invalid row")
        if groups.setdefault(row.group, row.split) != row.split:
            raise ValueError("Group overlap")
        if key in seen:
            raise ValueError("Duplicate normalized message")
        seen.add(key)
        labels[row.split].add(row.label)
    if any(labels[k] != {0, 1} for k in PARTS):
        raise ValueError("Each split needs both classes")


def near_groups(texts: list[str], threshold: float = 0.85) -> list[str]:
    """Connected components of cosine >= threshold on hashed char 3-5 grams.

    Stateless feature hashing is for grouping only (no label or fitted vocabulary).
    Blockwise sparse product avoids a dense N-by-N allocation.
    Threshold is a predeclared heuristic, not proof of campaign independence.
    """
    if not 0 < threshold <= 1:
        raise ValueError("Invalid threshold")
    vectorizer = HashingVectorizer(analyzer="char", ngram_range=(3, 5),
                                  n_features=2**18, alternate_sign=False, norm="l2")
    matrix = vectorizer.transform(texts).tocsr()
    parent = list(range(len(texts)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    for i in range(0, len(texts), 128):
        similarity = (matrix[i:i + 128] @ matrix.T).tocoo()
        for r, c, value in zip(similarity.row, similarity.col, similarity.data):
            a, b = i + int(r), int(c)
            if b > a and value >= threshold:
                ra, rb = find(a), find(b)
                if ra != rb:
                    parent[max(ra, rb)] = min(ra, rb)
    return [f"g{find(i)}" for i in range(len(texts))]


def sms_corpus(path: Path) -> tuple[list[Row], dict]:
    """Train/val/test a published ham vs smishing corpus, excluding generic spam."""
    counts: Counter = Counter()
    unique: dict[str, tuple[str, int]] = {}
    conflicting: set[str] = set()
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if not {"LABEL", "TEXT"} <= set(reader.fieldnames or ()):
            raise ValueError("Expected LABEL,TEXT columns")
        for item in reader:
            counts["raw"] += 1
            label = (item["LABEL"] or "").strip().casefold()
            if label == "spam":
                counts["excluded_spam"] += 1
                continue
            if label not in {"ham", "smishing"}:
                counts["excluded_unknown_label"] += 1
                continue
            original = item["TEXT"] or ""
            # Cohort is Latin-script-dominant, not a verified language label.
            if len(LATIN.findall(original)) < 3 or ARABIC.search(original):
                counts["excluded_script"] += 1
                continue
            text = redact(original)
            key = normalize(text)
            if len(key) < 3 or len(text) > MAX_CHARS:
                counts["excluded_length"] += 1
                continue
            y = int(label == "smishing")
            if key in unique:
                counts["duplicate_rows"] += 1
                if unique[key][1] != y:
                    conflicting.add(key)
                continue
            unique[key] = text, y
    counts["conflicting_groups_removed"] = len(conflicting)
    ordered = [(key, *unique[key]) for key in sorted(unique) if key not in conflicting]
    if len(ordered) < 20:
        raise ValueError("Too few usable rows")
    keys, texts, labels = zip(*ordered)
    groups = near_groups(list(keys))
    splitter = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    folds: list[str] = [""] * len(texts)
    for fold, (_, indices) in enumerate(splitter.split(np.zeros(len(texts)), labels, groups)):
        part = "test" if fold == 0 else "val" if fold == 1 else "train"
        for i in indices:
            folds[i] = part
    rows = [Row(t, y, "latin", g, s) for t, y, g, s in zip(texts, labels, groups, folds)]
    audit(rows)
    counts["retained"] = len(rows)
    counts["template_groups"] = len(set(groups))
    return rows, {
        "source": "Mishra and Soni (2022), Mendeley Data V1, DOI 10.17632/f45bkkt8pr.1",
        "license": "CC BY 4.0",
        "source_sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "git_blob": hashlib.sha1(b"blob " + str(path.stat().st_size).encode() + b"\0" + path.read_bytes()).hexdigest(),
        "expected_mirror_blob": SOURCE_BLOB,
        "audit": dict(counts),
        "grouping": {"method": "connected components, hashed char cosine", "threshold": 0.85, "fold_seed": 42},
    }
