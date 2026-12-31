"""Private, post-freeze Arabic SMS holdout intake, never training or deployment.

Operator approval/attestations are necessary but cannot prove consent,
review independence, verified native dialect or provenance.
"""
from __future__ import annotations

import csv
from collections import Counter
from dataclasses import dataclass
import io
from pathlib import Path
import re

import numpy as np

from pg_lab.arabic_validation import PRIVATE_FIELDS, MONTH, contrast_rows, decisions, triage
from pg_lab.data import Row, MAX_CHARS, near_groups, redact, ARABIC, LATIN
from pg_lab.external_eval import overlap
from pg_lab.lab import metrics, rule_flag
from pg_lab.registry import bounded_read
from pg_lab.review import FIELDS, MAX_BYTES, assess_manifest

MAX_CASES = 4000
MIN_CELL = 20
MIN_CELL_CAMPAIGNS = 5
MIN_LABEL_PER_REGISTER = 100
MIN_CAMPAIGNS_PER_LABEL = 20
MIN_PROVENANCE_PER_LABEL = 2
MIN_MONTHS_PER_LABEL = 3
REGISTERS = ("msa", "saudi", "gulf", "mixed")


@dataclass(frozen=True)
class NativeCase:
    row: Row
    provenance: str
    month: str


def read_holdout(path: Path, frozen_before_month: str, references):
    from pg_lab.arabic_phase55 import arabic_normalize
    if not isinstance(frozen_before_month, str) or not MONTH.fullmatch(frozen_before_month):
        raise ValueError("Invalid prospective freeze month")
    raw = bounded_read(path, MAX_BYTES)
    with io.StringIO(raw.decode("utf-8-sig"), newline="") as stream:
        reader = csv.DictReader(stream)
        if tuple(reader.fieldnames or ()) != PRIVATE_FIELDS:
            raise ValueError("Native holdout schema mismatch")
        records = list(reader)
    if not 0 < len(records) <= MAX_CASES:
        raise ValueError("Native holdout size outside protocol")
    if any(set(r) != set(PRIVATE_FIELDS) or any(not isinstance(v, str) for v in r.values()) for r in records):
        raise ValueError("Malformed native holdout row")
    assess_manifest([{key: row[key] for key in FIELDS} for row in records])
    accepted, excluded = [], Counter()
    normalized = []
    for record in records:
        # No train/validation rows, even if their labels will be excluded.
        if record["split"] != "test":
            raise ValueError("Native holdout must be test-only")
        month = record["observed_month"]
        if not MONTH.fullmatch(month) or month <= frozen_before_month:
            raise ValueError("Native holdout observations must follow the freeze month")
        if record["channel"] != "sms" or record["language"] not in ("ar", "mixed"):
            excluded["out_of_scope"] += 1
            continue
        if record["label_a"] != record["label_b"] or record["label_a"] not in ("ham", "smishing"):
            excluded["not_binary_dual_agreement"] += 1
            continue
        register = ("mixed" if record["language"] == "mixed" else
                    {"msa": "msa", "saudi": "saudi", "gulf_other": "gulf"}.get(record["dialect"]))
        if register is None:
            excluded["unverified_register"] += 1
            continue
        text = record["text"]
        if not 0 < len(text) <= MAX_CHARS:
            raise ValueError("Invalid native message length")
        # These are sanity checks, not dialect verification or anonymization.
        if not ARABIC.search(text) or (register == "mixed" and not LATIN.search(text)):
            excluded["script_metadata_mismatch"] += 1
            continue
        masked = redact(text)
        key = arabic_normalize(masked)
        if not key:
            raise ValueError("Empty normalized native message")
        normalized.append(key)
        accepted.append(NativeCase(Row(masked, int(record["label_a"] == "smishing"),
                                       register, record["campaign_id"], "test"), record["provenance_id"], month))
    if not accepted:
        raise ValueError("No eligible dual-reviewed holdout cases")
    if len(set(normalized)) != len(normalized):
        raise ValueError("Duplicate after redaction and normalization")
    reference_keys = [arabic_normalize(redact(r.text)) for r in references]
    if overlap(normalized, reference_keys):
        raise ValueError("Native holdout overlaps authored or previous fixture")
    components = {}
    for component, case in zip(near_groups(normalized), accepted):
        if components.setdefault(component, case.row.group) != case.row.group:
            raise ValueError("Near-template cluster crosses declared campaign groups")
    return accepted, {"intake_rows": len(records), "eligible_rows": len(accepted), "excluded": dict(excluded)}


def _denominators(cases):
    return {name: {"n": len(part), "campaigns": len({c.row.group for c in part}),
                   "provenance_sources": len({c.provenance for c in part}),
                   "observed_months": len({c.month for c in part})}
            for name, part in (("ham", [c for c in cases if c.row.label == 0]),
                               ("smishing", [c for c in cases if c.row.label == 1]))}


def readiness(cases):
    denom = _denominators(cases)
    requirements = {"n": MIN_LABEL_PER_REGISTER, "campaigns": MIN_CAMPAIGNS_PER_LABEL,
                    "provenance_sources": MIN_PROVENANCE_PER_LABEL, "observed_months": MIN_MONTHS_PER_LABEL}
    sufficient = all(all(values[key] >= limit for key, limit in requirements.items()) for values in denom.values())
    visible = all(v["n"] >= MIN_CELL and v["campaigns"] >= MIN_CELL_CAMPAIGNS for v in denom.values())
    # Do not reveal exact sparse stratum counts, only their status, even in
    # the access-controlled operator report.
    return {"status": "adequate_for_screening" if sufficient else "insufficient_evidence",
            "denominators": denom if visible else None, "metrics_allowed": visible}


def _score_slice(cases, flags, reference, scores, policy):
    y = np.array([c.row.label for c in cases], dtype=int)
    r = readiness(cases)
    if not r["metrics_allowed"]:
        return {**r, "metrics": None, "selective_policy": None, "screening_failures": ["sparse_stratum"]}
    result = metrics(y, flags)
    tri = triage(y, decisions(scores, policy))
    # Point estimates are preliminary screening floors, not promotion
    # thresholds; no independent probability calibration is established.
    failures = []
    if r["status"] != "adequate_for_screening":
        failures.append("insufficient_label_campaign_source_or_time_support")
    if result["recall"] < .85:
        failures.append("recall_below_85_percent")
    if result["fpr"] > .05:
        failures.append("false_flag_rate_above_5_percent")
    if tri["false_clear_rate_all_smishing"] > .05:
        failures.append("selective_false_clear_rate_above_5_percent")
    if tri["false_flag_rate_all_ham"] > .05:
        failures.append("selective_false_flag_rate_above_5_percent")
    if tri["positive_flag_rate"] < .85:
        failures.append("selective_positive_flag_rate_below_85_percent")
    if tri["automatic_coverage"] < .60:
        failures.append("selective_coverage_below_60_percent")
    return {**r, "metrics": {"contrast_hybrid": result, "rules": metrics(y, reference)},
            "selective_policy": tri, "screening_failures": failures}


def evaluate_native(path, expected_fingerprint, frozen_before_month):
    from pg_lab.arabic_phase55 import CHOSEN, frozen_experiment
    if not isinstance(expected_fingerprint, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_fingerprint):
        raise ValueError("Pinned prior model fingerprint required")
    # Crucially, fit deterministically before opening the native holdout and
    # keep the validation-only thresholds frozen.
    rows, old, model, _, policy, protocol, fingerprint = frozen_experiment()
    if fingerprint != expected_fingerprint:
        raise ValueError("Frozen model fingerprint mismatch")
    accepted, intake = read_holdout(path, frozen_before_month, rows + old + contrast_rows())
    cases = [c.row for c in accepted]
    scores = model.score(cases)[CHOSEN]
    flags = (scores >= .5).astype(int)
    reference = np.asarray([rule_flag(r.text) for r in cases])
    by_register = {}
    for register in REGISTERS:
        mask = np.array([c.row.language == register for c in accepted])
        part = [c for c in accepted if c.row.language == register]
        by_register[register] = _score_slice(part, flags[mask], reference[mask], scores[mask], policy)
    return {"schema": "pg-phase55-native-holdout-v1",
            "provenance": "operator_attested_private_post_freeze_test_only",
            "model_fingerprint": fingerprint, "protocol_sha256": protocol,
            "frozen_before_month": frozen_before_month, "intake": intake,
            "screening_floors": {"recall": .85, "maximum_fpr": .05, "maximum_selective_false_clear": .05,
                                 "maximum_selective_false_flag": .05, "minimum_selective_positive_flag": .85,
                                 "minimum_selective_coverage": .60,
                                 "per_label_per_register": MIN_LABEL_PER_REGISTER,
                                 "campaigns_per_label": MIN_CAMPAIGNS_PER_LABEL,
                                 "provenance_per_label": MIN_PROVENANCE_PER_LABEL,
                                 "months_per_label": MIN_MONTHS_PER_LABEL},
            "by_register": by_register, "native_holdout_screening": (
                "manual_review_only" if all(not r["screening_failures"] for r in by_register.values())
                else "insufficient_or_failed_screening"),
            "release": "HOLD", "production_promotion_allowed": False,
            "limitations": ["Attestations, redaction and template heuristics cannot prove legal consent, native dialect or campaign independence.",
                            "Private report only; sparse strata suppressed and no text, IDs, predictions or raw corpus hashes emitted.",
                            "Point-estimate screening is not a statistically validated release gate; independent calibration/privacy/SLO approval still required.",
                            "No learning from native holdout, no selection/threshold change, no model export."]}
