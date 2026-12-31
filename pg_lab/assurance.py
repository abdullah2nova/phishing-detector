"""Offline Phase 5.4 model assurance; never imports or activates the Flask app.

Read a pinned numeric candidate and historical aggregate evidence. Audit
exact explanation fidelity on synthetic inputs and calibration consistency,
then optionally compare aggregate monitoring windows. Always HOLD.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path

from app.ml_shadow import DIM, MAX_ARTIFACT, MAX_INPUT, features
from pg_lab.assurance_drift import assess_windows, demo_manifest
from pg_lab.explain import explain
from pg_lab.registry import MAX_REPORT, bounded_read, private_write, verify
from pg_lab.release_gate import assess as release_assess

TOL = 1e-9
# Synthetic, non-routable examples only. No messages are read from incident history.
EQUIVALENT_PAIRS = (
    ("Check the details at https://example.invalid/alpha?ref=123",
     "Check the details at https://example.invalid/beta?ref=456"),
    ("Contact alpha@example.invalid about the meeting",
     "Contact beta@example.invalid about the meeting"),
    ("Your reference number is 12345", "Your reference number is 98765"),
    ("The meeting is tomorrow", "Ｔｈｅ meeting is tomorrow"),
)
EXTRA_SUPPORTED = ("Routine maintenance notice for tomorrow",
                   "Please confirm your appointment before the deadline",
                   "Unexpected request for a password; verify with the service",
                   "An awareness reminder about suspicious messages")
UNSUPPORTED = ("", "12345", "هذه رسالة تجريبية", "Hello مرحبا",
               "a" * (MAX_INPUT + 1), "b" * 257)


def _number(value, low=0., high=1.):
    if type(value) not in (int, float) or not math.isfinite(value) or not low <= value <= high:
        raise ValueError("Invalid numeric evidence")
    return float(value)


def _integer(value, low=0, high=1_000_000_000):
    if type(value) is not int or not low <= value <= high:
        raise ValueError("Invalid evidence count")
    return value


def _same(a, b):
    if abs(a - b) > TOL:
        raise ValueError("Inconsistent aggregate evidence")


def _unique(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("Duplicate evidence key")
        obj[key] = value
    return obj


def _nonfinite(_):
    raise ValueError("Non-finite evidence constant")


def read_json(raw):
    if not raw or len(raw) > MAX_REPORT:
        raise ValueError("Unbounded evidence")
    value = json.loads(raw, object_pairs_hook=_unique, parse_constant=_nonfinite)
    if not isinstance(value, dict):
        raise ValueError("Evidence must be an object")
    return value


def audit_explanations(candidate):
    supported = tuple(x for pair in EQUIVALENT_PAIRS for x in pair) + EXTRA_SUPPORTED
    errors = []
    for text in supported:
        vector = features(text)
        result = explain(candidate, text)
        if vector is None or result["status"] != "shadow_diagnostic":
            raise ValueError("Unexpected fixture abstention")
        exact = candidate.intercept + math.fsum(candidate.weights[i] * v for i, v in vector.items())
        if (result != explain(candidate, text) or result["flag"] != (exact > 0)
                or result["flag"] is not candidate.predict(text)):
            raise ValueError("Explanation repeat or flag mismatch")
        selected = []
        seen = set()
        for key, sign in (("positive_buckets", 1), ("negative_buckets", -1)):
            expected = sorted(((i, candidate.weights[i] * x) for i, x in vector.items()
                               if sign * candidate.weights[i] * x > 0),
                              key=lambda t: (-sign * t[1], t[0]))[:5]
            actual = [(entry["bucket"], entry["contribution"]) for entry in result[key]]
            if actual != expected:
                raise ValueError("Incorrect selected bucket attribution")
            for bucket, contribution in actual:
                if not 0 <= bucket < DIM or bucket in seen:
                    raise ValueError("Invalid attribution bucket")
                seen.add(bucket)
                selected.append(contribution)
        reconstructed = result["intercept"] + math.fsum(selected) + result["other_contributions"]
        error = max(abs(exact - result["margin"]), abs(exact - reconstructed), result["reconstruction_error"])
        if not math.isfinite(error) or error > TOL:
            raise ValueError("Explanation fidelity failed")
        errors.append(error)
    for left, right in EQUIVALENT_PAIRS:
        if features(left) != features(right) or explain(candidate, left) != explain(candidate, right):
            raise ValueError("Masking or normalization invariance failed")
    for text in UNSUPPORTED:
        if candidate.predict(text) is not None or explain(candidate, text) != {"status": "unsupported"}:
            raise ValueError("Unsupported fixture was not explicitly rejected")
    return {"status": "synthetic_fidelity_pass", "supported_cases": len(supported),
            "unsupported_cases": len(UNSUPPORTED), "equivalent_pairs": len(EQUIVALENT_PAIRS),
            "max_abs_reconstruction_error": max(errors), "absolute_tolerance": TOL,
            "limits": "Only fixed synthetic cases; exact hashed-bucket algebra is not semantic or causal explanation.",
            "per_message_output_retained": False}


def _reliability_summary(value, expected_n, expected_positive):
    if not isinstance(value, dict) or set(value) != {"n", "brier", "log_loss", "ece_10bins", "bins"}:
        raise ValueError("Unexpected reliability shape")
    if _integer(value["n"], 1) != expected_n:
        raise ValueError("Calibration denominator mismatch")
    brier, loss, ece = (_number(value["brier"]), _number(value["log_loss"], 0., 100.),
                         _number(value["ece_10bins"]))
    bins = value["bins"]
    if not isinstance(bins, list) or not 1 <= len(bins) <= 10:
        raise ValueError("Invalid bins")
    seen, total, positives, ece_terms = set(), 0, 0, []
    for row in bins:
        if not isinstance(row, dict) or set(row) != {"bin", "n", "mean_prediction", "observed_fraction"}:
            raise ValueError("Unexpected reliability bin")
        i, count = _integer(row["bin"], 0, 9), _integer(row["n"], 1, expected_n)
        if i in seen:
            raise ValueError("Duplicate calibration bin")
        seen.add(i)
        mean, obs = _number(row["mean_prediction"]), _number(row["observed_fraction"])
        if not i / 10 - TOL <= mean <= (i + 1) / 10 + TOL:
            raise ValueError("Prediction mean outside declared bin")
        positives_in_bin = round(count * obs)
        _same(count * obs, positives_in_bin)
        total += count
        positives += positives_in_bin
        ece_terms.append(count * abs(mean - obs))
    if total != expected_n or positives != expected_positive:
        raise ValueError("Calibration bin totals disagree with candidate report")
    _same(math.fsum(ece_terms) / total, ece)
    # Brier loss and log loss cannot be reconstructed from binned means alone.
    return {"n": expected_n, "positives": positives, "brier": brier, "log_loss": loss, "ece_10bins": ece}


def audit_calibration(candidate_report, calibration, digest, source):
    if calibration["model_sha256"] != digest or calibration["source_sha256"] != source:
        raise ValueError("Calibration identity mismatch")
    if calibration.get("production_promotion_allowed") is not False:
        raise ValueError("Calibration gate must be closed")
    if set(calibration["results"]) != {"val", "test"}:
        raise ValueError("Unexpected calibration splits")
    result = {}
    for split in ("val", "test"):
        meta, part = candidate_report["split"][split], calibration["results"][split]
        n = _integer(meta["n"], 2)
        positives = _integer(meta["positive"], 1, n - 1)
        abstained = _integer(part["abstained"])
        if abstained != _integer(candidate_report["excluded_by_inference_gate"][split]):
            raise ValueError("Calibration abstention mismatch")
        confusion = candidate_report["metrics"][split]["candidate"]
        tp, fp, fn, tn = (_integer(confusion[k]) for k in ("tp", "fp", "fn", "tn"))
        if tp + fp + fn + tn != n or tp + fn != positives or _integer(confusion["n"]) != n:
            raise ValueError("Candidate split counts disagree")
        reference = _reliability_summary(part["unfitted_sigmoid_reference_not_probability"], n, positives)
        fitted = _reliability_summary(part["fitted_sigmoid"], n, positives)
        result[split] = {"abstained": abstained, "reference": reference, "fitted": fitted,
                         "fitted_minus_reference": {k: fitted[k] - reference[k]
                                                    for k in ("brier", "log_loss", "ece_10bins")}}
    return {"status": "historical_aggregate_consistency_pass", "splits": result,
            "independent_calibration": False, "coefficients_exported": False,
            "limits": "Historical validation-fit and reused held-out research split. "
                      "Bin denominators, labels and ECE arithmetic checked; Brier/log loss read as reported, "
                      "not recomputed from row-level data. No production probability claim."}


def _external_review(external, digest, source):
    if (external["model_sha256"] != digest or external["prior_source_sha256"] != source
            or external.get("production_promotion_allowed") is not False):
        raise ValueError("External evidence identity or gate mismatch")
    result = {}
    for language in ("english", "arabic"):
        item = external["results"][language]["candidate"]
        covered, abstained, flagged = (_integer(item[k]) for k in ("covered", "abstained", "flagged"))
        n = covered + abstained
        if not n or flagged > covered:
            raise ValueError("Inconsistent external aggregate counts")
        _same(_number(item["coverage"]), covered / n)
        _same(_number(item["all_positive_flag_rate"]), flagged / n)
        result[language] = {"reported_positives": n, "covered": covered, "flagged": flagged,
                            "coverage": covered / n, "all_positive_flag_rate": flagged / n}
    return result


def build_bundle(raw, digest, candidate_raw, calibration_raw, external_raw, gate_raw,
                 *, windows=None, demo=False):
    candidate_report, calibration, external, gate = map(
        read_json, (candidate_raw, calibration_raw, external_raw, gate_raw))
    candidate = verify(raw, candidate_raw, digest)
    source = candidate.source_sha256
    external_summary = _external_review(external, digest, source)
    calibration_summary = audit_calibration(candidate_report, calibration, digest, source)
    evaluated = release_assess(external, calibration, candidate_report)
    # Do not trust a hand-edited release gate; re-evaluate from the three
    # aggregate reports and reject any divergence from the saved decision.
    if (gate != evaluated or gate.get("production_promotion_allowed") is not False
            or evaluated["production_promotion_allowed"] is not False):
        raise ValueError("Historical release gate mismatch")
    if demo and windows is not None:
        raise ValueError("Choose demo or operator-attested windows, not both")
    drift = (assess_windows(demo_manifest(digest), digest, synthetic=True) if demo else
             assess_windows(windows, digest) if windows is not None else
             {"status": "not_measured", "production_promotion_allowed": False})
    return {"schema": "pg-model-assurance-v1", "candidate_sha256": digest,
            "source_sha256": source,
            "evidence_sha256": {k: hashlib.sha256(v).hexdigest() for k, v in (
                ("candidate_report", candidate_raw), ("calibration_report", calibration_raw),
                ("external_report", external_raw), ("release_gate", gate_raw))},
            "explanation_fidelity": audit_explanations(candidate),
            "calibration_review": calibration_summary, "external_review": external_summary,
            "shadow_window_review": drift,
            "release": {"status": "HOLD", "historical_reasons": evaluated["reasons"],
                        "phase54_reasons": ["no_independent_calibration_or_ground_truth",
                                            "no_production_shadow_slo_or_privacy_approval",
                                            "manual_review_required"],
                        "production_promotion_allowed": False, "automatic_activation": False},
            "limitations": ["Digest binding is byte integrity, not evidence authenticity.",
                            "Offline consistency and synthetic diagnostics only; no weights or message records emitted.",
                            "No changes to threshold, runtime, SOC decisions, registry selection or release status."]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--model", type=Path, required=True)
    p.add_argument("--model-sha256", required=True)
    for name in ("candidate-report", "calibration-report", "external-report", "release-gate", "report"):
        p.add_argument("--" + name, type=Path, required=True)
    group = p.add_mutually_exclusive_group()
    group.add_argument("--window-manifest", type=Path)
    group.add_argument("--demo-windows", action="store_true")
    a = p.parse_args()
    try:
        windows = read_json(bounded_read(a.window_manifest, MAX_REPORT)) if a.window_manifest else None
        result = build_bundle(bounded_read(a.model, MAX_ARTIFACT), a.model_sha256,
                              *(bounded_read(value, MAX_REPORT) for value in
                                (a.candidate_report, a.calibration_report, a.external_report, a.release_gate)),
                              windows=windows, demo=a.demo_windows)
        private_write(a.report, (json.dumps(result, indent=2, allow_nan=False) + "\n").encode("utf-8"))
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError) as exc:
        # Never echo local file paths, input/report contents or artifact parameters.
        p.exit(2, "Assurance rejected: " + type(exc).__name__ + "\n")


if __name__ == "__main__":
    main()
