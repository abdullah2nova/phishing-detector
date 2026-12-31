"""Verify the frozen closeout evidence locally; no network or production changes.

Hash binding detects changes relative to the checked-in manifest. It is not a
digital signature, proof of CI authenticity, or a production release gate.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = "docs/closeout-evidence.json"
FILES = (
    "pg_lab/results/candidate.json",
    "pg_lab/results/calibration.json",
    "pg_lab/results/external_imc25.json",
    "pg_lab/results/release_gate.json",
    "pg_lab/results/phase54_assurance.json",
    "pg_lab/results/phase55_arabic.json",
    "pg_lab/arabic_phase55.tsv",
)
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
HEX40 = re.compile(r"[0-9a-f]{40}\Z")
MAX_BYTES = 256 * 1024


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _read(root, path):
    root = root.resolve()
    file = root / path
    _require(file.resolve().is_relative_to(root) and not file.is_symlink()
             and file.is_file(), "Evidence path is not a repository regular file")
    with file.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    _require(0 < len(raw) <= MAX_BYTES, "Evidence file size outside bound")
    return raw


def _unique(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, "Duplicate JSON key")
        result[key] = value
    return result


def _nonfinite(_):
    raise ValueError("Non-finite JSON value")


def _json(raw):
    result = json.loads(raw, object_pairs_hook=_unique, parse_constant=_nonfinite)
    _require(isinstance(result, dict), "Expected an evidence object")
    return result


def _count(value):
    return type(value) is int and value >= 0


def verify(root=ROOT):
    manifest = _json(_read(root, MANIFEST))
    _require(manifest.get("schema") == "pg-project-closeout-v1", "Unexpected closeout schema")
    commit = manifest.get("verified_source_commit")
    _require(isinstance(commit, str) and HEX40.fullmatch(commit), "Invalid historical commit reference")
    hashes = manifest["artifact_sha256"]
    _require(isinstance(hashes, dict) and set(hashes) == set(FILES), "Unexpected artifact inventory")
    raw = {}
    for name in FILES:
        expected = hashes[name]
        _require(isinstance(expected, str) and HEX64.fullmatch(expected), "Invalid artifact digest")
        raw[name] = _read(root, name)
        _require(hashlib.sha256(raw[name]).hexdigest() == expected, "Artifact hash mismatch: " + name)
    _require(_read(root, "VERSION").decode("ascii").strip() == manifest["release_candidate"],
             "Release version mismatch")
    _require(manifest["schema_head"] == "0008_soc_backup_access", "Unexpected closeout schema head")
    candidate = _json(raw[FILES[0]])
    calibration = _json(raw[FILES[1]])
    external = _json(raw[FILES[2]])
    gate = _json(raw[FILES[3]])
    assurance = _json(raw[FILES[4]])
    arabic = _json(raw[FILES[5]])
    model = candidate["artifact_sha256"]
    _require(model == calibration["model_sha256"] == external["model_sha256"] ==
             gate["candidate_sha256"] == assurance["candidate_sha256"],
             "Historical model identity mismatch")
    _require(candidate["source_sha256"] == calibration["source_sha256"] ==
             external["prior_source_sha256"] == assurance["source_sha256"],
             "Historical data identity mismatch")
    _require(assurance["evidence_sha256"] == {
        "candidate_report": hashes[FILES[0]], "calibration_report": hashes[FILES[1]],
        "external_report": hashes[FILES[2]], "release_gate": hashes[FILES[3]]},
        "Phase 5.4 historical evidence binding mismatch")
    _require(assurance["release"]["historical_reasons"] == gate["reasons"], "Release reasons disagree")
    _require(arabic["fixture_sha256"] == hashes[FILES[6]] and
             arabic["cohort"] == "fixed_synthetic_contrast_scenarios", "Arabic fixture identity mismatch")
    _require(gate["status"] == assurance["release"]["status"] == arabic["release"] == "HOLD"
             and all(item["production_promotion_allowed"] is False for item in
                     (candidate, calibration, external, gate, assurance["release"], arabic))
             and assurance["release"]["automatic_activation"] is False
             and arabic["native_holdout"]["status"] == "not_run",
             "Release or data acceptance gate is not closed")
    expected = {"engineering": "pre_merge_review_candidate",
                "production_deployment": "not_approved_or_performed",
                "production_ml": "HOLD", "native_arabic_holdout": "not_run", "automatic_activation": False}
    _require(manifest["disposition"] == expected and manifest["disposition"]["automatic_activation"] is False,
             "Unexpected closeout disposition")
    ci = manifest["ci_snapshot"]
    _require(ci["application"]["conclusion"] == ci["offline_ml"]["conclusion"] == "success",
             "Historical CI snapshot not successful")
    for job, keys in ((ci["application"], ("backend_tests", "backend_subtests", "frontend_tests")),
                      (ci["offline_ml"], ("tests", "phase55_tests"))):
        _require(_count(job["workflow_run_id"]) and job["workflow_run_id"] > 0
                 and all(_count(job[key]) and job[key] > 0 for key in keys), "Invalid recorded CI counts")
    smoke = manifest["load_smoke"]
    for name, codes in (("normal", ("http_200", "http_201")),
                        ("saturation", ("http_200", "http_201", "http_429")),
                        ("db_partition", ("http_200", "http_201", "http_503"))):
        row = smoke[name]
        _require(all(_count(row[key]) for key in (*codes, "requests", "failures", "p95_ms"))
                 and sum(row[key] for key in codes) == row["requests"], "Load snapshot totals disagree")
    _require(smoke["environment"] == "disposable_CI_stack_not_production_capacity"
             and smoke["normal"]["failures"] == smoke["saturation"]["failures"] == 0
             and smoke["saturation"]["http_429"] > 0
             and smoke["db_partition"]["failures"] == smoke["db_partition"]["http_503"] > 0,
             "Load-test failure or rate-limit context lost")
    return {"status": "evidence_integrity_pass", "artifact_count": len(FILES),
            "historical_verified_commit": commit, "release_candidate": manifest["release_candidate"],
            "native_arabic_holdout": "not_run", "production_ml": "HOLD",
            "historical_ci_logs_rechecked": False, "deployment_authorized": False}


def main():
    try:
        result = verify()
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        # No artifact contents, secrets or absolute local paths in output.
        print("Closeout verification failed: " + type(exc).__name__, file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
