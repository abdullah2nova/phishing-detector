"""Phase 5.4 contract checks with synthetic models and aggregate evidence only."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.ml_shadow import DIM, SCHEMA, SOURCE
from pg_lab.assurance import audit_calibration, audit_explanations, build_bundle, read_json
from pg_lab.assurance_drift import assess_windows, demo_manifest
from pg_lab.release_gate import assess


def serialized(value):
    return (json.dumps(value, sort_keys=True) + "\n").encode()


def inputs():
    # Deliberately fabricated numeric fixture. It never leaves test scope.
    source = hashlib.sha256(b"phase54-test-only").hexdigest()
    raw = serialized({"schema": SCHEMA, "cohort": SOURCE, "dimension": DIM,
                      "source_sha256": source, "weights": [(i % 7 - 3) / 10 for i in range(DIM)],
                      "intercept": .15})
    digest = hashlib.sha256(raw).hexdigest()
    metrics = {"n": 100, "tp": 9, "fp": 1, "fn": 1, "tn": 89,
               "precision": .9, "recall": .9}
    candidate = {"schema": SCHEMA, "cohort": SOURCE, "source_sha256": source,
                 "artifact_sha256": digest, "artifact_bytes": len(raw),
                 "validation_shadow_gate": True, "production_promotion_allowed": False,
                 "max_margin_error": 0.,
                 "split": {name: {"n": 100, "positive": 10} for name in ("val", "test")},
                 "excluded_by_inference_gate": {"val": 2, "test": 3},
                 "metrics": {name: {"candidate": dict(metrics)} for name in ("val", "test")}}
    reliability = {"n": 100, "brier": .01, "log_loss": .1, "ece_10bins": .105,
                   "bins": [{"bin": 1, "n": 90, "mean_prediction": .1, "observed_fraction": 0.},
                            {"bin": 8, "n": 10, "mean_prediction": .85, "observed_fraction": 1.}]}
    calibration = {"model_sha256": digest, "source_sha256": source,
                   "production_promotion_allowed": False,
                   "results": {name: {"abstained": abstain,
                                      "unfitted_sigmoid_reference_not_probability": deepcopy(reliability),
                                      "fitted_sigmoid": deepcopy(reliability)}
                               for name, abstain in (("val", 2), ("test", 3))}}
    evidence = {"covered": 9, "abstained": 1, "flagged": 8, "coverage": .9,
                "all_positive_flag_rate": .8}
    external = {"model_sha256": digest, "prior_source_sha256": source,
                "production_promotion_allowed": False,
                "results": {name: {"candidate": dict(evidence)} for name in ("english", "arabic")}}
    gate = assess(external, calibration, candidate)
    return raw, digest, candidate, calibration, external, gate


class Phase54Checks(unittest.TestCase):
    def setUp(self):
        self.raw, self.digest, self.candidate, self.calibration, self.external, self.gate = inputs()

    def bundle(self, **kwargs):
        return build_bundle(self.raw, self.digest, *(serialized(v) for v in
                            (self.candidate, self.calibration, self.external, self.gate)), **kwargs)

    def test_bundle_is_deterministic_and_hold_only(self):
        first = self.bundle(demo=True)
        self.assertEqual(first, self.bundle(demo=True))
        self.assertEqual(first["release"]["status"], "HOLD")
        self.assertFalse(first["release"]["production_promotion_allowed"])
        self.assertFalse(first["release"]["automatic_activation"])
        self.assertEqual(first["explanation_fidelity"]["supported_cases"], 12)
        self.assertEqual(first["explanation_fidelity"]["unsupported_cases"], 6)
        self.assertEqual(first["explanation_fidelity"]["equivalent_pairs"], 4)
        self.assertLessEqual(first["explanation_fidelity"]["max_abs_reconstruction_error"], 1e-9)
        self.assertFalse(first["calibration_review"]["independent_calibration"])
        self.assertEqual(first["shadow_window_review"]["provenance"], "synthetic_demo")
        self.assertEqual(first["shadow_window_review"]["status"], "review")
        dumped = json.dumps(first)
        for marker in ("positive_buckets", "negative_buckets", "example.invalid", '"weights"', "meeting"):
            self.assertNotIn(marker, dumped)

    def test_no_windows_means_not_measured(self):
        self.assertEqual(self.bundle()["shadow_window_review"]["status"], "not_measured")

    def test_gate_recomputed_and_never_open(self):
        self.gate["production_promotion_allowed"] = True
        with self.assertRaises(ValueError):
            self.bundle()
        self.gate["production_promotion_allowed"] = False
        self.gate["reasons"] = []
        with self.assertRaises(ValueError):
            self.bundle()

    def test_tampered_or_cross_candidate_evidence_fails(self):
        with self.assertRaises(ValueError):
            build_bundle(self.raw + b" ", self.digest, *(serialized(v) for v in
                         (self.candidate, self.calibration, self.external, self.gate)))
        self.calibration["model_sha256"] = "f" * 64
        with self.assertRaises(ValueError):
            self.bundle()

    def test_external_rate_arithmetic_fails(self):
        self.external["results"]["english"]["candidate"]["coverage"] = .99
        with self.assertRaises(ValueError):
            self.bundle()

    def test_calibration_ece_abstentions_and_label_counts(self):
        for invalid in ("ece", "abstained", "labels", "duplicate_bin", "bin_mean", "nan"):
            with self.subTest(invalid=invalid):
                _, _, _, self.calibration, _, _ = inputs()
                split = self.calibration["results"]["test"]
                fitted = split["fitted_sigmoid"]
                if invalid == "ece":
                    fitted["ece_10bins"] = 0.
                elif invalid == "abstained":
                    split["abstained"] = 0
                elif invalid == "labels":
                    fitted["bins"][1]["observed_fraction"] = .5
                elif invalid == "duplicate_bin":
                    fitted["bins"][1]["bin"] = 1
                elif invalid == "bin_mean":
                    fitted["bins"][1]["mean_prediction"] = .2
                else:
                    fitted["brier"] = float("nan")
                with self.assertRaises(ValueError):
                    self.bundle()

    def test_json_duplicate_nonfinite_and_shapes(self):
        for raw in (b'{"x": 1, "x": 2}', b'{"x": NaN}', b'{"x": Infinity}', b'[]', b''):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                read_json(raw)

    def test_faulted_explanation_rejected(self):
        from app.ml_shadow import parse_candidate
        from pg_lab.explain import explain
        model = parse_candidate(self.raw, self.digest)
        def wrong(candidate, text):
            result = explain(candidate, text)
            if result["status"] == "shadow_diagnostic":
                result["other_contributions"] += .1
            return result
        with patch("pg_lab.assurance.explain", side_effect=wrong), self.assertRaises(ValueError):
            audit_explanations(model)

    def test_window_identity_provenance_and_chronology(self):
        for invalid in ("model", "collection", "overlap", "zero_duration", "counter", "provenance"):
            with self.subTest(invalid=invalid):
                manifest = demo_manifest(self.digest)
                recent = manifest["recent"]
                if invalid == "model":
                    recent["model_sha256"] = "f" * 64
                elif invalid == "collection":
                    recent["collection_sha256"] = "a" * 64
                elif invalid == "overlap":
                    recent["start_utc"] = "2000-01-01T12:00:00Z"
                elif invalid == "zero_duration":
                    recent["end_utc"] = recent["start_utc"]
                elif invalid == "counter":
                    recent["counts"]["agree_clear"] = True
                else:
                    manifest["provenance"] = "operator_attested_aggregate"
                with self.assertRaises(ValueError):
                    assess_windows(manifest, self.digest, synthetic=True)

    def test_window_shift_stable_and_insufficient(self):
        manifest = demo_manifest(self.digest)
        report = assess_windows(manifest, self.digest, synthetic=True)
        self.assertGreater(report["outcome_js_divergence_bits"], .1)
        self.assertIn("shadow_outcome_js_divergence_above_demo_threshold", report["review"])
        self.assertLess(report["recent"]["coverage_wilson95_descriptive"][0], .815)
        self.assertEqual(len(report["manifest_sha256"]), 64)
        manifest["recent"]["counts"] = dict(manifest["baseline"]["counts"])
        stable = assess_windows(manifest, self.digest, synthetic=True)
        self.assertEqual(stable["outcome_js_divergence_bits"], 0.)
        self.assertEqual(stable["status"], "no_demo_threshold_crossed")
        manifest["recent"]["counts"] = {key: 0 for key in manifest["recent"]["counts"]}
        insufficient = assess_windows(manifest, self.digest, synthetic=True)
        self.assertEqual(insufficient["status"], "insufficient_observations")
        self.assertIsNone(insufficient["outcome_js_divergence_bits"])
        self.assertIsNone(insufficient["recent"]["coverage_wilson95_descriptive"])

    def test_operator_window_requires_explicit_provenance(self):
        manifest = demo_manifest(self.digest)
        with self.assertRaises(ValueError):
            self.bundle(windows=manifest)
        manifest["provenance"] = "operator_attested_aggregate"
        result = self.bundle(windows=manifest)
        self.assertEqual(result["shadow_window_review"]["provenance"], "operator_attested_aggregate")
        self.assertFalse(result["release"]["production_promotion_allowed"])
        with self.assertRaises(ValueError):
            self.bundle(windows=manifest, demo=True)

    def test_published_aggregate_snapshot_is_bound_to_historical_reports(self):
        # Private model bytes are deliberately not present in CI. The local
        # fidelity result is checked structurally; historical evidence and
        # synthetic window arithmetic are independently checked here.
        root = Path(__file__).resolve().parent / "results"
        snapshot = read_json((root / "phase54_assurance.json").read_bytes())
        evidence = {}
        for name, filename in (("candidate_report", "candidate.json"),
                               ("calibration_report", "calibration.json"),
                               ("external_report", "external_imc25.json"),
                               ("release_gate", "release_gate.json")):
            raw = (root / filename).read_bytes()
            self.assertEqual(hashlib.sha256(raw).hexdigest(), snapshot["evidence_sha256"][name])
            evidence[name] = read_json(raw)
        candidate, calibration, external = (evidence[key] for key in
                                             ("candidate_report", "calibration_report", "external_report"))
        digest = snapshot["candidate_sha256"]
        self.assertEqual(digest, candidate["artifact_sha256"])
        self.assertEqual(snapshot["calibration_review"],
                         audit_calibration(candidate, calibration, digest, candidate["source_sha256"]))
        self.assertEqual(evidence["release_gate"], assess(external, calibration, candidate))
        self.assertEqual(snapshot["release"]["historical_reasons"], evidence["release_gate"]["reasons"])
        self.assertFalse(snapshot["release"]["production_promotion_allowed"])
        demo = assess_windows(demo_manifest(digest), digest, synthetic=True)
        self.assertEqual(demo["manifest_sha256"], snapshot["shadow_window_review"]["manifest_sha256"])
        self.assertAlmostEqual(demo["outcome_js_divergence_bits"],
                               snapshot["shadow_window_review"]["outcome_js_divergence_bits"], places=12)
        self.assertLessEqual(snapshot["explanation_fidelity"]["max_abs_reconstruction_error"], 1e-9)

    def test_cli_writes_once_and_does_not_emit_raw_artifact(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "candidate.model.json").write_bytes(self.raw)
            for name, value in (("candidate", self.candidate), ("calibration", self.calibration),
                                ("external", self.external), ("gate", self.gate)):
                (root / (name + ".json")).write_bytes(serialized(value))
            out = root / "assurance.json"
            args = [sys.executable, "-m", "pg_lab.assurance", "--model", str(root / "candidate.model.json"),
                    "--model-sha256", self.digest, "--candidate-report", str(root / "candidate.json"),
                    "--calibration-report", str(root / "calibration.json"),
                    "--external-report", str(root / "external.json"), "--release-gate", str(root / "gate.json"),
                    "--demo-windows", "--report", str(out)]
            run = subprocess.run(args, capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stderr)
            original = out.read_bytes()
            self.assertEqual(json.loads(original)["release"]["status"], "HOLD")
            repeat = subprocess.run(args, capture_output=True, text=True, timeout=30)
            self.assertEqual(repeat.returncode, 2)
            self.assertEqual(out.read_bytes(), original)
