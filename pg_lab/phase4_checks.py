"""Fixture-only Phase 4 checks; no research corpus downloads or real data."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from app.ml_shadow import DIM, Candidate, features
from pg_lab.calibration import calibrate, reliability
from pg_lab.data import fixture
from pg_lab.explain import explain
from pg_lab.external_eval import cluster_interval, overlap
from pg_lab.monitor import OUTCOMES, compare, delta, parse_scrape
from pg_lab.phase4_dashboard import render, ROOT
from pg_lab.registry import register, rollback, select, status, verify
from pg_lab.release_gate import assess
from pg_lab.review import assess_manifest
from pg_lab.robustness import evaluate
from pg_lab.shadow_checks import serialized


def fake_artifact(root, value, tag):
    raw, digest = serialized(intercept=value)
    report = {"schema": "pg-hashed-linear-v1", "cohort": "latin-ham-smishing",
              "artifact_sha256": digest, "artifact_bytes": len(raw),
              "source_sha256": hashlib.sha256(b"unit-test-source").hexdigest(),
              "validation_shadow_gate": True, "production_promotion_allowed": False, "max_margin_error": 0.0,
              "metrics": {"val": {"candidate": {"n": 100, "tn": 45, "fp": 5, "fn": 5,
                                                "tp": 45, "precision": .9, "recall": .9}}}}
    model_path, report_path = root / (tag + ".json"), root / (tag + "-report.json")
    model_path.write_bytes(raw)
    report_path.write_text(json.dumps(report), encoding="utf-8")
    return model_path, report_path, digest


class Phase4Checks(unittest.TestCase):
    def test_exact_margin_explanation_no_text(self):
        message = "ordinary private sample"
        vec = features(message)
        weights = [0.] * DIM
        for i in vec:
            weights[i] = (-1 if i % 2 else 1) * .3
        model = Candidate(tuple(weights), .1, "not-used")
        result = explain(model, message, top=2)
        self.assertAlmostEqual(result["margin"], model.margin(message))
        self.assertLess(result["reconstruction_error"], 1e-12)
        self.assertNotIn(message, json.dumps(result))
        self.assertEqual(explain(model, "مثال محلي"), {"status": "unsupported"})
        with self.assertRaises(ValueError):
            explain(model, message, top=0)

    def test_overlap_rejection(self):
        self.assertEqual(overlap(["first text is clear", "distinct item"], ["first text is clear"]), {0})

    def test_cluster_interval(self):
        self.assertEqual(cluster_interval([1, 1, 1], ["a", "a", "b"]), [1., 1.])

    def test_reliability_edges(self):
        self.assertAlmostEqual(reliability([0, 1], [0., 1.])["ece_10bins"], 0)
        self.assertEqual(reliability([0, 1], [.1, .9])["n"], 2)
        with self.assertRaises(ValueError):
            reliability([0], [float("nan")])

    def test_calibration_only_val_fit(self):
        model = Candidate((0.,) * DIM, .1, "unused")
        result = calibrate(fixture(), model)
        self.assertEqual(result["val"]["fitted_sigmoid"]["n"], 8)
        self.assertEqual(result["test"]["fitted_sigmoid"]["n"], 16)

    def test_formatting_coverage(self):
        model = Candidate((0.,) * DIM, .1, "unused")
        result = evaluate([x for x in fixture() if x.split == "test"], model, rules=lambda _: 0)
        self.assertEqual(result["ar"]["candidate_baseline_covered"], 0)
        self.assertEqual(result["en"]["candidate_baseline_covered"], 16)
        self.assertEqual(result["en"]["variants"]["whitespace"]["candidate_decision_changed"], 0)

    def test_registry_register_select_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "registry"
            a, b = fake_artifact(base, .1, "a"), fake_artifact(base, .2, "b")
            self.assertEqual(register(root, *a), a[2])
            self.assertEqual(register(root, *a), a[2])
            self.assertIsNone(status(root)["current"])
            self.assertEqual(select(root, a[2])["current"], a[2])
            with self.assertRaises(ValueError):
                rollback(root)
            register(root, *b)
            self.assertEqual(select(root, b[2])["previous"], a[2])
            result = rollback(root)
            self.assertEqual(result["current"], a[2])
            self.assertFalse(result["production_promotion_allowed"])
            self.assertFalse(result["live_activation"])

    def test_registry_tamper_and_report_reject(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "registry"
            a, b, sha = fake_artifact(base, .1, "a")
            report = json.loads(b.read_text())
            report["metrics"]["val"]["candidate"]["precision"] = .99
            with self.assertRaises(ValueError):
                verify(a.read_bytes(), json.dumps(report).encode(), sha)
            with self.assertRaises(ValueError):
                register(root, a, b, "0" * 64)
            register(root, a, b, sha)
            (root / "versions" / sha / "model.json").write_bytes(b"bad")
            with self.assertRaises(ValueError):
                select(root, sha)
            with self.assertRaises(ValueError):
                select(root, "../bad")

    def test_monitor_and_reset(self):
        zero = parse_scrape("unrelated_metric 7")
        after = parse_scrape('phishguard_ml_shadow_total{outcome="agree_clear"} 100.0')
        self.assertEqual(delta(zero, after)["agree_clear"], 100)
        with self.assertRaises(ValueError):
            delta(after, zero)
        with self.assertRaises(ValueError):
            parse_scrape('phishguard_ml_shadow_total{outcome="private"} 1')
        with self.assertRaises(ValueError):
            parse_scrape('phishguard_ml_shadow_total{outcome="agree_clear"} 1\nphishguard_ml_shadow_total{outcome="agree_clear"} 1')

    def test_monitor_alerts_and_insufficient(self):
        a = dict.fromkeys(OUTCOMES, 0)
        b = a.copy()
        self.assertEqual(compare(a, b)["status"], "insufficient_observations")
        a["agree_clear"] = 100
        b.update(agree_clear=50, ml_only=50, unsupported=30, unavailable=5)
        self.assertEqual(compare(a, b)["status"], "review")
        self.assertEqual(len(compare(a, b)["review"]), 3)

    def metadata(self):
        return {"case_id": "1" * 32, "provenance_id": "2" * 32,
                "rights_basis": "consented", "language": "ar", "dialect": "saudi",
                "channel": "sms", "campaign_id": "3" * 32, "split": "train",
                "reviewer_a": "4" * 32, "reviewer_b": "5" * 32,
                "label_a": "ham", "label_b": "ham"}

    def test_review_manifest_agreement(self):
        a = self.metadata()
        b = dict(a, case_id="6" * 32, label_b="smishing")
        c = dict(a, case_id="7" * 32, label_a="spam", label_b="spam")
        report = assess_manifest([a, b, c])
        self.assertEqual(report["counts"], {"total": 3, "binary_review_agreement": 1,
                                            "second_review_disagreement": 1, "generic_spam_not_smishing": 1})
        self.assertFalse(report["training_authorized"])
        self.assertNotIn(a["case_id"], json.dumps(report))

    def test_review_manifest_rejects_text_and_leakage(self):
        a = self.metadata()
        for invalid in (dict(a, text="private"), dict(a, reviewer_b=a["reviewer_a"])):
            with self.assertRaises(ValueError):
                assess_manifest([invalid])
        with self.assertRaises(ValueError):
            assess_manifest([a, dict(a, case_id="9"*32, split="test")])

    def test_dashboard_aggregate_only(self):
        data = [json.loads((ROOT / name).read_text()) for name in
                ("external_imc25.json", "calibration.json", "candidate.json",
                 "release_gate.json", "formatting_robustness.json")]
        html = render(*data)
        self.assertIn("RELEASE HOLD", html)
        self.assertIn("65.5%", html)
        self.assertNotIn("<script", html.lower())

    def test_release_gate_held_even_good_positive_only(self):
        external = {"model_sha256": "x", "results": {lang: {"candidate": {"coverage": 1.,
                         "all_positive_flag_rate": 1.}} for lang in ("english", "arabic")}}
        gate = assess(external, {"model_sha256": "x"}, {"artifact_sha256": "x"})
        self.assertEqual(gate["status"], "HOLD")
        self.assertIn("no_independent_negative_ground_truth", gate["reasons"])
        self.assertFalse(gate["production_promotion_allowed"])
        with self.assertRaises(ValueError):
            assess(external, {"model_sha256": "y"}, {"artifact_sha256": "x"})


if __name__ == "__main__":
    unittest.main()
