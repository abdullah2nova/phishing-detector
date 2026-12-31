"""Phase 5.5 fixture-only tests, including the private-holdout rejection path."""
from __future__ import annotations

import csv
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import numpy as np

from pg_lab.arabic_phase55 import (CHOSEN, FIXTURE, FIXTURE_SHA, GROUPS, REGISTERS,
                                  arabic_normalize, fit_contrast, fixture, run)
from pg_lab.arabic_native_holdout import NativeCase, evaluate_native, read_holdout, readiness, _score_slice
from pg_lab.arabic_validation import PRIVATE_FIELDS
from pg_lab.data import Row


def native_record(i, *, text, label="ham", **overrides):
    values = {"case_id": f"{i + 1:032x}", "provenance_id": f"{90:032x}",
              "rights_basis": "consented", "language": "ar", "dialect": "saudi", "channel": "sms",
              "campaign_id": f"{i + 100:032x}", "split": "test", "reviewer_a": f"{70:032x}",
              "reviewer_b": f"{71:032x}", "label_a": label, "label_b": label,
              "observed_month": "2099-02", "text": text}
    values.update(overrides)
    return values


class Phase55Checks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = fixture()
        cls.result = run()

    def test_fixture_counts_and_family_splits(self):
        self.assertEqual(len(self.rows), 160)
        groups = {part: {r.group for r in self.rows if r.split == part} for part in GROUPS}
        self.assertEqual({part: len(value) for part, value in groups.items()}, GROUPS)
        self.assertEqual(sum(map(len, groups.values())), len(set.union(*groups.values())))
        self.assertEqual({r.language for r in self.rows}, set(REGISTERS))

    def test_fixture_digest_rejects_modified_data(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.tsv"
            path.write_bytes(FIXTURE.read_bytes() + b"\n")
            with self.assertRaises(ValueError):
                fixture(path)

    def test_train_only_interface(self):
        with self.assertRaises(ValueError):
            fit_contrast(self.rows)
        with self.assertRaises(ValueError):
            fit_contrast([r for r in self.rows if r.split == "val"])

    def test_arabic_normalization(self):
        self.assertEqual(arabic_normalize("أَحـمَد　ABC"), arabic_normalize("احمد abc"))

    def test_metrics_and_triage_invariants(self):
        result = self.result
        self.assertEqual(result["candidate"], CHOSEN)
        self.assertEqual(result["native_holdout"]["status"], "not_run")
        self.assertFalse(result["production_promotion_allowed"])
        for part, n in (("val", 32), ("test", 48)):
            report = result["results"][part]
            for model, values in report["overall"].items():
                self.assertEqual(values["n"], n)
                self.assertEqual(values["tn"] + values["fp"] + values["fn"] + values["tp"], n)
                self.assertEqual(sum(s[model]["n"] for s in report["by_register"].values()), n)
                self.assertEqual(report["contrasts"][model]["pairs"], n // 2)
            t = report["selective_policy"]
            self.assertEqual(sum(t[key] for key in ("flagged_ham", "cleared_smishing", "flagged_smishing",
                                                    "review_ham", "review_smishing", "cleared_ham")), n)
            self.assertAlmostEqual(t["review_rate"] + t["automatic_coverage"], 1.)
        self.assertEqual(result["formatting_check"][CHOSEN]["n"], 48)

    def test_report_is_aggregate_only(self):
        dumped = json.dumps(self.result, ensure_ascii=False)
        for row in self.rows:
            self.assertNotIn(row.text, dumped)
        for forbidden in ('"weights"', '"vocabulary"', '"case_id"', '"provenance_id"'):
            self.assertNotIn(forbidden, dumped)
        self.assertEqual(len(self.result["model_fingerprint"]), 64)

    def test_published_snapshot_structure_and_recomputed_confusions(self):
        snapshot = json.loads((Path(__file__).with_name("results") / "phase55_arabic.json").read_text(encoding="utf-8"))
        self.assertEqual(snapshot["fixture_sha256"], FIXTURE_SHA)
        self.assertEqual(snapshot["release"], "HOLD")
        self.assertEqual(snapshot["splits"], self.result["splits"])
        # Exact coefficients and fingerprint may differ across Python/BLAS
        # builds. Confusion counts and fixed fixture denominators must match.
        for part in ("val", "test"):
            for name, values in snapshot["results"][part]["overall"].items():
                for cell in ("tn", "fp", "fn", "tp"):
                    self.assertEqual(values[cell], self.result["results"][part]["overall"][name][cell])
        self.assertEqual(snapshot["policy"]["thresholds_from_validation_only"],
                         self.result["policy"]["thresholds_from_validation_only"])

    def _holdout(self, records):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "private.csv"
        with path.open("w", newline="", encoding="utf-8") as stream:
            writer = csv.DictWriter(stream, fieldnames=PRIVATE_FIELDS)
            writer.writeheader()
            writer.writerows(records)
        return path

    def _references(self):
        return [Row("تدريب خاص بتذكير افتتاح معرض الرسم", 0, "msa", "fixture", "train")]

    def test_native_attestations_and_sparse_suppression(self):
        path = self._holdout([
            native_record(1, text="وصلت نسخة جدول مواعيد الصيانة إلى الحساب المعتاد"),
            native_record(2, text="شخص يدعي متابعة طلب ويطلب معلومة خاصة خارج القناة", label="smishing"),
            native_record(3, text="متابعة حالة طلب صيانة", label="uncertain")
        ])
        cases, intake = read_holdout(path, "2099-01", self._references())
        self.assertEqual(len(cases), 2)
        self.assertEqual(intake["excluded"], {"not_binary_dual_agreement": 1})
        self.assertTrue(all(c.row.split == "test" for c in cases))
        slice_result = _score_slice(cases, np.array([0, 1]), np.array([0, 1]), np.array([.1, .9]), (.2, .8))
        self.assertIsNone(slice_result["metrics"])
        self.assertIsNone(slice_result["denominators"])

    def test_native_rejects_train_pre_freeze_or_single_reviewer(self):
        for changes in ({"split": "train"}, {"observed_month": "2099-01"},
                        {"reviewer_b": f"{70:032x}"}, {"rights_basis": "unknown"}):
            with self.subTest(changes=changes):
                p = self._holdout([native_record(1, text="موعد متابعة جدول الصيانة", **changes)])
                with self.assertRaises(ValueError):
                    read_holdout(p, "2099-01", self._references())

    def test_native_duplicate_inner_or_fixture_overlap(self):
        text = "وصلت نتيجة طلب الصيانة إلى حساب المستفيد الرسمي"
        p = self._holdout([native_record(1, text=text), native_record(2, text=text)])
        with self.assertRaises(ValueError):
            read_holdout(p, "2099-01", self._references())
        p = self._holdout([native_record(1, text=self.rows[0].text)])
        with self.assertRaises(ValueError):
            read_holdout(p, "2099-01", self.rows)

    def test_native_success_path_is_private_and_hold_only_on_fabricated_rows(self):
        # These are invented test records; the invocation is a workflow
        # integration test, not a native-data result.
        marker = "سجل ترميم المصعد متاح في بوابة المبنى المعتادة"
        p = self._holdout([
            native_record(1, text=marker),
            native_record(2, text="تواصل غير موثق يربط تسليم تقرير المصعد بكشف معلومات مالية خاصة", label="smishing")
        ])
        report = evaluate_native(p, self.result["model_fingerprint"], "2099-01")
        self.assertEqual(report["release"], "HOLD")
        self.assertFalse(report["production_promotion_allowed"])
        self.assertEqual(report["native_holdout_screening"], "insufficient_or_failed_screening")
        self.assertIsNone(report["by_register"]["saudi"]["metrics"])
        dumped = json.dumps(report, ensure_ascii=False)
        self.assertNotIn(marker, dumped)
        self.assertNotIn(f"{101:032x}", dumped)

    def test_native_fingerprint_checked_before_opening_data(self):
        with patch("pg_lab.arabic_phase55.frozen_experiment",
                   return_value=([], [], None, None, None, "a" * 64, "b" * 64)), \
                patch("pg_lab.arabic_native_holdout.read_holdout") as read:
            with self.assertRaises(ValueError):
                evaluate_native(Path("not-opened.csv"), "c" * 64, "2099-01")
            read.assert_not_called()

    def test_minimum_native_evidence_counts_are_per_label(self):
        cases = [NativeCase(Row("synthetic fixture", label, "saudi", str(i % 20), "test"),
                            str(i % 2), f"2099-{i % 3 + 1:02d}")
                 for label in (0, 1) for i in range(100)]
        self.assertEqual(readiness(cases)["status"], "adequate_for_screening")
        self.assertEqual(readiness(cases[:-1])["status"], "insufficient_evidence")
        concentrated = [replace(c, provenance="same") for c in cases]
        self.assertEqual(readiness(concentrated)["status"], "insufficient_evidence")
        # Labels are synthetic; this tests arithmetic, not model performance.
        y = np.array([c.row.label for c in cases])
        screened = _score_slice(cases, y, y, np.where(y, .95, .05), (.2, .8))
        self.assertEqual(screened["screening_failures"], [])
        deferred = _score_slice(cases, y, y, np.full(len(y), .5), (.2, .8))
        self.assertIn("selective_positive_flag_rate_below_85_percent", deferred["screening_failures"])

    def test_native_explicit_approval_and_repo_path_boundary(self):
        # A native run never shares the synthetic default CLI path.
        from pg_lab.arabic_phase55 import main
        with patch("sys.argv", ["phase55", "--report", "x.json", "--native-holdout", "native.csv"]):
            with self.assertRaises(SystemExit) as exc:
                main()
            self.assertEqual(exc.exception.code, 2)
        with patch("sys.argv", ["phase55", "--report", "x.json", "--native-holdout", "native.csv",
                                "--approved-native-holdout", "--expected-model-fingerprint", "a" * 64,
                                "--frozen-before-month", "2099-01"]):
            with self.assertRaises(SystemExit) as exc:
                main()
            self.assertEqual(exc.exception.code, 2)
