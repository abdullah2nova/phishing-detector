import csv
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import numpy as np

from pg_lab.data import Row, audit, fixture, near_groups, normalize, redact, sms_corpus
from pg_lab.lab import (FLAGGED, HYBRID_NAME, RULE_NAME, benchmark, metrics,
                        paired_interval, rule_flag, shadow_flag)


class DataTests(unittest.TestCase):
    def test_fixture_counts(self):
        rows = fixture()
        self.assertEqual(len(rows), 96)
        self.assertEqual({s: sum(r.split == s for r in rows) for s in ("train", "val", "test")},
                         {"train": 48, "val": 16, "test": 32})

    def test_duplicate_rejected(self):
        rows = fixture()
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            audit(rows + [Row(rows[0].text.upper() + "!", 0, "en", "new", "test")])

    def test_group_overlap_rejected(self):
        rows = fixture()
        r = rows[-1]
        rows[-1] = Row(r.text, r.label, r.language, rows[0].group, r.split)
        with self.assertRaisesRegex(ValueError, "Group overlap"):
            audit(rows)

    def test_missing_class_rejected(self):
        with self.assertRaisesRegex(ValueError, "both classes"):
            audit([r for r in fixture() if r.split != "test" or r.label == 0])

    def test_normalized_redaction(self):
        t = redact("Contact user@example.invalid or +1 (555) 123-4567 https://example.invalid/a?q=123")
        self.assertNotIn("example.invalid", t)
        self.assertNotIn("555", t)
        self.assertNotIn("123", t)
        self.assertIn("EMAILTOKEN", t)
        self.assertIn("URLTOKEN", t)
        self.assertIn("NUMTOKEN", t)
        self.assertEqual(normalize("CHECK！ ABC"), normalize("check abc"))

    def test_near_duplicate_groups(self):
        vals = ["meeting at the office starting this morning",
                "meeting at the office starting this morning",
                "shipment document unavailable"]
        g = near_groups(vals)
        self.assertEqual(g[0], g[1])
        self.assertNotEqual(g[0], g[2])

    def test_intake_discards_spam_and_duplicates(self):
        # Independent short fictional examples to exercise the CSV path.
        rows = fixture()
        latin = [r for r in rows if r.language == "en"]
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "input.csv"
            with p.open("w", encoding="utf-8", newline="") as f:
                w = csv.writer(f)
                w.writerow(["LABEL", "TEXT"])
                for row in latin:
                    w.writerow(["Smishing" if row.label else "Ham", row.text])
                w.writerow(["Ham", latin[0].text])
                w.writerow(["Spam", "A generic promotional notification"])
            out, source = sms_corpus(p)
        self.assertEqual(source["audit"]["excluded_spam"], 1)
        self.assertEqual(source["audit"]["duplicate_rows"], 1)
        self.assertEqual(len(out), 48)
        audit(out)


class EvaluationTests(unittest.TestCase):
    def test_metrics(self):
        m = metrics([0, 0, 1, 1], [0, 1, 1, 1])
        self.assertEqual((m["tn"], m["fp"], m["fn"], m["tp"]), (1, 1, 0, 2))
        self.assertAlmostEqual(m["f1"], .8)
        self.assertIsNone(metrics([0, 1], [0, 0])["precision"])

    def test_all_severity_levels(self):
        for level in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]:
            with patch("app.engine.assessment.assess", return_value=Mock(level=level)):
                self.assertEqual(rule_flag("meeting"), int(level in FLAGGED))

    def test_shadow_preservation_and_fallback(self):
        m = Mock()
        m.predict.return_value = [0]
        self.assertEqual(shadow_flag("example", 1, m)["decision"], 1)
        m.predict.return_value = [1]
        r = shadow_flag("example", 0, m)
        self.assertEqual((r["decision"], r["hybrid"]), (0, 1))
        m.predict.side_effect = ValueError("local failure")
        self.assertEqual(shadow_flag("example", 1, m),
                         {"decision": 1, "ml": None, "hybrid": 1, "status": "unavailable"})

    def test_bootstrap_identity(self):
        rows = [r for r in fixture() if r.split == "test"]
        y = np.array([r.label for r in rows])
        r = paired_interval(rows, y, y, y, n_resamples=50)
        self.assertEqual(r["delta_f1"], 0.0)
        self.assertEqual(r["ci95"], [0.0, 0.0])
        self.assertEqual(r["test_groups"], 8)

    def test_dashboard_escapes_script_content(self):
        from pg_lab.report import render
        html = render({"source": "</script><script>alert(1)</script>"}, {})
        self.assertNotIn("</script><script>alert(1)", html)
        self.assertIn("\\u003c/script>", html)

    def test_end_to_end_actual_engine(self):
        r = benchmark(fixture())
        self.assertEqual(len(r["results"]), 5)
        self.assertEqual(r["split"]["test"]["n"], 32)
        self.assertEqual(r["selected_on_validation"], max(r["validation_f1"], key=r["validation_f1"].get))
        for v in r["results"].values():
            for metric in ["tn", "fp", "fn", "tp"]:
                self.assertEqual(v["all"][metric], v["ar"][metric] + v["en"][metric])
        self.assertGreaterEqual(r["results"][HYBRID_NAME]["all"]["tp"], r["results"][RULE_NAME]["all"]["tp"])
        self.assertGreaterEqual(r["results"][HYBRID_NAME]["all"]["fp"], r["results"][RULE_NAME]["all"]["fp"])
        self.assertNotIn("text", r)


if __name__ == "__main__":
    unittest.main()
