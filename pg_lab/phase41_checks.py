"""No real data or downloads; exercise the offline research stage."""
import unittest
import numpy as np

from pg_lab.data import fixture, normalize
from pg_lab.generalization import (FEATURE_NAMES, clean_aux, evidence_features,
                                    positive_or_negative_cohort, source_weights,
                                    train_models, predict_svm, predict_transfer)


class Phase41Checks(unittest.TestCase):
    def test_language_neutral_features_bounded(self):
        for msg in ("Please never share your password.", "لا تشارك كلمة المرور", "حسابك موقوف"):
            values = evidence_features(msg)
            self.assertEqual(len(values), len(FEATURE_NAMES))
            self.assertTrue(all(0 <= val <= 1 for val in values))
        self.assertNotIn("language", FEATURE_NAMES)
        with self.assertRaises(ValueError):
            evidence_features("")

    def test_arabic_evidence_and_normalization(self):
        plain = evidence_features("لا تشارك رمز التحقق")
        marked = evidence_features("لا تُشَارِك رمز التحقق")
        self.assertEqual(plain, marked)

    def test_source_mass_not_sample_counts(self):
        sources = ["ham"] * 10 + ["pos"] * 2
        w = source_weights(sources, {"ham": .5, "pos": .5})
        self.assertAlmostEqual(sum(w[:10]), sum(w[10:]))
        self.assertAlmostEqual(float(np.mean(w)), 1)
        with self.assertRaises(ValueError):
            source_weights(sources, {"ham": 1})

    def test_aux_leakage_excluded_against_all_reference_sets(self):
        items = [{"language": "latin", "text": t}
                 for t in ("first private message", "second private message",
                           "distinct auxiliary sample unrelated to fixtures",
                           "distinct auxiliary sample unrelated to fixtures")]
        clean, audit = clean_aux(items, {"prior": [normalize("first private message")],
                                         "challenge": [normalize("second private message")]})
        self.assertEqual(len(clean), 1)
        self.assertEqual(audit["prior_overlap_excluded"], 1)
        self.assertEqual(audit["challenge_overlap_excluded"], 1)
        self.assertEqual(audit["exact_duplicate"], 1)
        with self.assertRaises(ValueError):
            clean_aux([{"language": "arabic", "text": "اختبار"}], {"prior": ["x"]})

    def test_positive_and_negative_rates_never_conflate_abstention(self):
        a = positive_or_negative_cohort([True, False, None], ["a", "b", "c"], positive=True)
        self.assertEqual(a["positive_flag_rate"], 1/3)
        self.assertEqual(a["conditional_flag_rate"], .5)
        self.assertEqual(a["abstained"], 1)
        b = positive_or_negative_cohort([None, False], ["a", "b"], positive=False)
        self.assertEqual(b["negative_flag_rate"], 0)
        self.assertNotIn("precision", b)

    def test_fit_fixture_and_abstain(self):
        a, b, counts, evidence_counts = train_models(fixture(), ["Unknown caller requests payment"])
        self.assertIsNone(predict_svm(a, "مرحبا"))
        self.assertIsInstance(predict_transfer(b, "مرحبا"), bool)
        self.assertEqual(counts["aux_positive"], 1)
        self.assertEqual(evidence_counts["fixture_positive"], 12)
        self.assertEqual(evidence_counts["fixture_negative"], 12)


if __name__ == "__main__":
    unittest.main()
