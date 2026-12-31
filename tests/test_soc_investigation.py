"""Bounded explanation projection and review semantics without inference."""
import unittest

from app.soc_investigation import investigate, comparison


class TestSocInvestigation(unittest.TestCase):
    def guidance(self, source=None, **overrides):
        args = dict(analysis_type="message", risk_level="HIGH", score=80,
                    status="open", resolution=None, owner=True, source=source)
        args.update(overrides)
        return investigate(**args)

    def test_message_explanation_redacts_and_bounds(self):
        def item(code, points, polarity="risk", counted=True):
            return {"code": code, "contribution": points, "counted": counted,
                    "polarity": polarity, "title": "PRIVATE-RAW",
                    "evidence": "PRIVATE-RAW", "url": "PRIVATE-RAW"}

        source = {"engine": "intel-v1", "method": "deterministic_local_rules",
                  "score": 70, "confidence_basis": "deterministic_evidence",
                  "confidence": "high", "rows": [
                      item("credential_request", 21), item("credential_request", 10),
                      item("awareness_context", -8, "mitigating"),
                      item("PRIVATE-RAW", 90), item("ip_host", 25, counted=False),
                      item("ip_host", -20), item("ip_host", True),
                      item("ip_host", 101), item("ip_host", "PRIVATE-RAW"),
                      {"code": ["unexpected"]}, None,
                  ]}
        result = self.guidance(source)
        self.assertEqual(result["basis"], "message_contribution")
        self.assertEqual(result["rules_score"], 70)
        self.assertTrue(result["additional_score_layer"])
        self.assertEqual(result["confidence"], "high")
        self.assertEqual([(x["code"], x["points"]) for x in result["signals"]],
                         [("credential_request", 21), ("awareness_context", -8)])
        self.assertNotIn("PRIVATE-RAW", str(result))
        self.assertIn("prioritise_review", result["steps"])
        self.assertEqual(result["feedback_state"], "pending")

    def test_non_owner_never_receives_source(self):
        result = self.guidance({"engine": "intel-v1", "rows": ["PRIVATE-RAW"]}, owner=False)
        self.assertEqual(result["basis"], "metadata_only")
        self.assertEqual(result["signals"], [])
        self.assertIsNone(result["engine"])
        self.assertIsNone(result["rules_score"])
        self.assertIsNone(result["confidence"])
        self.assertNotIn("PRIVATE-RAW", str(result))

    def test_unknown_or_missing_source_is_explicit(self):
        for source in (None, "bad", {"engine": "unknown"}, {"engine": "intel-v1", "score": True}):
            with self.subTest(source=source):
                self.assertEqual(self.guidance(source)["basis"], "source_unavailable")

    def test_url_weights_and_legacy_aliases(self):
        result = self.guidance({"engine": "url-rules-v4", "confidence": "medium",
                                "rows": [{"type": "direct_ip", "weight": 20, "evidence": "PRIVATE-RAW"},
                                         {"type": "transport_scheme", "weight": 0},
                                         {"type": "credential_or_payment_terms", "weight": 10}]},
                               analysis_type="url", risk_level="LOW", score=29)
        self.assertEqual(result["basis"], "url_strength")
        self.assertEqual(result["rules_score"], 29)
        self.assertEqual(result["confidence"], "medium")
        self.assertEqual([(x["code"], x["points"]) for x in result["signals"]],
                         [("ip_host", 20), ("sensitive_terms_in_url", 10)])
        self.assertNotIn("PRIVATE-RAW", str(result))
        self.assertIn("low_not_safe", result["steps"])

    def test_comparison_and_feedback(self):
        for risk, resolution, expected in (
            ("HIGH", "benign", "contrast_review"), ("LOW", "phishing", "contrast_review"),
            ("HIGH", "phishing", "aligned_review"), ("LOW", "benign", "aligned_review"),
            ("MEDIUM", "benign", "medium_review"), ("LOW", "inconclusive", "inconclusive_review"),
            ("HIGH", None, "pending_review"),
        ):
            with self.subTest(risk=risk, resolution=resolution):
                self.assertEqual(comparison(risk, resolution), expected)
        self.assertEqual(self.guidance(status="closed", resolution="benign")["feedback_state"],
                         "conclusive_review")
        self.assertEqual(self.guidance(status="closed", resolution="inconclusive")["feedback_state"],
                         "inconclusive")
