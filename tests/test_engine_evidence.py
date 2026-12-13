"""Evidence scoring and confidence (app/engine/evidence.py)."""

from __future__ import annotations

import unittest

from app.engine.evidence import Evidence, confidence, legacy_band, risk_level_4, score_evidence


def item(code: str, severity: str, *, group: str = "", polarity: str = "risk", reliability: str = "high",
         layer: str = "linguistic", category: str = "message_intent") -> Evidence:
    return Evidence(code=code, category=category, severity=severity, layer=layer, evidence=code,
                    group=group, polarity=polarity, reliability=reliability)


class TestScoring(unittest.TestCase):
    def test_nothing_scores_zero(self) -> None:
        scored = score_evidence([])
        self.assertEqual((scored.score, scored.level), (0, "LOW"))

    def test_info_items_never_score(self) -> None:
        self.assertEqual(score_evidence([item("a", "info"), item("b", "info")]).score, 0)

    def test_one_signal_counts_once(self) -> None:
        """Several manifestations of one signal (same group) do not add up."""
        one = score_evidence([item("a", "high", group="g")])
        many = score_evidence([item("a", "high", group="g"), item("b", "medium", group="g"), item("c", "high", group="g")])
        self.assertEqual(one.score, many.score)
        self.assertEqual(len(many.counted), 1)

    def test_independent_signals_combine_with_diminishing_returns(self) -> None:
        self.assertEqual(score_evidence([item("a", "high")]).score, 55)
        self.assertEqual(score_evidence([item("a", "high"), item("b", "high")]).score, 80)
        many_weak = score_evidence([item(f"w{i}", "low") for i in range(5)]).score
        self.assertLess(many_weak, score_evidence([item("a", "high")]).score)
        self.assertLessEqual(score_evidence([item(f"c{i}", "critical") for i in range(10)]).score, 100)

    def test_critical_needs_two_strong_findings(self) -> None:
        self.assertEqual(score_evidence([item("a", "critical")]).level, "HIGH")
        self.assertEqual(score_evidence([item("a", "critical"), item("b", "high")]).level, "CRITICAL")

    def test_reliability_lowers_strength(self) -> None:
        self.assertLess(score_evidence([item("a", "high", reliability="low")]).score,
                        score_evidence([item("a", "high")]).score)

    def test_mitigation_is_capped(self) -> None:
        risk = [item("a", "critical"), item("b", "high")]
        mitigating = [item(f"m{i}", "critical", polarity="mitigating", group=f"m{i}") for i in range(5)]
        scored = score_evidence(risk + mitigating)
        self.assertGreaterEqual(scored.score, int(0.3 * score_evidence(risk).score) - 1)
        self.assertLess(scored.score, score_evidence(risk).score)

    def test_contributions_explain_each_group(self) -> None:
        items = [item("a", "high"), item("b", "medium"), item("m", "medium", polarity="mitigating")]
        scored = score_evidence(items)
        self.assertGreater(scored.contributions[0], scored.contributions[1])
        self.assertGreater(scored.contributions[1], 0)
        self.assertLess(scored.contributions[2], 0)

    def test_category_scores(self) -> None:
        scored = score_evidence([item("a", "high", category="brand_impersonation"),
                                 item("b", "low", category="url_structure")])
        self.assertEqual(set(scored.category_scores), {"brand_impersonation", "url_structure"})

    def test_levels(self) -> None:
        self.assertEqual([risk_level_4(v) for v in (0, 19, 20, 49, 50, 79, 80, 100)],
                         ["LOW", "LOW", "MEDIUM", "MEDIUM", "HIGH", "HIGH", "CRITICAL", "CRITICAL"])
        self.assertEqual(legacy_band("CRITICAL"), "HIGH")
        self.assertEqual(legacy_band("MEDIUM"), "MEDIUM")


class TestConfidence(unittest.TestCase):
    def test_low_score_is_never_high_confidence(self) -> None:
        scored = score_evidence([])
        result = confidence([], scored, word_count=40)
        self.assertNotEqual(result.level, "high")
        self.assertIn("absence_of_indicators_is_weak_evidence", result.factors)

    def test_independent_strong_evidence_raises_confidence(self) -> None:
        items = [item("a", "high"), item("b", "high", layer="url", category="brand_impersonation"),
                 item("c", "high", layer="correlation", category="consistency")]
        result = confidence(items, score_evidence(items), word_count=30, has_urls=True)
        self.assertEqual(result.level, "high")

    def test_unsupported_language_and_short_text_lower_it(self) -> None:
        items = [item("a", "high")]
        scored = score_evidence(items)
        normal = confidence(items, scored, word_count=30)
        weak = confidence(items, scored, word_count=2, supported_language=False)
        self.assertLess(weak.score, normal.score)
        self.assertIn("unsupported_language", weak.factors)

    def test_contradictions_lower_it(self) -> None:
        risk = [item("a", "high"), item("b", "high")]
        mixed = risk + [item("m", "medium", polarity="mitigating")]
        self.assertLess(confidence(mixed, score_evidence(mixed), word_count=30).score,
                        confidence(risk, score_evidence(risk), word_count=30).score)

    def test_shape(self) -> None:
        data = confidence([], score_evidence([])).to_dict()
        self.assertEqual(set(data), {"level", "score", "factors", "basis"})
        self.assertEqual(data["basis"], "deterministic_evidence")


if __name__ == "__main__":
    unittest.main()
