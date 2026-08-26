"""Tests for app.services.phishing_analyzer.

Run with: python -m unittest discover -s tests
(pytest tests/ also works if pytest is installed -- it runs unittest cases natively)
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.services.phishing_analyzer import analyze_behavior_patterns, analyze_message, build_recommendations


class TestAnalyzeMessage(unittest.TestCase):
    def test_detects_keywords(self) -> None:
        score, matches = analyze_message("Please verify your password, this is urgent.")
        self.assertEqual(set(matches), {"verify", "password", "urgent"})
        self.assertEqual(score, 15 + 20 + 15)

    def test_respects_word_boundaries(self) -> None:
        score, matches = analyze_message("I am not clicking on anything today.")
        self.assertNotIn("click", matches)
        self.assertEqual(score, 0)

    def test_no_matches_on_benign_message(self) -> None:
        score, matches = analyze_message("Let's grab lunch tomorrow at noon.")
        self.assertEqual(matches, [])
        self.assertEqual(score, 0)


class TestAnalyzeBehaviorPatterns(unittest.TestCase):
    def test_flags_urgency_and_fear(self) -> None:
        result = analyze_behavior_patterns(
            "URGENT: your account has been suspended. Act now to avoid legal action."
        )
        self.assertIn("Urgency tactics", result["signals"])
        self.assertIn("Fear tactics", result["signals"])
        self.assertGreaterEqual(result["score"], 40)

    def test_no_signals_on_benign_message(self) -> None:
        result = analyze_behavior_patterns("Here are the meeting notes from today.")
        self.assertEqual(result["signals"], {})
        self.assertEqual(result["score"], 0)


class TestBuildRecommendations(unittest.TestCase):
    def test_includes_baseline_recommendations(self) -> None:
        pattern_analysis = analyze_behavior_patterns("Hello!")
        recs = build_recommendations([], [], pattern_analysis)
        self.assertTrue(any("click" in r.lower() for r in recs))

    def test_adds_financial_recommendation_when_relevant(self) -> None:
        pattern_analysis = analyze_behavior_patterns("Please wire the payment to this account today.")
        recs = build_recommendations([], [], pattern_analysis)
        self.assertTrue(any("payment or transfer" in r for r in recs))


if __name__ == "__main__":
    unittest.main()
