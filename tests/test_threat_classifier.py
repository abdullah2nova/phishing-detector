"""Tests for app.services.threat_classifier.

Run with: python -m unittest discover -s tests

These tests force ANTHROPIC_API_KEY to be empty so they're deterministic
regardless of the environment they run in -- the AI layer is exercised
only via `ai_is_configured()` returning False; it is never called live.
"""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.services import threat_classifier
from app.services.threat_classifier import ai_is_configured, classify_message


@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestClassifyMessage(unittest.TestCase):
    def test_ai_layer_is_skipped_without_api_key(self) -> None:
        self.assertFalse(ai_is_configured())
        result = classify_message("Please verify your password urgently at http://192.168.1.5/login")
        self.assertIsNone(result.ai_finding)

    def test_overall_score_is_max_of_layers(self) -> None:
        result = classify_message(
            "URGENT: verify your password now at http://192.168.1.5/login-secure-update-account"
        )
        layer_scores = [result.keyword_score, result.pattern_score] + [f.score for f in result.url_findings]
        self.assertEqual(result.overall_score, max(layer_scores))
        self.assertEqual(result.overall_level, "HIGH")

    def test_result_has_a_stable_shape(self) -> None:
        result = classify_message("Hi, just checking in about tomorrow's meeting.")
        data = result.to_dict()
        expected_keys = (
            "id", "created_at", "overall_score", "overall_level",
            "keyword", "urls", "patterns", "ai", "recommendations",
        )
        for key in expected_keys:
            self.assertIn(key, data)

    def test_overall_score_is_capped_at_100(self) -> None:
        message = (
            "password verify urgent bank login account security click gift card "
            "wire transfer social security one-time code otp"
        )
        result = classify_message(message)
        self.assertGreater(result.keyword_score, 100)
        self.assertEqual(result.overall_score, 100)

    @patch.dict(os.environ, {"ANTHROPIC_API_KEY": "test-key"})
    def test_ai_failure_is_redacted_and_non_fatal(self) -> None:
        class FailingClient:
            def __init__(self, timeout: float | None = None) -> None:
                self.timeout = timeout
                self.messages = self

            def create(self, **kwargs):
                raise RuntimeError("provider token should never be exposed")

        class FailingAnthropic:
            Anthropic = FailingClient

        with patch.object(threat_classifier, "anthropic", FailingAnthropic):
            result = classify_message("routine message", request_timeout=1.5)

        self.assertIsNotNone(result.ai_finding)
        assert result.ai_finding is not None
        self.assertEqual(result.ai_finding.error, "AI analysis is temporarily unavailable.")
        self.assertNotIn("token", result.ai_finding.error)


if __name__ == "__main__":
    unittest.main()
