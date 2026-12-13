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

    def test_overall_score_is_the_evidence_assessment(self) -> None:
        """Since message-intel-v4 the verdict is the deterministic engine's combined
        evidence (app/engine), not the highest single layer; without AI the two match."""
        result = classify_message(
            "URGENT: verify your password now at http://192.168.1.5/login-secure-update-account"
        )
        assert result.intelligence is not None
        self.assertEqual(result.overall_score, result.intelligence["score"])
        self.assertEqual(result.overall_level, "HIGH")
        self.assertIn(result.intelligence["level"], ("HIGH", "CRITICAL"))
        # The layers are still reported, and the link was inspected.
        self.assertGreater(result.keyword_score, 0)
        self.assertEqual(len(result.url_findings), 1)

    def test_a_single_layer_no_longer_decides_alone(self) -> None:
        """A genuine one-time-code notice matches keywords ("code", "share") but asks for nothing."""
        result = classify_message("Your one-time code is 739204. Never share this code with anyone.")
        self.assertGreater(result.keyword_score + result.pattern_score, 0)
        self.assertEqual(result.overall_level, "LOW")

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
        self.assertLessEqual(result.overall_score, 100)
        self.assertGreaterEqual(result.overall_score, 0)

    @patch.dict(os.environ, {"ANTHROPIC_API_KEY": "test-key"})
    def test_ai_failure_is_redacted_and_non_fatal(self) -> None:
        class FailingClient:
            def __init__(self, timeout: float | None = None, max_retries: int | None = None) -> None:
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


class TestParseAIResponse(unittest.TestCase):

    def test_valid_response_is_parsed(self) -> None:
        raw = '''
        {
            "score": 85,
            "confidence": "high",
            "summary": "Suspicious message",
            "red_flags": ["Urgency", "Suspicious URL"]
        }
        '''
        result = threat_classifier._parse_ai_response(raw)

        self.assertEqual(result.score, 85)
        self.assertEqual(result.confidence, "high")
        self.assertEqual(result.summary, "Suspicious message")
        self.assertEqual(len(result.red_flags), 2)

    def test_non_object_json_is_rejected_safely(self) -> None:
        result = threat_classifier._parse_ai_response('["not", "an", "object"]')

        self.assertEqual(result.score, 0)
        self.assertIsNotNone(result.error)

    def test_invalid_json_is_rejected(self) -> None:
        result = threat_classifier._parse_ai_response("not valid JSON")

        self.assertEqual(result.score, 0)
        self.assertEqual(result.error, "Could not parse the AI response.")

    def test_invalid_confidence_defaults_to_low(self) -> None:
        raw = '''
        {
            "score": 50,
            "confidence": "extreme",
            "summary": "Test",
            "red_flags": []
        }
        '''
        result = threat_classifier._parse_ai_response(raw)

        self.assertEqual(result.confidence, "low")

    def test_summary_is_limited_to_500_characters(self) -> None:
        raw = (
            '{"score": 50, "confidence": "medium", '
            '"summary": "' + ("A" * 600) + '", "red_flags": []}'
        )
        result = threat_classifier._parse_ai_response(raw)

        self.assertLessEqual(len(result.summary), 500)

    def test_boolean_score_is_rejected(self) -> None:
        raw = '''
        {
            "score": true,
            "confidence": "high",
            "summary": "Test",
            "red_flags": []
        }
        '''
        result = threat_classifier._parse_ai_response(raw)

        self.assertEqual(result.score, 0)

    def test_non_numeric_score_is_rejected(self) -> None:
        raw = '''
        {
            "score": "dangerous",
            "confidence": "high",
            "summary": "Test",
            "red_flags": []
        }
        '''
        result = threat_classifier._parse_ai_response(raw)

        self.assertEqual(result.score, 0)

    def test_score_is_capped_at_100(self) -> None:
        raw = '''
        {
            "score": 150,
            "confidence": "high",
            "summary": "Test",
            "red_flags": []
        }
        '''
        result = threat_classifier._parse_ai_response(raw)

        self.assertEqual(result.score, 100)

    def test_red_flags_are_limited_to_eight(self) -> None:
        flags = ", ".join(f'"Flag {i}"' for i in range(12))
        raw = (
            '{"score": 50, "confidence": "medium", '
            '"summary": "Test", "red_flags": [' + flags + ']}'
        )
        result = threat_classifier._parse_ai_response(raw)

        self.assertEqual(len(result.red_flags), 8)

    def test_invalid_red_flags_become_empty_list(self) -> None:
        raw = '''
        {
            "score": 50,
            "confidence": "medium",
            "summary": "Test",
            "red_flags": "not a list"
        }
        '''
        result = threat_classifier._parse_ai_response(raw)

        self.assertEqual(result.red_flags, [])
    def test_float_score_is_rejected(self) -> None:
        raw = '''
        {
            "score": 85.5,
            "confidence": "high",
            "summary": "Test",
            "red_flags": []
        }
        '''
        result = threat_classifier._parse_ai_response(raw)

        self.assertEqual(result.score, 0)
    def test_non_string_summary_becomes_empty(self) -> None:
        raw = '''
        {
            "score": 50,
            "confidence": "medium",
            "summary": null,
            "red_flags": []
        }
        '''
        result = threat_classifier._parse_ai_response(raw)

        self.assertEqual(result.summary, "")

if __name__ == "__main__":
    unittest.main()
