"""Offline checks for the numeric artifact and the bounded runtime contract."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from app.ml_shadow import (DIM, MAX_ARTIFACT, MAX_INPUT, MAX_TOKEN, SCHEMA, SOURCE,
                           Candidate, features, init_shadow, load_candidate,
                           observe, parse_candidate)


def serialized(**kwargs):
    data = {"schema": SCHEMA, "dimension": DIM, "cohort": SOURCE,
            "source_sha256": hashlib.sha256(b"unit-test-source").hexdigest(),
            "weights": [0.0] * DIM, "intercept": 1.0}
    data.update(kwargs)
    raw = json.dumps(data).encode()
    return raw, hashlib.sha256(raw).hexdigest()


class ShadowChecks(unittest.TestCase):
    def test_deterministic_features_and_masking(self):
        a = features("Verify https://example.invalid/a?x=42 or user@example.invalid and 123")
        b = features("Verify URLTOKEN or EMAILTOKEN and NUMTOKEN")
        self.assertEqual(a, b)
        self.assertAlmostEqual(sum(v * v for v in a.values()), 1.0)
        self.assertTrue(all(0 <= i < DIM for i in a))

    def test_unsupported_input(self):
        for text in ("", "123", "رسالة تجريبية", "hello مرحبا", "a" * (MAX_INPUT + 1), "a" * (MAX_TOKEN + 1)):
            self.assertIsNone(features(text))

    def test_numeric_artifact(self):
        raw, sha = serialized()
        model = parse_candidate(raw, sha)
        self.assertTrue(model.predict("A routine meeting"))
        self.assertIsNone(model.predict("تذكير بالموعد"))

    def test_digest_tamper(self):
        raw, sha = serialized()
        with self.assertRaises(ValueError):
            parse_candidate(raw + b" ", sha)

    def test_duplicate_json_key(self):
        raw, _ = serialized()
        raw = b'{"dimension":16384,' + raw[1:]
        with self.assertRaises(ValueError):
            parse_candidate(raw, hashlib.sha256(raw).hexdigest())

    def test_fixture_not_accepted_in_runtime(self):
        raw, sha = serialized(cohort="synthetic-fixture")
        with self.assertRaises(ValueError):
            parse_candidate(raw, sha)
        self.assertTrue(parse_candidate(raw, sha, allow_fixture=True).predict("hello world"))

    def test_bad_schema(self):
        for fields in ({"weights": [0]}, {"intercept": float("nan")},
                       {"intercept": True}, {"intercept": 1001}, {"dimension": True},
                       {"schema": "unknown"}, {"source_sha256": "x"}):
            with self.subTest(fields=fields):
                raw, sha = serialized(**fields)
                with self.assertRaises((ValueError, TypeError)):
                    parse_candidate(raw, sha)

    def test_regular_file_and_size(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "candidate.json"
            raw, sha = serialized()
            target.write_bytes(raw)
            self.assertTrue(load_candidate(target, sha).predict("hello world"))
            target.write_bytes(b" " * (MAX_ARTIFACT + 1))
            with self.assertRaises(ValueError):
                load_candidate(target, sha)
            with self.assertRaises((OSError, ValueError)):
                load_candidate(tmp, sha)

    def test_outcomes_are_bounded_and_not_decisions(self):
        yes = Candidate((0.0,) * DIM, 1.0, "x")
        no = Candidate((0.0,) * DIM, -1.0, "x")
        self.assertEqual(observe(yes, "hello world", "LOW"), "ml_only")
        self.assertEqual(observe(no, "hello world", "MEDIUM"), "rules_only")
        self.assertEqual(observe(yes, "hello world", "CRITICAL"), "agree_flag")
        self.assertEqual(observe(no, "hello world", "LOW"), "agree_clear")
        self.assertEqual(observe(yes, "رسالة", "LOW"), "unsupported")
        self.assertEqual(observe(yes, "hello world", None), "unavailable")
        failed = Mock()
        failed.predict.side_effect = RuntimeError("private content")
        self.assertEqual(observe(failed, "hello world", "LOW"), "unavailable")

    def test_default_off_and_failure(self):
        app = Mock(config={"ML_SHADOW_ENABLED": False}, extensions={})
        init_shadow(app)
        self.assertNotIn("ml_shadow", app.extensions)
        app.config = {"ML_SHADOW_ENABLED": True, "ML_SHADOW_MODEL_PATH": "",
                      "ML_SHADOW_MODEL_SHA256": ""}
        init_shadow(app)
        self.assertIsNone(app.extensions["ml_shadow"])
        app.logger.warning.assert_called_once_with("ml_shadow_artifact_unavailable")

    def test_valid_artifact_loaded_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "candidate.json"
            raw, sha = serialized()
            path.write_bytes(raw)
            app = Mock(config={"ML_SHADOW_ENABLED": True, "ML_SHADOW_MODEL_PATH": str(path),
                               "ML_SHADOW_MODEL_SHA256": sha}, extensions={})
            init_shadow(app)
            path.unlink()
            self.assertTrue(app.extensions["ml_shadow"].predict("hello world"))


if __name__ == "__main__":
    unittest.main()
