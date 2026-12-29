"""API contract tests: candidate is observational even when it disagrees."""
from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app import create_app
from app.ml_shadow import DIM, SCHEMA, SOURCE
from config import TestingConfig


@patch.dict("os.environ", {"ANTHROPIC_API_KEY": ""})
class TestMLShadowAPI(unittest.TestCase):
    def test_off_by_default(self):
        app = create_app(TestingConfig)
        self.assertNotIn("ml_shadow", app.extensions)

    def test_valid_candidate_never_changes_api_decision(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "model.json"
            raw = json.dumps({"schema": SCHEMA, "dimension": DIM, "cohort": SOURCE,
                              "source_sha256": hashlib.sha256(b"test-source").hexdigest(),
                              "weights": [0.0] * DIM, "intercept": 1.0}).encode()
            path.write_bytes(raw)

            class Enabled(TestingConfig):
                ML_SHADOW_ENABLED = True
                ML_SHADOW_MODEL_PATH = str(path)
                ML_SHADOW_MODEL_SHA256 = hashlib.sha256(raw).hexdigest()

            off = create_app(TestingConfig)
            on = create_app(Enabled)
            self.assertIsNotNone(on.extensions["ml_shadow"])
            message = "The meeting starts tomorrow in the office."
            original = off.test_client().post("/api/analyze", json={"message": message})
            with patch("app.observability.record_ml_shadow") as metric:
                current = on.test_client().post("/api/analyze", json={"message": message})
            self.assertEqual(original.status_code, 200)
            self.assertEqual(current.status_code, 200)
            a, b = original.get_json(), current.get_json()
            for key in ("overall_score", "overall_level", "intelligence", "recommendations"):
                self.assertEqual(a[key], b[key])
            self.assertFalse(any("shadow" in key or key == "model" for key in b))
            metric.assert_called_once()
            self.assertEqual(metric.call_args.args[0], "ml_only")
            # Do not expose candidate outcomes in persisted analysis history.
            history = on.test_client().get("/api/history?limit=5")
            self.assertEqual(history.status_code, 200)
            self.assertNotIn("ml_only", history.get_data(as_text=True))

    def test_model_and_telemetry_failure_fall_back(self):
        class Invalid(TestingConfig):
            ML_SHADOW_ENABLED = True
            ML_SHADOW_MODEL_PATH = ""
            ML_SHADOW_MODEL_SHA256 = ""

        app = create_app(Invalid)
        self.assertIsNone(app.extensions["ml_shadow"])
        with patch("app.observability.record_ml_shadow", side_effect=RuntimeError("failure")):
            result = app.test_client().post("/api/analyze", json={"message": "A routine status report."})
        self.assertEqual(result.status_code, 200)
        self.assertIn("overall_level", result.get_json())
