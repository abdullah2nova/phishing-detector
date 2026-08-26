"""End-to-end tests for the API routes using Flask's test client.

Run with: python -m unittest discover -s tests
"""

from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app import create_app


@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestRoutes(unittest.TestCase):
    def setUp(self) -> None:
        app = create_app()
        app.testing = True
        self.client = app.test_client()

    def test_index_returns_200(self) -> None:
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)

    def test_analyze_requires_message_field(self) -> None:
        response = self.client.post("/api/analyze", json={})
        self.assertEqual(response.status_code, 400)
        self.assertIn("error", response.get_json())

    def test_analyze_returns_json_verdict(self) -> None:
        message = "URGENT: verify your password immediately or your bank account will be locked."
        response = self.client.post("/api/analyze", json={"message": message})
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn("overall_level", data)
        self.assertGreaterEqual(data["overall_score"], 50)

    def test_url_check_requires_url_field(self) -> None:
        response = self.client.post("/api/url-check", json={})
        self.assertEqual(response.status_code, 400)

    def test_url_check_returns_json_finding(self) -> None:
        response = self.client.post("/api/url-check", json={"url": "http://192.168.1.10/login"})
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertIn("hostname", data)
        self.assertIn("score", data)

    def test_history_reflects_prior_analysis(self) -> None:
        self.client.post("/api/analyze", json={"message": "This is a routine status update."})
        response = self.client.get("/api/history?limit=5")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        self.assertGreaterEqual(data["count"], 1)

    def test_stats_returns_totals(self) -> None:
        response = self.client.get("/api/stats")
        self.assertEqual(response.status_code, 200)
        self.assertIn("total_analyzed", response.get_json())

    def test_unknown_route_returns_json_404(self) -> None:
        response = self.client.get("/nope")
        self.assertEqual(response.status_code, 404)
        self.assertIn("error", response.get_json())


if __name__ == "__main__":
    unittest.main()
