"""Tests for unified analysis history (messages + URL scans), filtering, and stats.

These cover the contracts the web dashboard depends on. The AI layer is
disabled so results are deterministic.
"""

from __future__ import annotations

import os
import unittest
from datetime import date
from unittest.mock import patch

from app import create_app
from app.models.analysis_result import UrlScanResult
from app.services.history_service import EVERYONE, InMemoryHistoryStore
from app.services.threat_classifier import classify_message
from app.services.url_intelligence import UrlAnalysisEngine
from config import TestingConfig

PHISHING_MESSAGE = "URGENT: verify your password immediately or your bank account will be locked."
BENIGN_MESSAGE = "Hi team, the meeting moved to 3pm tomorrow."


class PrivateHistoryConfig(TestingConfig):
    STORE_ANALYSIS_HISTORY = False
    ENABLE_HISTORY_ENDPOINTS = True


@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestUnifiedHistoryApi(unittest.TestCase):
    def setUp(self) -> None:
        self.client = create_app(TestingConfig).test_client()

    def _seed(self) -> None:
        self.client.post("/api/analyze", json={"message": PHISHING_MESSAGE})
        self.client.post("/api/analyze", json={"message": BENIGN_MESSAGE})
        self.client.post("/api/url-check", json={"url": "http://paypal-secure-login.tk/verify"})
        self.client.post("/api/url-check", json={"url": "https://example.com"})

    def test_url_check_response_is_identified_and_backward_compatible(self) -> None:
        data = self.client.post("/api/url-check", json={"url": "https://example.com"}).get_json()
        self.assertEqual(data["type"], "url")
        self.assertRegex(data["id"], r"^[a-f0-9]{32}$")
        self.assertIn("created_at", data)
        for legacy_key in ("url", "hostname", "score", "level", "reasons", "signals", "classification"):
            self.assertIn(legacy_key, data)

    def test_analyze_response_declares_message_type(self) -> None:
        data = self.client.post("/api/analyze", json={"message": BENIGN_MESSAGE}).get_json()
        self.assertEqual(data["type"], "message")

    def test_url_scans_are_recorded_in_history(self) -> None:
        scan = self.client.post("/api/url-check", json={"url": "https://example.com"}).get_json()
        history = self.client.get("/api/history").get_json()
        self.assertEqual(history["count"], 1)
        self.assertEqual(history["results"][0]["id"], scan["id"])
        self.assertEqual(history["results"][0]["type"], "url")

    def test_history_is_newest_first_and_reports_totals(self) -> None:
        self._seed()
        data = self.client.get("/api/history?limit=2").get_json()
        self.assertEqual(data["count"], 2)
        self.assertEqual(data["total"], 4)
        self.assertEqual(data["results"][0]["url"], "https://example.com")

    def test_history_offset_paginates(self) -> None:
        self._seed()
        first = self.client.get("/api/history?limit=2&offset=0").get_json()["results"]
        second = self.client.get("/api/history?limit=2&offset=2").get_json()["results"]
        ids = {item["id"] for item in first} | {item["id"] for item in second}
        self.assertEqual(len(ids), 4)

    def test_history_filters_by_type(self) -> None:
        self._seed()
        urls = self.client.get("/api/history?type=url").get_json()
        messages = self.client.get("/api/history?type=message").get_json()
        self.assertEqual({item["type"] for item in urls["results"]}, {"url"})
        self.assertEqual({item["type"] for item in messages["results"]}, {"message"})
        self.assertEqual(urls["total"] + messages["total"], 4)

    def test_history_filters_by_level_list(self) -> None:
        self._seed()
        data = self.client.get("/api/history?level=high,medium").get_json()
        self.assertGreaterEqual(data["total"], 1)
        for item in data["results"]:
            level = item.get("overall_level") or item.get("level")
            self.assertIn(level, {"HIGH", "MEDIUM"})

    def test_history_search_is_literal_and_case_insensitive(self) -> None:
        self._seed()
        self.assertEqual(self.client.get("/api/history?q=PAYPAL").get_json()["total"], 1)
        self.assertEqual(self.client.get("/api/history?q=meeting").get_json()["total"], 1)
        # Regex metacharacters are treated as plain text, not patterns.
        self.assertEqual(self.client.get("/api/history?q=.*").get_json()["total"], 0)

    def test_history_rejects_invalid_filters(self) -> None:
        for query in ("type=email", "level=CRITICAL", "level=HIGH,bogus", f"q={'a' * 201}"):
            response = self.client.get(f"/api/history?{query}")
            self.assertEqual(response.status_code, 400, query)
            self.assertEqual(response.get_json()["error"]["code"], "INVALID_INPUT")

    def test_stats_preserves_original_keys(self) -> None:
        self._seed()
        data = self.client.get("/api/stats").get_json()
        self.assertEqual(data["total_analyzed"], 4)
        self.assertEqual(sum(data["by_level"].values()), 4)
        self.assertIsInstance(data["average_score"], float)

    def test_stats_breaks_down_by_type(self) -> None:
        self._seed()
        by_type = self.client.get("/api/stats").get_json()["by_type"]
        self.assertEqual(by_type["message"]["total"], 2)
        self.assertEqual(by_type["url"]["total"], 2)
        self.assertEqual(set(by_type["url"]["by_level"]), {"LOW", "MEDIUM", "HIGH"})

    def test_stats_reports_indicators_from_stored_records(self) -> None:
        self._seed()
        data = self.client.get("/api/stats").get_json()
        categories = {item["category"] for item in data["message_patterns"]}
        self.assertIn("Credential requests", categories)
        signal_types = {item["type"] for item in data["url_signals"]}
        self.assertIn("brand_impersonation", signal_types)
        # Zero-weight informational signals are not counted as indicators.
        self.assertNotIn("transport_scheme", signal_types)
        self.assertEqual(sum(data["url_classifications"].values()), data["urls_analyzed"])

    def test_stats_declares_non_persistent_storage(self) -> None:
        storage = self.client.get("/api/stats").get_json()["storage"]
        self.assertEqual(storage, {"backend": "memory", "persistent": False, "max_items": 1000})

    def test_stats_timeline_window_is_bounded(self) -> None:
        self._seed()
        default = self.client.get("/api/stats").get_json()["timeline"]
        self.assertEqual(default["days"], 14)
        self.assertEqual(len(default["series"]), 14)
        self.assertEqual(default["series"][-1]["total"], 4)
        self.assertEqual(self.client.get("/api/stats?days=1000").get_json()["timeline"]["days"], 90)
        self.assertEqual(self.client.get("/api/stats?days=0").get_json()["timeline"]["days"], 1)
        self.assertEqual(self.client.get("/api/stats?days=abc").get_json()["timeline"]["days"], 14)

    def test_empty_history_stats_are_zero_not_missing(self) -> None:
        data = self.client.get("/api/stats").get_json()
        self.assertEqual(data["total_analyzed"], 0)
        self.assertEqual(data["average_score"], 0.0)
        self.assertEqual(data["message_patterns"], [])
        self.assertEqual(data["url_signals"], [])
        self.assertTrue(all(day["total"] == 0 for day in data["timeline"]["series"]))


@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestHistoryPrivacy(unittest.TestCase):
    def test_url_scans_are_not_stored_when_history_storage_disabled(self) -> None:
        client = create_app(PrivateHistoryConfig).test_client()
        self.assertEqual(client.post("/api/url-check", json={"url": "https://example.com"}).status_code, 200)
        self.assertEqual(client.get("/api/history").get_json()["total"], 0)


@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestHistoryStoreUnit(unittest.TestCase):
    def test_timeline_buckets_by_utc_day_and_ignores_out_of_window_records(self) -> None:
        store = InMemoryHistoryStore()
        engine = UrlAnalysisEngine()
        for created_at in (
            "2026-01-10T23:30:00-05:00",  # 2026-01-11 in UTC
            "2026-01-11T08:00:00+00:00",
            "2025-12-01T08:00:00+00:00",  # outside the window
        ):
            store.add(UrlScanResult(id=created_at, created_at=created_at, finding=engine.analyze("example.com")),
                      owner_id=None)

        timeline = store.stats(days=3, today=date(2026, 1, 11), owner=EVERYONE)["timeline"]
        self.assertEqual([day["date"] for day in timeline["series"]], ["2026-01-09", "2026-01-10", "2026-01-11"])
        self.assertEqual([day["total"] for day in timeline["series"]], [0, 0, 2])
        self.assertEqual(timeline["series"][-1]["by_type"], {"message": 0, "url": 2})

    def test_store_eviction_applies_across_record_types(self) -> None:
        store = InMemoryHistoryStore(max_items=2)
        store.add(classify_message(BENIGN_MESSAGE), owner_id=None)
        store.add(UrlScanResult(id="a", created_at="2026-01-01T00:00:00+00:00",
                                finding=UrlAnalysisEngine().analyze("example.com")), owner_id=None)
        store.add(classify_message(PHISHING_MESSAGE), owner_id=None)
        items, total = store.query(owner=EVERYONE)
        self.assertEqual(total, 2)
        self.assertEqual([item.record_type for item in items], ["message", "url"])


if __name__ == "__main__":
    unittest.main()
