"""Security and backend integration tests for request-boundary hardening."""

from __future__ import annotations

import re
import unittest

from app import create_app
from config import TestingConfig


class SecurityTestConfig(TestingConfig):
    MAX_CONTENT_LENGTH = 1_024
    MAX_MESSAGE_LENGTH = 100
    MAX_URL_LENGTH = 100
    RATE_LIMIT = 2
    CORS_ORIGINS = ("https://console.example.test",)
    HSTS_ENABLED = True
    MAX_HISTORY_ITEMS = 1


class PrivateHistoryTestConfig(TestingConfig):
    STORE_ANALYSIS_HISTORY = False
    ENABLE_HISTORY_ENDPOINTS = False


class TestRequestHardening(unittest.TestCase):
    def setUp(self) -> None:
        app = create_app(SecurityTestConfig)
        self.client = app.test_client()

    def test_health_is_minimal_and_fast(self) -> None:
        response = self.client.get("/health")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"status": "ok"})

    def test_request_ids_and_security_headers_are_present(self) -> None:
        supplied_id = "client-request-123"
        response = self.client.get("/health", headers={"X-Request-ID": supplied_id})
        self.assertEqual(response.headers["X-Request-ID"], supplied_id)
        self.assertIn("X-Process-Time-Ms", response.headers)
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])
        self.assertIn("max-age=31536000", response.headers["Strict-Transport-Security"])

    def test_invalid_request_id_is_replaced(self) -> None:
        response = self.client.get("/health", headers={"X-Request-ID": "short"})
        self.assertNotEqual(response.headers["X-Request-ID"], "short")
        self.assertRegex(response.headers["X-Request-ID"], re.compile(r"^[a-f0-9]{32}$"))

    def test_cors_only_allows_configured_origin(self) -> None:
        allowed = self.client.get("/health", headers={"Origin": "https://console.example.test"})
        denied = self.client.get("/health", headers={"Origin": "https://untrusted.example.test"})
        self.assertEqual(allowed.headers.get("Access-Control-Allow-Origin"), "https://console.example.test")
        self.assertIsNone(denied.headers.get("Access-Control-Allow-Origin"))

    def test_malformed_json_is_rejected_with_structured_error(self) -> None:
        response = self.client.post("/api/analyze", data="{bad", content_type="application/json")
        self.assertEqual(response.status_code, 400)
        body = response.get_json()
        self.assertEqual(body["error"]["code"], "INVALID_INPUT")
        self.assertIn("request_id", body["meta"])

    def test_non_json_and_non_object_json_are_rejected(self) -> None:
        for kwargs in (
            {"data": "not json", "content_type": "text/plain"},
            {"json": ["not", "an", "object"]},
        ):
            response = self.client.post("/api/analyze", **kwargs)
            self.assertEqual(response.status_code, 400)
            self.assertEqual(response.get_json()["error"]["code"], "INVALID_INPUT")

    def test_message_length_and_body_size_are_limited(self) -> None:
        oversized_message = self.client.post("/api/analyze", json={"message": "a" * 101})
        self.assertEqual(oversized_message.status_code, 400)

        oversized_body = self.client.post(
            "/api/analyze",
            data="x" * 1_025,
            content_type="application/json",
        )
        self.assertEqual(oversized_body.status_code, 413)
        self.assertEqual(oversized_body.get_json()["error"]["code"], "REQUEST_TOO_LARGE")

        oversized_url = self.client.post(
            "/api/url-check",
            json={"url": f"https://example.com/{'a' * 90}"},
        )
        self.assertEqual(oversized_url.status_code, 400)

    def test_rate_limit_applies_to_analysis_only(self) -> None:
        for _ in range(2):
            response = self.client.post("/api/analyze", json={"message": "routine message"})
            self.assertEqual(response.status_code, 200)
        blocked = self.client.post("/api/analyze", json={"message": "routine message"})
        self.assertEqual(blocked.status_code, 429)
        self.assertEqual(blocked.get_json()["error"]["code"], "RATE_LIMITED")

    def test_url_validation_rejects_dangerous_schemes_and_malformed_urls(self) -> None:
        invalid_urls = (
            "javascript:alert(1)",
            "data:text/plain,hello",
            "file:///etc/passwd",
            "ftp://example.com/file",
            "gopher://example.com",
            "https://",
            "https://user:password@example.com",
            "https://example.com:99999",
            "https://example.com/has space",
        )
        for url in invalid_urls:
            response = self.client.post("/api/url-check", json={"url": url})
            self.assertEqual(response.status_code, 400, url)

    def test_url_validation_preserves_supported_bare_domain_behavior(self) -> None:
        response = self.client.post("/api/url-check", json={"url": "paypal-secure-login.tk"})
        self.assertEqual(response.status_code, 200)
        self.assertGreaterEqual(response.get_json()["score"], 35)

    def test_history_limit_uses_application_configuration(self) -> None:
        self.client.post("/api/analyze", json={"message": "first message"})
        self.client.post("/api/analyze", json={"message": "second message"})
        response = self.client.get("/api/history")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["count"], 1)


class TestProductionHistoryDefault(unittest.TestCase):
    def test_history_endpoints_can_be_disabled_without_affecting_analysis(self) -> None:
        app = create_app(PrivateHistoryTestConfig)
        client = app.test_client()
        self.assertEqual(client.post("/api/analyze", json={"message": "routine message"}).status_code, 200)
        self.assertEqual(client.get("/api/history").status_code, 404)
        self.assertEqual(client.get("/api/stats").status_code, 404)


if __name__ == "__main__":
    unittest.main()
