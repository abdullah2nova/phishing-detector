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


class UnlimitedSecurityTestConfig(SecurityTestConfig):
    RATE_LIMIT = 0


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
        self.assertEqual(self.client.get("/health").status_code, 200)

    def test_url_checks_share_the_analysis_rate_limit(self) -> None:
        # Both endpoints run the analysis engine: switching between them must not double the budget.
        self.assertEqual(self.client.post("/api/url-check", json={"url": "https://example.com"}).status_code, 200)
        self.assertEqual(self.client.post("/api/analyze", json={"message": "routine message"}).status_code, 200)
        for blocked in (
            self.client.post("/api/url-check", json={"url": "https://example.com"}),
            self.client.post("/api/analyze", json={"message": "routine message"}),
        ):
            self.assertEqual(blocked.status_code, 429)
            self.assertEqual(blocked.get_json()["error"]["code"], "RATE_LIMITED")

    def test_url_validation_rejects_dangerous_schemes_and_malformed_urls(self) -> None:
        client = create_app(UnlimitedSecurityTestConfig).test_client()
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
            response = client.post("/api/url-check", json={"url": url})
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


class AiBudgetTestConfig(TestingConfig):
    AI_MAX_CALLS_PER_MINUTE = 2
    AI_MAX_CALLS_PER_DAY = 3
    AI_MAX_INPUT_CHARS = 50


class RecordingAnthropic:
    """Stands in for the anthropic module: records every call, never touches the network."""

    calls: list[dict] = []
    clients: list[dict] = []

    class Anthropic:
        def __init__(self, timeout: float | None = None, max_retries: int | None = None) -> None:
            RecordingAnthropic.clients.append({"timeout": timeout, "max_retries": max_retries})
            self.messages = self

        def create(self, **kwargs):
            RecordingAnthropic.calls.append(kwargs)

            class Block:
                type = "text"
                text = '{"score": 10, "confidence": "low", "summary": "ok", "red_flags": []}'

            class Response:
                content = [Block()]

            return Response()


class TestAiCostControls(unittest.TestCase):
    """The AI provider is billed per call on one shared account: per-client limits alone don't cap the bill."""

    def setUp(self) -> None:
        from unittest.mock import patch

        from app.services import threat_classifier

        RecordingAnthropic.calls = []
        RecordingAnthropic.clients = []
        patches = (
            patch.dict("os.environ", {"ANTHROPIC_API_KEY": "test-key-not-real"}),
            patch.object(threat_classifier, "anthropic", RecordingAnthropic),
        )
        for active in patches:
            active.start()
            self.addCleanup(active.stop)
        self.client = create_app(AiBudgetTestConfig).test_client()

    def _ai(self, message: str = "routine message") -> dict:
        response = self.client.post("/api/analyze", json={"message": message})
        self.assertEqual(response.status_code, 200)
        return response.get_json()["ai"]

    def test_the_per_minute_budget_covers_all_clients_and_analysis_still_completes(self) -> None:
        self.assertIsNone(self._ai()["error"])
        self.assertIsNone(self._ai()["error"])
        # Third call this minute, from any client: skipped, but the analysis itself succeeds.
        response = self.client.post("/api/analyze", json={"message": "routine message"},
                                    environ_base={"REMOTE_ADDR": "198.51.100.7"})
        self.assertEqual(response.status_code, 200)
        self.assertIn("usage limit", response.get_json()["ai"]["error"])
        self.assertIn("overall_score", response.get_json())
        self.assertEqual(len(RecordingAnthropic.calls), 2)

    def test_the_daily_budget_is_enforced_too(self) -> None:
        limiter = self.client.application.extensions["rate_limiter"]
        for _ in range(3):  # the day's allowance, spent earlier
            limiter.allow("ai:all-clients:day", 3, window_seconds=86_400)
        self.assertIn("usage limit", self._ai()["error"])
        self.assertEqual(RecordingAnthropic.calls, [])

    def test_only_the_first_characters_are_sent(self) -> None:
        self._ai("x" * 5_000)
        sent = RecordingAnthropic.calls[0]["messages"][0]["content"]
        self.assertNotIn("x" * 51, sent)
        self.assertIn("x" * 50, sent)

    def test_the_sdk_never_retries_so_one_budget_unit_is_one_billed_call(self) -> None:
        self._ai()
        self.assertEqual(RecordingAnthropic.clients, [{"timeout": 10.0, "max_retries": 0}])

    def test_provider_failures_are_categorised_and_spend_exactly_one_unit_each(self) -> None:
        from unittest.mock import patch

        from app.services import threat_classifier

        outcomes: list[str] = []
        threat_classifier.set_ai_event_sink(lambda outcome, *_: outcomes.append(outcome))
        self.addCleanup(threat_classifier.set_ai_event_sink, None)
        attempts: list[str] = []

        def failing(name: str):
            error = type(name, (Exception,), {})

            class Failing(RecordingAnthropic.Anthropic):
                def create(self, **kwargs):
                    attempts.append(name)
                    raise error("provider detail that must not leak")

            return type("Module", (), {"Anthropic": Failing})

        with self.assertLogs(self.client.application.logger, level="WARNING") as logs:
            for name in ("APITimeoutError", "RateLimitError"):
                with patch.object(threat_classifier, "anthropic", failing(name)):
                    ai = self._ai()
                self.assertEqual(ai["error"], "AI analysis is temporarily unavailable.")
            # The per-minute budget (2) is now spent by the two failed calls: no third call.
            self.assertIn("usage limit", self._ai()["error"])
        self.assertEqual(attempts, ["APITimeoutError", "RateLimitError"])
        self.assertEqual(outcomes, ["timeout", "rate_limited"])
        logged = [(r.getMessage(), getattr(r, "reason", None)) for r in logs.records]
        self.assertIn(("ai_call_failed", "timeout"), logged)
        self.assertIn(("ai_call_failed", "rate_limited"), logged)
        self.assertNotIn("provider detail", " ".join(r.getMessage() for r in logs.records))

    def test_error_categories(self) -> None:
        from app.services.threat_classifier import ai_error_category

        def instance(*names: str) -> Exception:
            cls = Exception
            for name in names:
                cls = type(name, (cls,), {})
            return cls()

        self.assertEqual(ai_error_category(instance("APIError", "APIConnectionError", "APITimeoutError")), "timeout")
        self.assertEqual(ai_error_category(instance("APIError", "APIConnectionError")), "connection")
        self.assertEqual(ai_error_category(instance("APIStatusError", "RateLimitError")), "rate_limited")
        self.assertEqual(ai_error_category(instance("APIStatusError", "AuthenticationError")), "auth")
        self.assertEqual(ai_error_category(instance("APIStatusError", "InternalServerError")), "provider_error")
        self.assertEqual(ai_error_category(instance("APIStatusError")), "provider_error")
        self.assertEqual(ai_error_category(ValueError()), "unexpected")

    def test_the_real_sdk_exception_names_match(self) -> None:
        import anthropic

        for name in ("APITimeoutError", "RateLimitError", "APIConnectionError", "AuthenticationError",
                     "PermissionDeniedError", "InternalServerError", "APIStatusError"):
            with self.subTest(name=name):
                self.assertTrue(isinstance(getattr(anthropic, name), type))
        self.assertTrue(issubclass(anthropic.APITimeoutError, anthropic.APIConnectionError))

    def test_no_budget_is_spent_when_ai_is_not_configured(self) -> None:
        from unittest.mock import patch

        with patch.dict("os.environ", {"ANTHROPIC_API_KEY": ""}):
            for _ in range(5):
                self.assertIsNone(self.client.post("/api/analyze", json={"message": "m"}).get_json()["ai"])
        self.assertIsNone(self._ai()["error"])  # the budget is still whole


class TestAnalysisNeverTouchesTheNetwork(unittest.TestCase):
    """SSRF, DNS rebinding and redirect tricks need the server to fetch something.

    The analysis engine never resolves or fetches a submitted URL; this pins
    that down. Any DNS lookup or socket made while analyzing fails the test.
    """

    def test_url_check_and_message_analysis_make_no_network_calls(self) -> None:
        import os
        import socket
        from unittest.mock import patch

        def refuse(*args, **kwargs):
            raise AssertionError("the analysis engine attempted network access")

        targets = (
            "http://169.254.169.254/latest/meta-data/",  # cloud metadata
            "http://127.0.0.1:5432/",
            "http://[::1]/admin",
            "http://localhost/",
            "http://10.0.0.1/internal",
            "https://xn--pypal-4ve.com/login",
            "http://2130706433/",  # 127.0.0.1 as an integer
        )
        client = create_app(UnlimitedSecurityTestConfig).test_client()
        with patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""}), \
                patch.object(socket, "getaddrinfo", refuse), \
                patch.object(socket, "gethostbyname", refuse), \
                patch.object(socket, "create_connection", refuse), \
                patch.object(socket.socket, "connect", refuse):
            for target in targets:
                with self.subTest(target=target):
                    response = client.post("/api/url-check", json={"url": target})
                    self.assertIn(response.status_code, (200, 400))
                    message = client.post("/api/analyze", json={"message": f"Please log in at {target} now"})
                    self.assertEqual(message.status_code, 200)


class TestProductionHistoryDefault(unittest.TestCase):
    def test_history_endpoints_can_be_disabled_without_affecting_analysis(self) -> None:
        app = create_app(PrivateHistoryTestConfig)
        client = app.test_client()
        self.assertEqual(client.post("/api/analyze", json={"message": "routine message"}).status_code, 200)
        self.assertEqual(client.get("/api/history").status_code, 404)
        self.assertEqual(client.get("/api/stats").status_code, 404)


if __name__ == "__main__":
    unittest.main()
