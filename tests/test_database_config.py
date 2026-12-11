"""Database configuration, mapping and outage behaviour.

These tests need no PostgreSQL server: they cover URL validation, backend
selection, safe connection settings, row mapping, and how the API behaves
when the database is unreachable (an unused local port).
"""

from __future__ import annotations

import io
import logging
import os
import secrets
import unittest
from unittest.mock import patch

from app import JsonLogFormatter, create_app
from app.db.engine import Database, _compact_statement
from app.db.history_repository import build_analysis_row, escape_like
from app.models.analysis_result import UrlScanResult, new_id, now_iso
from app.services.threat_classifier import classify_message
from app.services.url_intelligence import UrlAnalysisEngine
from config import (
    BaseConfig,
    ProductionConfig,
    TestingConfig,
    normalize_database_url,
    resolve_history_backend,
)

SECRET = "s3cr3t-Pa55word"
UNREACHABLE_URL = f"postgresql://phishguard_app:{SECRET}@127.0.0.1:1/phishguard_outage"
# Production refuses weak or placeholder signing keys; a real one is generated per run.
PRODUCTION_SECRET_KEY = secrets.token_urlsafe(48)


class TestDatabaseUrlValidation(unittest.TestCase):
    def test_postgres_urls_are_pinned_to_psycopg(self) -> None:
        for raw in (
            "postgresql://u:p@db:5432/app",
            "postgres://u:p@db:5432/app",
            "postgresql+psycopg://u:p@db:5432/app",
        ):
            self.assertEqual(normalize_database_url(raw), "postgresql+psycopg://u:p@db:5432/app")

    def test_blank_url_means_not_configured(self) -> None:
        self.assertIsNone(normalize_database_url(None))
        self.assertIsNone(normalize_database_url("   "))

    def test_non_postgres_urls_are_rejected_without_echoing_credentials(self) -> None:
        for raw in (
            "sqlite:///phishing_detector.db",
            f"mysql://root:{SECRET}@db/app",
            f"postgresql+asyncpg://root:{SECRET}@db/app",
            "not a url",
            "postgresql://",
        ):
            with self.assertRaises(RuntimeError) as ctx:
                normalize_database_url(raw)
            self.assertNotIn(SECRET, str(ctx.exception))
            self.assertIn("DATABASE_URL", str(ctx.exception))

    def test_backend_resolution(self) -> None:
        self.assertEqual(resolve_history_backend(None, None), "memory")
        self.assertEqual(resolve_history_backend(None, "postgresql+psycopg://x/y"), "database")
        self.assertEqual(resolve_history_backend("memory", "postgresql+psycopg://x/y"), "memory")
        self.assertEqual(resolve_history_backend("database", None), "database")


class TestConfigValidation(unittest.TestCase):
    def test_database_backend_requires_url(self) -> None:
        class Broken(BaseConfig):
            HISTORY_BACKEND = "database"
            DATABASE_URL = None

        with self.assertRaises(RuntimeError):
            Broken.validate()

    def test_testing_profile_never_uses_a_configured_database(self) -> None:
        self.assertIsNone(TestingConfig.DATABASE_URL)
        self.assertEqual(TestingConfig.HISTORY_BACKEND, "memory")
        self.assertFalse(TestingConfig.DB_STARTUP_CHECK)

    def test_production_refuses_implicit_in_memory_history(self) -> None:
        class ImplicitMemory(ProductionConfig):
            SECRET_KEY = PRODUCTION_SECRET_KEY
            STORE_ANALYSIS_HISTORY = True
            HISTORY_BACKEND = None
            DATABASE_URL = None

        with self.assertRaises(RuntimeError) as ctx:
            ImplicitMemory.validate()
        self.assertIn("DATABASE_URL", str(ctx.exception))

    def test_production_accepts_database_or_explicit_memory_or_disabled_history(self) -> None:
        class WithDatabase(ProductionConfig):
            SECRET_KEY = PRODUCTION_SECRET_KEY
            STORE_ANALYSIS_HISTORY = True
            DATABASE_URL = "postgresql+psycopg://u:p@db/app"
            DB_IDENTITY_KEY = secrets.token_urlsafe(32)  # required with a database (migration 0004)

        class ExplicitMemory(ProductionConfig):
            SECRET_KEY = PRODUCTION_SECRET_KEY
            STORE_ANALYSIS_HISTORY = True
            HISTORY_BACKEND = "memory"
            DATABASE_URL = None

        class HistoryDisabled(ProductionConfig):
            SECRET_KEY = PRODUCTION_SECRET_KEY
            STORE_ANALYSIS_HISTORY = False
            ENABLE_HISTORY_ENDPOINTS = False
            HISTORY_BACKEND = None
            DATABASE_URL = None

        for config in (WithDatabase, ExplicitMemory, HistoryDisabled):
            config.validate()

        class DatabaseWithoutKey(WithDatabase):
            DB_IDENTITY_KEY = None

        with self.assertRaises(RuntimeError) as ctx:
            DatabaseWithoutKey.validate()
        self.assertIn("DB_IDENTITY_KEY", str(ctx.exception))

    def test_production_requires_tls_by_default(self) -> None:
        if "DB_SSLMODE" not in os.environ:
            self.assertEqual(ProductionConfig.DB_SSLMODE, "require")


class TestProductionTransportAndKeys(unittest.TestCase):
    """Key hygiene that production refuses to start without."""

    def _production(self, **overrides):
        attributes = {
            "SECRET_KEY": PRODUCTION_SECRET_KEY,
            "STORE_ANALYSIS_HISTORY": True,
            "DATABASE_URL": "postgresql+psycopg://u:p@db.internal:5432/app",
            "MIGRATION_DATABASE_URL": None,
            "DB_SSLMODE": "require",
            "DB_IDENTITY_KEY": secrets.token_urlsafe(32),
        }
        attributes.update(overrides)
        return type("Production", (ProductionConfig,), attributes)

    def test_secret_key_must_be_a_real_separate_key(self) -> None:
        identity_key = secrets.token_urlsafe(32)
        cases = {
            "example placeholder": "replace-with-a-random-secret-in-production",
            "placeholder, other case": "  ChangeMe  ",
            "too short": secrets.token_urlsafe(16),
            "long but not random": "x" * 64,
            "same as the identity key": identity_key,
        }
        for name, key in cases.items():
            with self.subTest(case=name), self.assertRaises(RuntimeError) as ctx:
                self._production(SECRET_KEY=key, DB_IDENTITY_KEY=identity_key).validate()
            self.assertIn("SECRET_KEY", str(ctx.exception))
            self.assertNotIn(key.strip(), str(ctx.exception).replace("replace-with-a-random-secret-in-production", ""))
        self._production(SECRET_KEY=secrets.token_hex(16)).validate()  # 32 hex characters is enough

    def test_production_sends_hsts_by_default(self) -> None:
        if "HSTS_ENABLED" not in os.environ:
            self.assertTrue(ProductionConfig.HSTS_ENABLED)
            self.assertFalse(BaseConfig.HSTS_ENABLED)

class TestConnectionSettings(unittest.TestCase):
    def _database(self, url: str, **kwargs) -> Database:
        database = Database(url, **kwargs)
        self.addCleanup(database.dispose)
        return database

    def test_timeouts_and_sslmode_are_applied(self) -> None:
        database = self._database(
            "postgresql+psycopg://u:p@db:5432/app",
            connect_timeout=3,
            statement_timeout_ms=2500,
            sslmode="require",
        )
        self.assertEqual(database.connect_args["connect_timeout"], 3)
        self.assertEqual(database.connect_args["options"], "-c statement_timeout=2500")
        self.assertEqual(database.connect_args["sslmode"], "require")

    def test_sslmode_in_url_is_never_overridden(self) -> None:
        database = self._database("postgresql+psycopg://u:p@db/app?sslmode=verify-full", sslmode="require")
        self.assertNotIn("sslmode", database.connect_args)

    def test_safe_target_omits_credentials(self) -> None:
        database = self._database(normalize_database_url(UNREACHABLE_URL))
        self.assertEqual(database.safe_target, "127.0.0.1:1/phishguard_outage")
        self.assertNotIn(SECRET, database.safe_target)
        self.assertNotIn("phishguard_app", database.safe_target)

    def test_logged_statements_are_compacted_and_bounded(self) -> None:
        self.assertEqual(_compact_statement("SELECT\n   1\n"), "SELECT 1")
        self.assertTrue(_compact_statement("x " * 1000).endswith("..."))
        self.assertLessEqual(len(_compact_statement("x " * 1000)), 503)


@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestRowMapping(unittest.TestCase):
    def test_message_maps_to_typed_columns_findings_and_indicators(self) -> None:
        record = classify_message(
            "URGENT: verify your password at http://paypal-secure-login.tk/verify immediately"
        )
        row = build_analysis_row(record, processing_time_ms=12)
        self.assertEqual(row.analysis_type, "message")
        self.assertEqual(row.input_text, record.message)
        self.assertEqual(row.score, record.overall_score)
        self.assertEqual(row.risk_level, record.overall_level)
        self.assertIsNone(row.classification)
        self.assertEqual(row.ai_status, "not_configured")
        self.assertEqual(row.processing_time_ms, 12)
        # The message is stored once (input_text), not duplicated in the JSON.
        for key in ("message", "id", "type", "created_at"):
            self.assertNotIn(key, row.result)
        self.assertEqual(len(row.url_findings), len(record.url_findings))
        categories = {indicator.category for indicator in row.indicators}
        self.assertIn("social_engineering", categories)
        self.assertIn("url_signal", categories)
        signal_codes = [i.code for i in row.indicators if i.category == "url_signal"]
        self.assertEqual(len(signal_codes), len(set(signal_codes)))

    def test_url_scan_maps_verdict_and_search_text(self) -> None:
        finding = UrlAnalysisEngine().analyze("http://paypal-secure-login.tk/verify")
        row = build_analysis_row(UrlScanResult(id=new_id(), created_at=now_iso(), finding=finding))
        self.assertEqual(row.analysis_type, "url")
        self.assertEqual(row.classification, finding.classification)
        self.assertEqual(row.confidence, finding.confidence)
        self.assertIsNone(row.ai_status)
        self.assertIn(finding.hostname, row.search_extra)
        self.assertEqual([f.position for f in row.url_findings], [0])

    def test_nul_characters_are_replaced_in_the_stored_copy_only(self) -> None:
        record = classify_message("hello\x00world")
        row = build_analysis_row(record)
        self.assertNotIn("\x00", row.input_text)
        self.assertIn("�", row.input_text)
        self.assertIn("\x00", record.message)

    def test_like_wildcards_are_escaped(self) -> None:
        self.assertEqual(escape_like("100%_a\\b"), "100\\%\\_a\\\\b")


class OutageConfig(TestingConfig):
    """PostgreSQL configured but unreachable (nothing listens on port 1)."""

    HISTORY_BACKEND = "database"
    DATABASE_URL = normalize_database_url(UNREACHABLE_URL)
    DB_CONNECT_TIMEOUT = 2
    DB_POOL_TIMEOUT = 2
    DB_STARTUP_CHECK = True


@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestDatabaseOutage(unittest.TestCase):
    """Analysis keeps working; history reports 503; nothing sensitive leaks."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.log_stream = io.StringIO()
        cls.handler = logging.StreamHandler(cls.log_stream)
        cls.handler.setFormatter(JsonLogFormatter())
        # Flask's app.logger is the shared "app" logger; capture startup too.
        cls.logger = logging.getLogger("app")
        cls.logger.addHandler(cls.handler)
        cls.app = create_app(OutageConfig)
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.logger.removeHandler(cls.handler)
        cls.app.extensions["database"].dispose()

    def _assert_no_leak(self, text: str) -> None:
        for fragment in (SECRET, "phishguard_app", "psycopg", "OperationalError", "SELECT", ":1/"):
            self.assertNotIn(fragment, text)

    def test_analysis_still_succeeds_when_history_cannot_be_saved(self) -> None:
        with self.assertLogs(self.app.logger, level="WARNING") as logs:
            response = self.client.post("/api/analyze", json={"message": "Hi team, lunch at noon."})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["type"], "message")
        self.assertTrue(any(record.getMessage() == "history_store_failed" for record in logs.records))
        self._assert_no_leak(response.get_data(as_text=True))

    def test_url_check_still_succeeds_when_history_cannot_be_saved(self) -> None:
        response = self.client.post("/api/url-check", json={"url": "https://example.com"})
        self.assertEqual(response.status_code, 200)

    def test_history_and_stats_return_a_generic_503(self) -> None:
        for path in ("/api/history", "/api/stats"):
            response = self.client.get(path)
            self.assertEqual(response.status_code, 503, path)
            body = response.get_json()
            self.assertEqual(body["error"]["code"], "STORAGE_UNAVAILABLE")
            self.assertIn("request_id", body["meta"])
            self._assert_no_leak(response.get_data(as_text=True))

    def test_liveness_is_independent_of_the_database(self) -> None:
        self.assertEqual(self.client.get("/health").get_json(), {"status": "ok"})
        self.assertEqual(self.client.get("/health/live").status_code, 200)

    def test_readiness_reports_the_outage(self) -> None:
        response = self.client.get("/health/ready")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json(), {"status": "not_ready", "checks": {"database": "unavailable"}})

    def test_logs_never_contain_credentials(self) -> None:
        self.client.post("/api/analyze", json={"message": "Hi team, lunch at noon."})
        self.client.get("/api/history")
        output = self.log_stream.getvalue()
        self.assertIn("database_unavailable", output)  # clear startup diagnosis
        self.assertIn("127.0.0.1:1/phishguard_outage", output)
        self.assertIn("history_store_failed", output)
        self.assertNotIn(SECRET, output)
        self.assertNotIn("phishguard_app", output)
        self.assertNotIn("lunch at noon", output)


class NonTestingConfig(TestingConfig):
    TESTING = False


@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestUnexpectedStorageFailure(unittest.TestCase):
    def test_a_store_bug_never_fails_the_analysis_outside_tests(self) -> None:
        app = create_app(NonTestingConfig)
        store = app.extensions["history_store"]
        with patch.object(store, "add", side_effect=ValueError("secret message text")):
            with self.assertLogs(app.logger, level="ERROR") as logs:
                response = app.test_client().post("/api/analyze", json={"message": "Hello there"})
        self.assertEqual(response.status_code, 200)
        record = next(r for r in logs.records if r.getMessage() == "history_store_failed")
        self.assertEqual(record.error_type, "ValueError")
        self.assertNotIn("secret message text", JsonLogFormatter().format(record))

    def test_a_store_bug_is_raised_in_the_test_suite(self) -> None:
        app = create_app(TestingConfig)
        with patch.object(app.extensions["history_store"], "add", side_effect=ValueError("bug")):
            response = app.test_client().post("/api/analyze", json={"message": "Hello there"})
        self.assertEqual(response.status_code, 500)


class TestReadinessWithoutDatabase(unittest.TestCase):
    def test_memory_backend_is_ready_without_external_dependencies(self) -> None:
        client = create_app(TestingConfig).test_client()
        response = client.get("/health/ready")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"status": "ready", "checks": {"database": "not_configured"}})


if __name__ == "__main__":
    unittest.main()
