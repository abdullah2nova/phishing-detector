"""Database configuration, mapping and outage behaviour.

These tests need no PostgreSQL server: they cover URL validation, backend
selection, safe connection settings, row mapping, and how the API behaves
when the database is unreachable (an unused local port).
"""

from __future__ import annotations

import contextlib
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
    """Encryption in transit and key hygiene that production refuses to start without."""

    def _production(self, **overrides):
        attributes = {
            "SECRET_KEY": PRODUCTION_SECRET_KEY,
            "STORE_ANALYSIS_HISTORY": True,
            "DATABASE_URL": "postgresql+psycopg://u:p@db.internal:5432/app",
            "MIGRATION_DATABASE_URL": None,
            "DB_SSLMODE": "require",
            "DB_TLS_TERMINATED_LOCALLY": False,
            "DB_IDENTITY_KEY": secrets.token_urlsafe(32),
        }
        attributes.update(overrides)
        return type("Production", (ProductionConfig,), attributes)

    def test_encrypted_modes_are_accepted(self) -> None:
        for mode in ("require", "verify-ca", "verify-full"):
            with self.subTest(mode=mode):
                self._production(DB_SSLMODE=mode).validate()
        self._production(DB_SSLMODE=None,
                         DATABASE_URL="postgresql+psycopg://u:p@db.internal/app?sslmode=verify-full").validate()

    def test_modes_that_allow_clear_text_are_refused(self) -> None:
        remote = "postgresql+psycopg://u:p@db.internal:5432/app"
        cases = {
            "DB_SSLMODE=disable": {"DB_SSLMODE": "disable"},
            "DB_SSLMODE=allow": {"DB_SSLMODE": "allow"},
            "DB_SSLMODE=prefer": {"DB_SSLMODE": "prefer"},
            "libpq default": {"DB_SSLMODE": None},
            # The URL's own sslmode wins over DB_SSLMODE, in the engine and here alike.
            "URL weakens DB_SSLMODE": {"DATABASE_URL": remote + "?sslmode=disable"},
            "repeated parameter, last wins": {"DATABASE_URL": remote + "?sslmode=require&sslmode=prefer"},
            # The owner URL (migrations, operator commands) carries the strongest credentials.
            "owner URL": {"MIGRATION_DATABASE_URL": remote + "?sslmode=prefer"},
        }
        for name, overrides in cases.items():
            with self.subTest(case=name), self.assertRaises(RuntimeError) as ctx:
                self._production(**overrides).validate()
            self.assertNotIn("u:p@", str(ctx.exception))  # never echo credentials

    def test_a_local_tls_proxy_is_an_explicit_loopback_only_exception(self) -> None:
        for url in ("postgresql+psycopg://u:p@127.0.0.1:5432/app?sslmode=disable",
                    "postgresql+psycopg://u:p@localhost/app?sslmode=disable",
                    "postgresql+psycopg://u:p@[::1]:6432/app?sslmode=disable",
                    "postgresql+psycopg://u:p@/app?host=/var/run/postgresql&sslmode=disable"):
            with self.subTest(url=url):
                self._production(DATABASE_URL=url, DB_TLS_TERMINATED_LOCALLY=True).validate()
                with self.assertRaises(RuntimeError):
                    self._production(DATABASE_URL=url).validate()  # not without the declaration
        with self.assertRaises(RuntimeError) as ctx:
            self._production(DATABASE_URL="postgresql+psycopg://u:p@db.internal/app?sslmode=disable",
                             DB_TLS_TERMINATED_LOCALLY=True).validate()
        self.assertIn("loopback", str(ctx.exception))

    @staticmethod
    @contextlib.contextmanager
    def _libpq_env(env: dict[str, str]):
        """Exactly these libpq host variables, whatever the machine running the tests has set."""
        with patch.dict(os.environ, env):
            for key in ("PGHOST", "PGHOSTADDR"):
                if key not in env:
                    os.environ.pop(key, None)
            yield

    def test_the_local_proxy_exception_checks_where_libpq_really_connects(self) -> None:
        # libpq dials hostaddr (URL, else PGHOSTADDR) and uses host only for naming; with
        # no host in the URL it falls back to PGHOST. A "localhost" URL is not enough.
        remote_cases = {
            "hostaddr in the URL": ("postgresql+psycopg://u:p@localhost/app?hostaddr=203.0.113.5&sslmode=disable", {}),
            "one remote hostaddr in a list": (
                "postgresql+psycopg://u:p@localhost,localhost/app?hostaddr=127.0.0.1,203.0.113.5&sslmode=disable", {}),
            "PGHOSTADDR": ("postgresql+psycopg://u:p@localhost/app?sslmode=disable", {"PGHOSTADDR": "203.0.113.5"}),
            "PGHOST without a URL host": ("postgresql+psycopg://u:p@/app?sslmode=disable", {"PGHOST": "db.internal"}),
        }
        for name, (url, env) in remote_cases.items():
            with self.subTest(case=name), self._libpq_env(env), self.assertRaises(RuntimeError) as ctx:
                self._production(DATABASE_URL=url, DB_TLS_TERMINATED_LOCALLY=True).validate()
            self.assertNotIn("u:p@", str(ctx.exception))
        local_cases = {
            "loopback hostaddr": ("postgresql+psycopg://u:p@localhost/app?hostaddr=127.0.0.1&sslmode=disable", {}),
            "URL host wins over PGHOST": ("postgresql+psycopg://u:p@127.0.0.1/app?sslmode=disable",
                                          {"PGHOST": "db.internal"}),
            "loopback PGHOSTADDR": ("postgresql+psycopg://u:p@localhost/app?sslmode=disable", {"PGHOSTADDR": "::1"}),
        }
        for name, (url, env) in local_cases.items():
            with self.subTest(case=name), self._libpq_env(env):
                self._production(DATABASE_URL=url, DB_TLS_TERMINATED_LOCALLY=True).validate()

    def test_transport_classification(self) -> None:
        from config import database_transport, effective_sslmode

        url = "postgresql+psycopg://u:p@db.internal/app"
        self.assertEqual(effective_sslmode(url, None), "prefer")
        self.assertEqual(effective_sslmode(url + "?sslmode=verify-full", "disable"), "verify-full")
        self.assertEqual(database_transport(url, "verify-full"), "verified")
        self.assertEqual(database_transport(url, "require"), "encrypted_unverified")
        self.assertEqual(database_transport(url, "verify-ca"), "encrypted_unverified")
        self.assertEqual(database_transport(url, "prefer"), "plaintext_possible")
        self.assertEqual(database_transport(url, "disable", terminated_locally=True), "plaintext_possible")
        self.assertEqual(database_transport("postgresql+psycopg://u:p@127.0.0.1/app", "disable",
                                            terminated_locally=True), "local_proxy")
        with self.assertRaises(RuntimeError):
            effective_sslmode(url + "?sslmode=bogus", None)

    def test_origin_allow_lists_take_bare_origins_only(self) -> None:
        from config import _get_origins

        with patch.dict(os.environ, {"CORS_ORIGINS": " HTTPS://Console.Example.com/ , http://localhost:5173"}):
            self.assertEqual(_get_origins(), ("https://console.example.com", "http://localhost:5173"))
        for bad in ("*", "https://console.example.com/app", "console.example.com", "ftp://x.example",
                    "https://user:pw@x.example", "https://x.example?a=1", "https://x.example:99999", "https://"):
            with self.subTest(value=bad), patch.dict(os.environ, {"CORS_ORIGINS": bad}), \
                    self.assertRaises(RuntimeError) as ctx:
                _get_origins()
            self.assertNotIn("pw", str(ctx.exception))

    def test_production_origins_must_use_https(self) -> None:
        for setting in ("CORS_ORIGINS", "CSRF_TRUSTED_ORIGINS"):
            with self.subTest(setting=setting), self.assertRaises(RuntimeError) as ctx:
                self._production(**{setting: ("https://ok.example", "http://console.example")}).validate()
            self.assertIn(setting, str(ctx.exception))
        self._production(CORS_ORIGINS=("https://console.example",),
                         CSRF_TRUSTED_ORIGINS=("https://console.example",)).validate()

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

    def test_migrations_receive_the_configured_sslmode(self) -> None:
        from app.db.schema import alembic_config

        config = alembic_config("postgresql+psycopg://u:p@db/app", sslmode="verify-full")
        self.assertEqual(config.attributes["sslmode"], "verify-full")
        self.assertNotIn("sslmode", alembic_config("postgresql+psycopg://u:p@db/app").attributes)

        captured = {}
        app = create_app(type("Cli", (TestingConfig,), {
            "MIGRATION_DATABASE_URL": "postgresql+psycopg://u:p@db/app", "DB_SSLMODE": "verify-full"}))
        with patch("alembic.command.upgrade", lambda config, revision, sql=False: captured.update(config.attributes)):
            result = app.test_cli_runner().invoke(args=["db", "upgrade"])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(captured.get("sslmode"), "verify-full")

    def test_migration_sslmode_follows_the_production_rule(self) -> None:
        from config import migration_sslmode

        remote = "postgresql+psycopg://u:p@db.internal/app"
        # Outside production: DB_SSLMODE passes through, unset leaves libpq's default.
        self.assertIsNone(migration_sslmode(remote, None, environment="development"))
        self.assertEqual(migration_sslmode(remote, " Verify-Full ", environment="development"), "verify-full")
        with self.assertRaises(RuntimeError):
            migration_sslmode(remote, "bogus", environment="development")
        # Production: unset means "require", like ProductionConfig.DB_SSLMODE.
        self.assertEqual(migration_sslmode(remote, None, environment="production"), "require")
        self.assertEqual(migration_sslmode(remote, "", environment=" Production "), "require")
        # env.py passes this only when the URL has no sslmode of its own, so verify-full is kept.
        self.assertEqual(migration_sslmode(remote + "?sslmode=verify-full", None, environment="production"), "require")
        with self._libpq_env({}):
            self.assertEqual(migration_sslmode("postgresql+psycopg://u:p@127.0.0.1/app", "disable",
                                               environment="production", terminated_locally=True), "disable")
            refused = {
                "DB_SSLMODE=prefer": (remote, "prefer", False),
                "URL weakens it": (remote + "?sslmode=disable", "verify-full", False),
                "local-proxy flag with a remote host": (remote, "disable", True),
            }
            for name, (url, configured, local_proxy) in refused.items():
                with self.subTest(case=name), self.assertRaises(RuntimeError) as ctx:
                    migration_sslmode(url, configured, environment="production", terminated_locally=local_proxy)
                self.assertNotIn("u:p@", str(ctx.exception))

    def test_plain_alembic_refuses_plaintext_in_production(self) -> None:
        # `alembic upgrade head` never builds the application configuration: env.py
        # must apply the production rule itself, before any connection is attempted.
        import subprocess
        import sys

        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        env = {key: value for key, value in os.environ.items()
               if not key.startswith(("PG", "DB_", "DATABASE_URL", "MIGRATION_DATABASE_URL", "TEST_"))}
        env.update(APP_ENV="production", DB_TLS_TERMINATED_LOCALLY="false",
                   MIGRATION_DATABASE_URL="postgresql://u:p@db.invalid:1/app?sslmode=disable")
        result = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=root, env=env,
                                capture_output=True, text=True, timeout=120)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("would allow an unencrypted database connection", result.stderr)
        self.assertNotIn("u:p@", result.stderr + result.stdout)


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

    def test_dead_peer_detection_is_on_by_default(self) -> None:
        # Without these, a database host that vanishes without closing the
        # connection holds request threads for the kernel's retransmission
        # limit (minutes): the server-side statement timeout cannot fire.
        args = self._database("postgresql+psycopg://u:p@db:5432/app").connect_args
        self.assertEqual(args["tcp_user_timeout"], 10_000)
        self.assertEqual(args["keepalives"], 1)
        self.assertLessEqual(args["keepalives_idle"] + args["keepalives_interval"] * args["keepalives_count"], 30)

    def test_dead_peer_detection_follows_config_and_can_be_disabled(self) -> None:
        database = Database.from_config({"DATABASE_URL": "postgresql+psycopg://u:p@db/app",
                                         "DB_TCP_USER_TIMEOUT_MS": 4_000})
        self.addCleanup(database.dispose)
        self.assertEqual(database.connect_args["tcp_user_timeout"], 4_000)
        args = self._database("postgresql+psycopg://u:p@db/app", tcp_user_timeout_ms=0).connect_args
        self.assertNotIn("tcp_user_timeout", args)
        self.assertNotIn("keepalives", args)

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
