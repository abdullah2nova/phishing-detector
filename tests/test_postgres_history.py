"""PostgreSQL integration tests (real database, never mocked).

Opt-in: set TEST_DATABASE_URL to a dedicated, disposable database whose name
contains "test", connected as a role allowed to run migrations, e.g.

    TEST_DATABASE_URL=postgresql://phishguard_owner:...@127.0.0.1:5432/phishguard_test

The suite drops and re-creates the PhishGuard tables in that database. It
refuses to run against any database whose name does not contain "test" and
is skipped entirely when TEST_DATABASE_URL is unset.
"""

from __future__ import annotations

import os
import unittest
import uuid
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError
from sqlalchemy.pool import NullPool

import test_history_api as memory_suite
from app import create_app
from app.db.engine import Database
from app.db.history_repository import HistoryRetention, PostgresHistoryStore
from app.db.schema import alembic_config, expected_head
from app.models.analysis_result import UrlScanResult, new_id, now_iso
from app.services.history_service import EVERYONE, InMemoryHistoryStore
from app.services.threat_classifier import classify_message
from app.services.url_intelligence import UrlAnalysisEngine
from app.utils.errors import StorageUnavailableError
from config import TestingConfig, normalize_database_url

import pg_support

TEST_DATABASE_URL = normalize_database_url(os.environ.get("TEST_DATABASE_URL"), setting="TEST_DATABASE_URL")
requires_postgres = unittest.skipUnless(
    TEST_DATABASE_URL, "TEST_DATABASE_URL is not set; PostgreSQL integration tests skipped."
)
# The application runs as the runtime role when TEST_RUNTIME_DATABASE_URL is set
# (tests/pg_support.py); fixtures inspect as the owner in the maintenance context.
APP_DATABASE_URL = (
    normalize_database_url(os.environ.get("TEST_RUNTIME_DATABASE_URL"), setting="TEST_RUNTIME_DATABASE_URL")
    or TEST_DATABASE_URL
)

PHISHING_MESSAGE = memory_suite.PHISHING_MESSAGE
BENIGN_MESSAGE = memory_suite.BENIGN_MESSAGE
LINK_MESSAGE = "Your parcel is held. Pay the fee at http://dhl-parcel-fee.top/pay?id=8812 within 24 hours."
HISTORY_TABLES = "detection_indicators, url_findings, analyses"
# Identity tables (migration 0002) are linked to analyses by foreign keys, so
# the fixture resets them together with the history tables.
IDENTITY_TABLES = "audit_events, system_settings, account_tokens, user_sessions, users"

_engine = None


class PostgresTestConfig(TestingConfig):
    HISTORY_BACKEND = "database"
    DATABASE_URL = APP_DATABASE_URL
    MIGRATION_DATABASE_URL = TEST_DATABASE_URL
    DB_SSLMODE = None
    DB_POOL_SIZE = 2
    DB_MAX_OVERFLOW = 2
    DB_STARTUP_CHECK = False
    # This run's throwaway key (migration 0004 signs every database identity).
    DB_IDENTITY_KEY = pg_support.TEST_IDENTITY_KEY
    DB_IDENTITY_KEY_ID = pg_support.TEST_IDENTITY_KEY_ID


class PrivatePostgresConfig(PostgresTestConfig):
    STORE_ANALYSIS_HISTORY = False


def setUpModule() -> None:
    global _engine
    if not TEST_DATABASE_URL:
        return
    database_name = (make_url(TEST_DATABASE_URL).database or "").lower()
    if "test" not in database_name:
        raise RuntimeError(
            "Refusing to run destructive integration tests: the TEST_DATABASE_URL "
            "database name must contain 'test'."
        )
    pg_support.check_test_database_urls()
    _engine = create_engine(
        TEST_DATABASE_URL,
        poolclass=NullPool,
        hide_parameters=True,
        connect_args={"options": pg_support.INSPECTION_OPTIONS},
    )
    pg_support.drop_schema()  # every PhishGuard table and schema, including 0003/0004's
    _upgrade("head")
    pg_support.install_test_key()


def tearDownModule() -> None:
    if _engine is not None:
        _engine.dispose()


def _upgrade(revision: str) -> None:
    from alembic import command

    command.upgrade(alembic_config(TEST_DATABASE_URL), revision)


def _downgrade(revision: str) -> None:
    from alembic import command

    command.downgrade(alembic_config(TEST_DATABASE_URL), revision)


def _truncate() -> None:
    with _engine.begin() as connection:
        connection.execute(text(f"TRUNCATE {HISTORY_TABLES}, {IDENTITY_TABLES} RESTART IDENTITY CASCADE"))


def _scalar(sql: str, **params):
    with _engine.connect() as connection:
        return connection.execute(text(sql), params).scalar()


class PostgresAppMixin:
    config = PostgresTestConfig

    def setUp(self) -> None:
        _truncate()
        self.app = create_app(self.config)
        self.client = self.app.test_client()

    def tearDown(self) -> None:
        self.app.extensions["database"].dispose()


@requires_postgres
@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestPostgresUnifiedHistoryApi(PostgresAppMixin, memory_suite.TestUnifiedHistoryApi):
    """Every history/stats contract test, re-run against PostgreSQL."""

    def test_stats_declares_non_persistent_storage(self) -> None:
        # PostgreSQL counterpart of the in-memory storage declaration.
        storage = self.client.get("/api/stats").get_json()["storage"]
        self.assertEqual(
            storage,
            {"backend": "postgresql", "persistent": True, "max_items": None, "retention_days": None},
        )


@requires_postgres
@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestPostgresPersistence(PostgresAppMixin, unittest.TestCase):
    def test_history_survives_an_application_restart(self) -> None:
        scan = self.client.post("/api/url-check", json={"url": "https://example.com"}).get_json()
        message = self.client.post("/api/analyze", json={"message": PHISHING_MESSAGE}).get_json()
        self.app.extensions["database"].dispose()

        restarted = create_app(PostgresTestConfig)
        self.addCleanup(restarted.extensions["database"].dispose)
        history = restarted.test_client().get("/api/history").get_json()
        self.assertEqual(history["total"], 2)
        self.assertEqual([item["id"] for item in history["results"]], [message["id"], scan["id"]])
        stats = restarted.test_client().get("/api/stats").get_json()
        self.assertEqual(stats["total_analyzed"], 2)
        self.assertTrue(stats["storage"]["persistent"])

    def test_history_returns_exactly_the_original_responses(self) -> None:
        originals = [
            self.client.post("/api/analyze", json={"message": LINK_MESSAGE}).get_json(),
            self.client.post("/api/analyze", json={"message": BENIGN_MESSAGE}).get_json(),
            self.client.post("/api/url-check", json={"url": "http://paypal-secure-login.tk/verify"}).get_json(),
        ]
        stored = {item["id"]: item for item in self.client.get("/api/history").get_json()["results"]}
        for original in originals:
            self.assertEqual(stored[original["id"]], original)

    def test_message_metadata_columns_are_populated(self) -> None:
        data = self.client.post("/api/analyze", json={"message": LINK_MESSAGE}).get_json()
        with _engine.connect() as connection:
            row = connection.execute(text(
                "SELECT analysis_type, score, risk_level, classification, ai_status, engine_version, "
                "processing_time_ms, summary IS NOT NULL AS has_summary FROM analyses WHERE id = :id"
            ), {"id": uuid.UUID(data["id"])}).one()
            findings = connection.execute(text(
                "SELECT count(*) FROM url_findings WHERE analysis_id = :id"
            ), {"id": uuid.UUID(data["id"])}).scalar()
        self.assertEqual(row.analysis_type, "message")
        self.assertEqual(row.score, data["overall_score"])
        self.assertEqual(row.risk_level, data["overall_level"])
        self.assertIsNone(row.classification)
        self.assertEqual(row.ai_status, "not_configured")
        self.assertEqual(row.engine_version, data["analysis"]["version"])
        self.assertGreaterEqual(row.processing_time_ms, 0)
        self.assertTrue(row.has_summary)
        self.assertEqual(findings, len(data["urls"]))

    def test_stats_match_the_in_memory_store_for_the_same_records(self) -> None:
        engine = UrlAnalysisEngine()
        records = [
            classify_message(PHISHING_MESSAGE),
            classify_message(BENIGN_MESSAGE),
            classify_message(LINK_MESSAGE),
            UrlScanResult(id=new_id(), created_at=now_iso(), finding=engine.analyze("http://paypal-secure-login.tk/verify")),
            UrlScanResult(id=new_id(), created_at=now_iso(), finding=engine.analyze("https://example.com")),
            UrlScanResult(id=new_id(), created_at=now_iso(), finding=engine.analyze("http://192.168.0.1/login")),
        ]
        memory = InMemoryHistoryStore()
        database = self.app.extensions["history_store"]
        for record in records:
            memory.add(record, owner_id=None)
            database.add(record, owner_id=None)

        expected = memory.stats(days=7, owner=EVERYONE)
        actual = database.stats(days=7, owner=EVERYONE)
        for key in ("total_analyzed", "average_score", "by_type", "timeline", "url_classifications", "urls_analyzed"):
            self.assertEqual(actual[key], expected[key], key)
        self.assertEqual(dict(actual["by_level"]), dict(expected["by_level"]))
        # Equal counts; order among equal counts may differ between backends.
        by_count = lambda items: sorted(items, key=lambda item: (-item["count"], str(item)))  # noqa: E731
        self.assertEqual(by_count(actual["message_patterns"]), by_count(expected["message_patterns"]))
        self.assertEqual(by_count(actual["url_signals"]), by_count(expected["url_signals"]))

    def test_history_page_costs_two_queries_regardless_of_size(self) -> None:
        for _ in range(12):
            self.client.post("/api/analyze", json={"message": LINK_MESSAGE})
        statements: list[str] = []
        engine = self.app.extensions["database"].engine
        listener = lambda *args: statements.append(args[2])  # noqa: E731
        event.listen(engine, "before_cursor_execute", listener)
        try:
            data = self.client.get("/api/history?limit=10").get_json()
        finally:
            event.remove(engine, "before_cursor_execute", listener)
        self.assertEqual(data["count"], 10)
        # Every transaction opens by binding the row-level security context
        # (app/db/context.py), before any query. The workspace context is
        # signed (migration 0004), which costs one more round trip first:
        # reading the transaction binding the signature covers.
        binding = [sql for sql in statements if "pg_backend_pid()" in sql]
        context = [sql for sql in statements if "set_config('phishguard." in sql]
        queries = [sql for sql in statements if sql not in context and sql not in binding]
        self.assertEqual(len(binding), 1, statements)
        self.assertEqual(len(context), 1, statements)
        self.assertEqual(statements[:2], [binding[0], context[0]])
        self.assertEqual(len(queries), 2, statements)  # count + page: no N+1

    def test_search_is_literal_unicode_aware_and_covers_url_fields(self) -> None:
        self.client.post("/api/analyze", json={"message": "Подтвердите ПАРОЛЬ: 100% safe_mode"})
        self.client.post("/api/url-check", json={"url": "HTTP://Login.Example-Bank.com/a"})
        search = lambda q: self.client.get("/api/history", query_string={"q": q}).get_json()["total"]  # noqa: E731
        self.assertEqual(search("пароль"), 1)
        self.assertEqual(search("100%"), 1)
        self.assertEqual(search("e_m"), 1)          # literal underscore
        self.assertEqual(search("e%m"), 0)          # % is not a wildcard
        self.assertEqual(search("\\"), 0)
        self.assertEqual(search("example-bank"), 1)  # URL text, case-insensitive

    def test_nul_characters_do_not_break_storage(self) -> None:
        response = self.client.post("/api/analyze", json={"message": "Pay now\x00 please"})
        self.assertEqual(response.status_code, 200)
        item = self.client.get("/api/history").get_json()["results"][0]
        self.assertEqual(item["id"], response.get_json()["id"])
        self.assertEqual(item["message"], "Pay now� please")

    def test_disabled_history_storage_writes_nothing(self) -> None:
        private = create_app(PrivatePostgresConfig)
        self.addCleanup(private.extensions["database"].dispose)
        client = private.test_client()
        self.assertEqual(client.post("/api/analyze", json={"message": PHISHING_MESSAGE}).status_code, 200)
        self.assertEqual(client.post("/api/url-check", json={"url": "https://example.com"}).status_code, 200)
        self.assertEqual(_scalar("SELECT count(*) FROM analyses"), 0)

    def test_timeline_buckets_by_utc_day(self) -> None:
        store: PostgresHistoryStore = self.app.extensions["history_store"]
        engine = UrlAnalysisEngine()
        for created_at in (
            "2026-01-10T23:30:00-05:00",  # 2026-01-11 in UTC
            "2026-01-11T08:00:00+00:00",
            "2025-12-01T08:00:00+00:00",  # outside the window
        ):
            store.add(UrlScanResult(id=new_id(), created_at=created_at, finding=engine.analyze("example.com")),
                      owner_id=None)
        timeline = store.stats(days=3, today=date(2026, 1, 11), owner=EVERYONE)["timeline"]
        self.assertEqual([day["date"] for day in timeline["series"]], ["2026-01-09", "2026-01-10", "2026-01-11"])
        self.assertEqual([day["total"] for day in timeline["series"]], [0, 0, 2])
        self.assertEqual(timeline["series"][-1]["by_type"], {"message": 0, "url": 2})

    def test_readiness_is_green_with_a_current_schema(self) -> None:
        response = self.client.get("/health/ready")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"status": "ready", "checks": {"database": "ok", "schema": "ok"}})


@requires_postgres
@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestPostgresIntegrity(PostgresAppMixin, unittest.TestCase):
    def test_a_failed_write_is_rolled_back_completely(self) -> None:
        store: PostgresHistoryStore = self.app.extensions["history_store"]
        record = classify_message(LINK_MESSAGE)
        self.assertTrue(record.url_findings)
        record.url_findings[0].classification = "NOT_A_VERDICT"  # violates a url_findings CHECK
        with self.assertRaises(StorageUnavailableError):
            store.add(record, owner_id=None)
        self.assertEqual(_scalar("SELECT count(*) FROM analyses"), 0)
        self.assertEqual(_scalar("SELECT count(*) FROM url_findings"), 0)
        self.assertEqual(_scalar("SELECT count(*) FROM detection_indicators"), 0)
        # The pool is healthy afterwards.
        store.add(classify_message(BENIGN_MESSAGE), owner_id=None)
        self.assertEqual(_scalar("SELECT count(*) FROM analyses"), 1)

    def test_check_constraints_reject_invalid_rows(self) -> None:
        valid = {
            "id": None, "analysis_type": "message", "input_text": "x", "score": 10, "risk_level": "LOW",
            "classification": None, "ai_status": "not_configured", "engine_version": "v", "result": "{}",
        }
        invalid_variants = [
            {"score": 101},
            {"score": -1},
            {"risk_level": "CRITICAL"},
            {"analysis_type": "email"},
            {"input_text": ""},
            {"classification": "PHISHING"},                    # verdict on a message
            {"analysis_type": "url", "ai_status": None},       # URL scan without verdict
            {"ai_status": None},                               # message without AI status
            {"result": "[]"},                                  # payload must be an object
        ]
        insert = text(
            "INSERT INTO analyses (id, analysis_type, input_text, score, risk_level, classification, "
            "ai_status, engine_version, result) VALUES (:id, :analysis_type, :input_text, :score, "
            ":risk_level, :classification, :ai_status, :engine_version, CAST(:result AS jsonb))"
        )
        for variant in invalid_variants:
            params = {**valid, **variant, "id": uuid.uuid4()}
            with self.subTest(variant=variant), self.assertRaises(IntegrityError) as ctx:
                with _engine.begin() as connection:
                    connection.execute(insert, params)
            self.assertEqual(ctx.exception.orig.sqlstate, "23514")  # check_violation
        with _engine.begin() as connection:
            connection.execute(insert, {**valid, "id": uuid.uuid4()})
        self.assertEqual(_scalar("SELECT count(*) FROM analyses"), 1)

    def test_deleting_an_analysis_cascades_to_its_evidence(self) -> None:
        data = self.client.post("/api/analyze", json={"message": LINK_MESSAGE}).get_json()
        self.assertGreater(_scalar("SELECT count(*) FROM detection_indicators"), 0)
        with _engine.begin() as connection:
            connection.execute(text("DELETE FROM analyses WHERE id = :id"), {"id": uuid.UUID(data["id"])})
        self.assertEqual(_scalar("SELECT count(*) FROM url_findings"), 0)
        self.assertEqual(_scalar("SELECT count(*) FROM detection_indicators"), 0)


@requires_postgres
@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestPostgresRetention(PostgresAppMixin, unittest.TestCase):
    def _add_at(self, created_at: datetime) -> str:
        record = classify_message(LINK_MESSAGE)
        record.created_at = created_at.isoformat()
        self.app.extensions["history_store"].add(record, owner_id=None)
        return record.id

    def test_purge_removes_only_older_records_in_batches(self) -> None:
        now = datetime.now(timezone.utc)
        for days_old in (400, 200, 120):
            self._add_at(now - timedelta(days=days_old))
        recent_id = self._add_at(now - timedelta(days=5))
        # The purge is an operator task run as the schema owner (`flask history purge`).
        owner_database = Database(TEST_DATABASE_URL, pool_size=1, max_overflow=0)
        self.addCleanup(owner_database.dispose)
        retention = HistoryRetention(owner_database)
        cutoff = now - timedelta(days=90)

        self.assertEqual(retention.count_older_than(cutoff), 3)
        self.assertEqual(retention.purge_older_than(cutoff, batch_size=2), 3)
        self.assertEqual(retention.count_older_than(cutoff), 0)
        remaining = self.client.get("/api/history").get_json()
        self.assertEqual([item["id"] for item in remaining["results"]], [recent_id])
        orphans = _scalar(
            "SELECT count(*) FROM url_findings f LEFT JOIN analyses a ON a.id = f.analysis_id WHERE a.id IS NULL"
        )
        self.assertEqual(orphans, 0)

    def test_purge_cli_is_a_dry_run_unless_confirmed(self) -> None:
        self._add_at(datetime.now(timezone.utc) - timedelta(days=60))
        runner = self.app.test_cli_runner()

        dry = runner.invoke(args=["history", "purge", "--older-than-days", "30"])
        self.assertEqual(dry.exit_code, 0, dry.output)
        self.assertIn("Dry run: 1", dry.output)
        self.assertEqual(_scalar("SELECT count(*) FROM analyses"), 1)

        confirmed = runner.invoke(args=["history", "purge", "--older-than-days", "30", "--yes"])
        self.assertEqual(confirmed.exit_code, 0, confirmed.output)
        self.assertIn("Deleted 1", confirmed.output)
        self.assertEqual(_scalar("SELECT count(*) FROM analyses"), 0)

    def test_purge_cli_requires_an_explicit_retention_period(self) -> None:
        result = self.app.test_cli_runner().invoke(args=["history", "purge", "--yes"])
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("HISTORY_RETENTION_DAYS", result.output)


@requires_postgres
@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestPostgresObservability(PostgresAppMixin, unittest.TestCase):
    class SlowQueryConfig(PostgresTestConfig):
        DB_SLOW_QUERY_MS = 1

    config = SlowQueryConfig

    def test_slow_queries_are_logged_without_parameters(self) -> None:
        database = self.app.extensions["database"]
        with self.assertLogs(self.app.logger, level="WARNING") as logs:
            with database.engine.connect() as connection:
                connection.execute(text("SELECT pg_sleep(:seconds), :marker"),
                                   {"seconds": 0.02, "marker": "private-message-text"})
        slow = [record for record in logs.records if record.getMessage() == "slow_query"]
        self.assertTrue(slow)
        self.assertIn("pg_sleep", slow[0].statement)
        self.assertNotIn("private-message-text", slow[0].statement)
        self.assertGreaterEqual(slow[0].duration_ms, 1)

    def test_pool_status_reports_counters(self) -> None:
        status = self.app.extensions["database"].pool_status()
        self.assertEqual(set(status), {"size", "checked_out", "checked_in", "overflow"})


@requires_postgres
class TestPostgresMigrations(unittest.TestCase):
    def tearDown(self) -> None:
        _upgrade("head")
        _truncate()

    def test_models_match_the_migrated_schema(self) -> None:
        from alembic import command

        command.check(alembic_config(TEST_DATABASE_URL))  # raises on drift

    def test_constraint_and_index_names_match_the_models(self) -> None:
        # Alembic's drift check ignores CHECK constraints, so compare names
        # explicitly against the DDL the models would emit.
        import re

        from sqlalchemy.dialects import postgresql
        from sqlalchemy.schema import CreateIndex, CreateTable

        from app.db.models import Base

        dialect = postgresql.dialect()
        for table in Base.metadata.sorted_tables:
            ddl = str(CreateTable(table).compile(dialect=dialect))
            expected_checks = set(re.findall(r"CONSTRAINT (\w+) CHECK", ddl))
            expected_indexes = {
                re.search(r"INDEX (\w+) ON", str(CreateIndex(index).compile(dialect=dialect))).group(1)
                for index in table.indexes
            }
            with _engine.connect() as connection:
                actual_checks = set(connection.execute(text(
                    "SELECT conname FROM pg_constraint WHERE conrelid = to_regclass(:t) AND contype = 'c'"
                ), {"t": table.name}).scalars())
                actual_indexes = set(connection.execute(text(
                    "SELECT indexname FROM pg_indexes WHERE tablename = :t AND indexname NOT LIKE 'pk\\_%' "
                    "AND indexname NOT IN (SELECT conname FROM pg_constraint WHERE contype = 'u')"
                ), {"t": table.name}).scalars())
            with self.subTest(table=table.name):
                self.assertEqual(actual_checks, expected_checks)
                self.assertTrue(all(name.startswith(f"ck_{table.name}_") for name in actual_checks))
                self.assertEqual(actual_indexes, expected_indexes)

    def test_upgrade_is_idempotent(self) -> None:
        _upgrade("head")
        _upgrade("head")
        self.assertEqual(_scalar("SELECT version_num FROM alembic_version"), expected_head())

    def test_downgrade_refuses_to_drop_stored_history(self) -> None:
        _truncate()
        # Past 0004 first: it refuses while identity keys are installed (tested in
        # tests/test_identity_trust_migration.py), so empty the key store as an operator would.
        pg_support.remove_test_keys()
        self.addCleanup(pg_support.install_test_key)
        with _engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO analyses (id, analysis_type, input_text, score, risk_level, ai_status, "
                "engine_version, result) VALUES (:id, 'message', 'keep me', 1, 'LOW', 'not_configured', 'v', '{}')"
            ), {"id": uuid.uuid4()})
        with patch.dict(os.environ, {"ALLOW_DESTRUCTIVE_DOWNGRADE": ""}):
            with self.assertRaises(RuntimeError) as ctx:
                _downgrade("base")
        self.assertIn("Refusing to drop analysis history", str(ctx.exception))
        self.assertEqual(_scalar("SELECT count(*) FROM analyses"), 1)
        self.assertEqual(_scalar("SELECT version_num FROM alembic_version"), expected_head())

    def test_empty_schema_round_trips_down_and_up(self) -> None:
        _truncate()
        pg_support.remove_test_keys()
        self.addCleanup(pg_support.install_test_key)
        _downgrade("base")
        self.assertIsNone(_scalar("SELECT to_regclass('analyses')"))
        self.assertIsNone(_scalar("SELECT version_num FROM alembic_version"))
        _upgrade("head")
        self.assertEqual(_scalar("SELECT to_regclass('analyses')::text"), "analyses")
        self.assertEqual(_scalar("SELECT version_num FROM alembic_version"), expected_head())


if __name__ == "__main__":
    unittest.main()
