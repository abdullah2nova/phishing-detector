"""Migration 0003 (row-level security) against real PostgreSQL (opt-in).

Upgrading must change no row and no owner. Downgrading must give back the
0002 schema and grants with the data intact, and the pair must be
repeatable. Runs as the schema owner; the effective security of the result
is tested with the runtime role in tests/test_row_level_security.py.
"""

from __future__ import annotations

import io
import os
import unittest
import uuid

import pg_support as pg
from pg_support import requires_postgres

from app.db.schema import alembic_config, expected_head

RUNTIME_ROLE = os.environ.get("DB_RUNTIME_ROLE", "").strip() or "phishguard_app"
VALID_HASH = "$argon2id$v=19$m=1024,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"
BEFORE = "0002_identity_access"
HISTORY_TABLES = ("analyses", "url_findings", "detection_indicators")
FINGERPRINT = (
    "SELECT md5(string_agg(id::text || coalesce(user_id::text, '-') || input_text || result::text, ',' "
    "ORDER BY id)) FROM analyses"
)


def setUpModule() -> None:
    if pg.TEST_DATABASE_URL:
        pg.reset_schema()


def tearDownModule() -> None:
    if pg.TEST_DATABASE_URL:
        pg.reset_schema()
    pg.dispose()


def _upgrade(revision: str) -> None:
    from alembic import command

    command.upgrade(alembic_config(pg.TEST_DATABASE_URL), revision)


def _downgrade(revision: str) -> None:
    from alembic import command

    command.downgrade(alembic_config(pg.TEST_DATABASE_URL), revision)


def _seed() -> None:
    """One account with an analysis and its evidence, plus one legacy analysis."""
    user_id = uuid.uuid4()
    pg.execute("INSERT INTO users (id, email, password_hash) VALUES (:id, 'owner@example.com', :h)",
               id=user_id, h=VALID_HASH)
    for analysis_id, owner in ((uuid.uuid4(), user_id), (uuid.uuid4(), None)):
        pg.execute(
            "INSERT INTO analyses (id, analysis_type, input_text, score, risk_level, ai_status, engine_version, "
            "result, user_id) VALUES (:id, 'message', 'keep me', 42, 'MEDIUM', 'not_configured', 'v1', "
            "'{\"overall_score\": 42}', :owner)",
            id=analysis_id, owner=owner,
        )
        pg.execute(
            "INSERT INTO url_findings (analysis_id, position, url, hostname, score, risk_level, classification, "
            "confidence) VALUES (:id, 0, 'http://x.test', 'x.test', 10, 'LOW', 'UNKNOWN', 'low')", id=analysis_id,
        )
        pg.execute("INSERT INTO detection_indicators (analysis_id, category, code) VALUES (:id, 'keyword', 'k')",
                   id=analysis_id)


def _snapshot() -> tuple:
    return (
        pg.scalar(FINGERPRINT),
        pg.scalar("SELECT count(*) FROM analyses WHERE user_id IS NULL"),
        pg.scalar("SELECT count(*) FROM url_findings"),
        pg.scalar("SELECT count(*) FROM detection_indicators"),
    )


def _rls_enabled() -> list[bool]:
    return [pg.scalar("SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid = to_regclass(:t)",
                      t=f"public.{table}") for table in HISTORY_TABLES]


def _role_exists() -> bool:
    return bool(pg.scalar("SELECT 1 FROM pg_roles WHERE rolname = :r", r=RUNTIME_ROLE))


@requires_postgres
class TestRowLevelSecurityMigration(unittest.TestCase):
    def setUp(self) -> None:
        pg.reset_schema(install_key=False)
        _downgrade(BEFORE)
        _seed()
        self.before = _snapshot()

    def tearDown(self) -> None:
        pg.reset_schema()

    def test_upgrade_changes_no_row_and_no_owner(self) -> None:
        self.assertEqual(_rls_enabled(), [False, False, False])
        _upgrade("head")
        self.assertEqual(pg.scalar("SELECT version_num FROM alembic_version"), expected_head())
        self.assertEqual(_snapshot(), self.before)
        self.assertEqual(self.before[1], 1)  # the legacy record is still nobody's
        self.assertEqual(_rls_enabled(), [True, True, True])
        # 14 policies for every role, 4 for the table owner only: never one for the runtime role.
        policies = pg.scalar(
            "SELECT string_agg(tablename || '/' || array_to_string(roles, ',') || '=' || n, ' ') FROM ("
            " SELECT tablename, roles, count(*) AS n FROM pg_policies WHERE schemaname = 'public' AND tablename IN ('analyses', 'url_findings', 'detection_indicators')"
            " GROUP BY tablename, roles) AS grouped"
        )
        owner = pg.scalar("SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'public.analyses'::regclass")
        self.assertEqual(sorted(policies.split()), sorted([
            "analyses/public=8", f"analyses/{owner}=2",
            "url_findings/public=3", f"url_findings/{owner}=1",
            "detection_indicators/public=3", f"detection_indicators/{owner}=1",
        ]))

    def test_downgrade_restores_0002_and_the_pair_repeats(self) -> None:
        _upgrade("head")
        _downgrade(BEFORE)
        self.assertEqual(pg.scalar("SELECT version_num FROM alembic_version"), BEFORE)
        self.assertEqual(_snapshot(), self.before)
        self.assertEqual(_rls_enabled(), [False, False, False])
        self.assertEqual(pg.scalar("SELECT count(*) FROM pg_policies WHERE schemaname = 'public'"), 0)
        self.assertIsNone(pg.scalar("SELECT to_regnamespace('phishguard_rls')"))
        if _role_exists():
            # 0002 let the runtime role purge history itself.
            self.assertTrue(pg.scalar("SELECT has_table_privilege(:r, 'analyses', 'DELETE')", r=RUNTIME_ROLE))
        _upgrade("head")
        self.assertEqual(_snapshot(), self.before)
        self.assertEqual(_rls_enabled(), [True, True, True])
        if _role_exists():
            self.assertFalse(pg.scalar("SELECT has_table_privilege(:r, 'analyses', 'DELETE')", r=RUNTIME_ROLE))

    def test_downgrade_never_deletes_what_someone_else_put_in_the_schema(self) -> None:
        _upgrade("head")
        pg.execute("CREATE FUNCTION phishguard_rls.local_addition() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$")
        try:
            with self.assertRaises(Exception):
                _downgrade(BEFORE)
            # One transaction: the failed downgrade left everything as it was.
            self.assertEqual(pg.scalar("SELECT version_num FROM alembic_version"), expected_head())
            self.assertEqual(_rls_enabled(), [True, True, True])
            self.assertEqual(pg.scalar("SELECT phishguard_rls.local_addition()"), 1)
        finally:
            pg.execute("DROP FUNCTION phishguard_rls.local_addition()")

    def test_offline_sql_shows_policies_and_conditional_grants_for_review(self) -> None:
        from alembic import command

        config = alembic_config(pg.TEST_DATABASE_URL)
        buffer = io.StringIO()
        config.output_buffer = buffer
        command.upgrade(config, f"{BEFORE}:0003_row_level_security", sql=True)
        sql = buffer.getvalue()
        for expected in (
            "ALTER TABLE public.analyses FORCE ROW LEVEL SECURITY",
            "CREATE POLICY analyses_owner_select ON public.analyses AS PERMISSIVE FOR SELECT TO PUBLIC",
            "CREATE POLICY analyses_require_context ON public.analyses AS RESTRICTIVE",
            "SECURITY DEFINER",
            "SET search_path = pg_catalog, pg_temp",
            f"IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{RUNTIME_ROLE}')",
            f"GRANT SELECT, INSERT ON analyses, url_findings, detection_indicators TO {RUNTIME_ROLE}",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, sql)
        self.assertNotIn("DELETE FROM", sql)
        self.assertNotIn("UPDATE analyses", sql)


if __name__ == "__main__":
    unittest.main()
