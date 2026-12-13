"""Migration 0002 (identity and access) against real PostgreSQL (opt-in).

Upgrading must preserve every existing analysis and assign none of them to
anyone. Downgrading must refuse to destroy accounts. The runtime role gets
column-level rights only, and its existing rights on history are unchanged.
"""

from __future__ import annotations

import io
import os
import unittest
import uuid
from unittest.mock import patch

import pg_support as pg
from pg_support import requires_postgres
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.db.schema import alembic_config, expected_head

RUNTIME_ROLE = os.environ.get("DB_RUNTIME_ROLE", "").strip() or "phishguard_app"
VALID_HASH = "$argon2id$v=19$m=1024,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"


def setUpModule() -> None:
    if pg.TEST_DATABASE_URL:
        pg.reset_schema()


def tearDownModule() -> None:
    pg.dispose()


def _upgrade(revision: str) -> None:
    from alembic import command

    command.upgrade(alembic_config(pg.TEST_DATABASE_URL), revision)


def _downgrade(revision: str) -> None:
    from alembic import command

    command.downgrade(alembic_config(pg.TEST_DATABASE_URL), revision)


def _insert_analysis(analysis_id: uuid.UUID, text_value: str = "keep me") -> None:
    pg.execute(
        "INSERT INTO analyses (id, analysis_type, input_text, score, risk_level, ai_status, engine_version, result) "
        "VALUES (:id, 'message', :text, 42, 'MEDIUM', 'not_configured', 'v1', '{\"overall_score\": 42}')",
        id=analysis_id, text=text_value,
    )


def _insert_user(email: str = "someone@example.com", **columns: str) -> uuid.UUID:
    user_id = uuid.uuid4()
    values = {"id": user_id, "email": email, "password_hash": VALID_HASH, **columns}
    names = ", ".join(values)
    placeholders = ", ".join(f":{name}" for name in values)
    pg.execute(f"INSERT INTO users ({names}) VALUES ({placeholders})", **values)
    return user_id


@requires_postgres
class TestUpgradePreservesHistory(unittest.TestCase):
    def tearDown(self) -> None:
        pg.reset_schema()

    def test_existing_analyses_survive_unowned(self) -> None:
        pg.reset_schema(install_key=False)
        _downgrade("0001_analysis_history")
        ids = [uuid.uuid4() for _ in range(3)]
        for analysis_id in ids:
            _insert_analysis(analysis_id)
        before = pg.scalar("SELECT md5(string_agg(id::text || input_text || result::text, ',' ORDER BY id)) "
                           "FROM analyses")

        _upgrade("head")
        self.assertEqual(pg.scalar("SELECT version_num FROM alembic_version"), expected_head())
        self.assertEqual(pg.scalar("SELECT count(*) FROM analyses"), 3)
        self.assertEqual(pg.scalar("SELECT count(*) FROM analyses WHERE user_id IS NULL"), 3)
        after = pg.scalar("SELECT md5(string_agg(id::text || input_text || result::text, ',' ORDER BY id)) "
                          "FROM analyses")
        self.assertEqual(before, after)
        self.assertEqual(pg.scalar("SELECT count(*) FROM users"), 0)


@requires_postgres
class TestDowngradeGuards(unittest.TestCase):
    def setUp(self) -> None:
        pg.reset_schema(install_key=False)

    def test_downgrade_refuses_while_accounts_exist(self) -> None:
        _insert_user()
        with patch.dict(os.environ, {"ALLOW_DESTRUCTIVE_DOWNGRADE": ""}):
            with self.assertRaises(RuntimeError) as ctx:
                _downgrade("0001_analysis_history")
        self.assertIn("Refusing to drop accounts", str(ctx.exception))
        self.assertEqual(pg.scalar("SELECT version_num FROM alembic_version"), expected_head())
        self.assertEqual(pg.scalar("SELECT count(*) FROM users"), 1)

    def test_downgrade_refuses_while_an_audit_trail_exists(self) -> None:
        pg.execute("INSERT INTO audit_events (action, details) VALUES ('user.created', '{\"via\": \"cli\"}')")
        with patch.dict(os.environ, {"ALLOW_DESTRUCTIVE_DOWNGRADE": ""}):
            with self.assertRaises(RuntimeError):
                _downgrade("0001_analysis_history")
        self.assertEqual(pg.scalar("SELECT count(*) FROM audit_events"), 1)

    def test_empty_identity_schema_downgrades_and_keeps_history(self) -> None:
        analysis_id = uuid.uuid4()
        _insert_analysis(analysis_id)
        _downgrade("0001_analysis_history")
        self.assertEqual(pg.scalar("SELECT version_num FROM alembic_version"), "0001_analysis_history")
        self.assertIsNone(pg.scalar("SELECT to_regclass('users')"))
        self.assertEqual(pg.scalar("SELECT count(*) FROM analyses"), 1)
        self.assertIsNone(pg.scalar(
            "SELECT column_name FROM information_schema.columns WHERE table_name = 'analyses' AND column_name = 'user_id'"
        ))
        _upgrade("head")
        self.assertEqual(pg.scalar("SELECT count(*) FROM analyses WHERE user_id IS NULL"), 1)

    def test_offline_sql_includes_the_conditional_grants(self) -> None:
        from alembic import command

        config = alembic_config(pg.TEST_DATABASE_URL)
        buffer = io.StringIO()
        config.output_buffer = buffer
        command.upgrade(config, "0001_analysis_history:0002_identity_access", sql=True)
        sql = buffer.getvalue()
        self.assertIn("CREATE TABLE users", sql)
        self.assertIn("IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'phishguard_app')", sql)
        self.assertIn("GRANT UPDATE (consumed_at) ON account_tokens", sql)


@requires_postgres
class TestIdentityConstraints(unittest.TestCase):
    def setUp(self) -> None:
        pg.truncate_all()

    def _assert_check_violation(self, sql: str, **params) -> None:
        with self.assertRaises(IntegrityError) as ctx:
            pg.execute(sql, **params)
        self.assertEqual(ctx.exception.orig.sqlstate, "23514")

    def test_users_table_rejects_unsafe_values(self) -> None:
        insert = ("INSERT INTO users (id, email, password_hash, role, status) "
                  "VALUES (:id, :email, :hash, :role, :status)")
        valid = {"email": "ok@example.com", "hash": VALID_HASH, "role": "user", "status": "active"}
        for override in ({"hash": "plaintext-password"}, {"hash": "$2b$12$bcrypt"}, {"role": "superadmin"},
                         {"status": "deleted"}, {"email": "Upper@Example.com"}, {"email": "no-at-sign"}):
            with self.subTest(override=override):
                self._assert_check_violation(insert, **{**valid, **override, "id": uuid.uuid4()})
        pg.execute(insert, **valid, id=uuid.uuid4())

    def test_new_accounts_default_to_the_lowest_role(self) -> None:
        _insert_user("defaults@example.com")
        self.assertEqual(pg.scalar("SELECT role || '/' || status FROM users"), "user/active")

    def test_token_and_audit_formats_are_enforced(self) -> None:
        user_id = _insert_user()
        self._assert_check_violation(
            "INSERT INTO user_sessions (id, user_id, token_hash, expires_at) VALUES (:id, :u, :h, now() + interval '1h')",
            id=uuid.uuid4(), u=user_id, h=b"short",
        )
        self._assert_check_violation(
            "INSERT INTO account_tokens (id, user_id, purpose, token_hash, expires_at) "
            "VALUES (:id, :u, 'magic_login', :h, now() + interval '1h')",
            id=uuid.uuid4(), u=user_id, h=b"x" * 32,
        )
        self._assert_check_violation("INSERT INTO audit_events (action) VALUES ('DROP TABLE users')")
        self._assert_check_violation(
            "INSERT INTO user_sessions (id, user_id, token_hash, expires_at, revoked_at) "
            "VALUES (:id, :u, :h, now() + interval '1h', now())",
            id=uuid.uuid4(), u=user_id, h=b"y" * 32,
        )

    def test_token_digests_are_unique(self) -> None:
        user_id = _insert_user()
        insert = "INSERT INTO user_sessions (id, user_id, token_hash, expires_at) VALUES (:id, :u, :h, now() + interval '1h')"
        pg.execute(insert, id=uuid.uuid4(), u=user_id, h=b"z" * 32)
        with self.assertRaises(IntegrityError) as ctx:
            pg.execute(insert, id=uuid.uuid4(), u=user_id, h=b"z" * 32)
        self.assertEqual(ctx.exception.orig.sqlstate, "23505")


def _role_exists() -> bool:
    if not pg.TEST_DATABASE_URL:
        return False
    return bool(pg.scalar("SELECT 1 FROM pg_roles WHERE rolname = :r", r=RUNTIME_ROLE))


@requires_postgres
class TestRuntimeRolePrivileges(unittest.TestCase):
    """Least privilege for the application's runtime role on the new tables."""

    def setUp(self) -> None:
        if not _role_exists():
            self.skipTest(f"Role {RUNTIME_ROLE} does not exist in this cluster.")

    def _table(self, table: str, privilege: str) -> bool:
        return pg.scalar("SELECT has_table_privilege(:r, :t, :p)", r=RUNTIME_ROLE, t=table, p=privilege)

    def _column(self, table: str, column: str, privilege: str) -> bool:
        return pg.scalar("SELECT has_column_privilege(:r, :t, :c, :p)", r=RUNTIME_ROLE, t=table, c=column,
                         p=privilege)

    # Migration 0004 (identity trust) narrowed these further: the runtime role
    # reads accounts (never password hashes) and changes them only through
    # phishguard_auth functions. The 0002 grants are checked in
    # tests/test_identity_trust_migration.py (restored by the 0004 downgrade).
    def test_accounts_are_read_only_and_password_hashes_unreadable(self) -> None:
        self.assertFalse(self._table("users", "SELECT"))  # table-wide SELECT would include password_hash
        for column in ("id", "email", "role", "status", "locked_until"):
            self.assertTrue(self._column("users", column, "SELECT"), column)
        self.assertFalse(self._column("users", "password_hash", "SELECT"))
        for privilege in ("INSERT", "UPDATE", "DELETE", "TRUNCATE"):
            self.assertFalse(self._table("users", privilege), privilege)
        for column in ("role", "status", "password_hash", "failed_login_count", "locked_until", "email"):
            self.assertFalse(self._column("users", column, "UPDATE"), column)

    def test_audit_trail_is_append_only(self) -> None:
        self.assertTrue(self._table("audit_events", "INSERT"))
        self.assertTrue(self._table("audit_events", "SELECT"))
        for privilege in ("UPDATE", "DELETE", "TRUNCATE"):
            self.assertFalse(self._table("audit_events", privilege), privilege)

    def test_sessions_tokens_and_settings_are_read_only(self) -> None:
        for table in ("user_sessions", "account_tokens", "system_settings"):
            self.assertTrue(self._table(table, "SELECT"), table)
            for privilege in ("INSERT", "UPDATE", "DELETE", "TRUNCATE"):
                self.assertFalse(self._table(table, privilege), f"{table} {privilege}")
        for column in ("revoked_at", "last_seen_at", "token_hash", "user_id"):
            self.assertFalse(self._column("user_sessions", column, "UPDATE"), column)
        self.assertFalse(self._column("account_tokens", "consumed_at", "UPDATE"))

    def test_existing_history_privileges_are_unchanged(self) -> None:
        self.assertTrue(self._table("analyses", "SELECT"))
        self.assertTrue(self._table("analyses", "INSERT"))
        self.assertFalse(self._table("analyses", "UPDATE"))  # still immutable: nobody can re-own a record
        self.assertFalse(self._column("analyses", "user_id", "UPDATE"))

    def test_runtime_role_cannot_change_the_schema(self) -> None:
        with pg.engine().connect() as connection:
            owner = connection.execute(text("SELECT tableowner FROM pg_tables WHERE tablename = 'users'")).scalar()
        self.assertNotEqual(owner, RUNTIME_ROLE)


if __name__ == "__main__":
    unittest.main()
