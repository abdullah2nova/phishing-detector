"""Migration 0004 (identity trust): data safety, reversibility and its guards.

Runs against the disposable TEST_DATABASE_URL only (pg_support refuses any
database whose name lacks "test").
"""

from __future__ import annotations

import hashlib
import os
import secrets
import uuid
import unittest
from unittest.mock import patch

import pg_support as pg
from pg_support import requires_postgres
from sqlalchemy import text

from app.db.schema import alembic_config

BEFORE = "0003_row_level_security"
AFTER = "0004_identity_trust"
ARGON2_HASH = "$argon2id$v=19$m=1024,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"
RUNTIME_ROLE = os.environ.get("DB_RUNTIME_ROLE", "").strip() or "phishguard_app"
SNAPSHOT = (
    "SELECT md5(concat_ws('#', "
    "(SELECT string_agg(u::text, ',' ORDER BY u.id) FROM users u), "
    "(SELECT string_agg(s::text, ',' ORDER BY s.id) FROM user_sessions s), "
    "(SELECT string_agg(t::text, ',' ORDER BY t.id) FROM account_tokens t), "
    "(SELECT string_agg(x::text, ',' ORDER BY x.key) FROM system_settings x), "
    "(SELECT string_agg(a::text, ',' ORDER BY a.id) FROM audit_events a), "
    "(SELECT string_agg(h.id::text || h.input_text, ',' ORDER BY h.id) FROM analyses h)))"
)


def setUpModule() -> None:
    if pg.TEST_DATABASE_URL:
        pg.check_test_database_urls()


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


def _version() -> str | None:
    return pg.scalar("SELECT version_num FROM alembic_version")


def _schema_exists(name: str) -> bool:
    return bool(pg.scalar("SELECT to_regnamespace(:n) IS NOT NULL", n=name))


def _role_exists() -> bool:
    return bool(pg.scalar("SELECT 1 FROM pg_roles WHERE rolname = :r", r=RUNTIME_ROLE))


def _seed() -> str:
    """Accounts, a live session, a pending token, a setting, an analysis and an audit event. Returns the cookie."""
    user_id, session_id = uuid.uuid4(), uuid.uuid4()
    token = secrets.token_urlsafe(32)
    pg.execute("INSERT INTO users (id, email, password_hash, role) VALUES (:id, 'kept@example.com', :h, 'admin')",
               id=user_id, h=ARGON2_HASH)
    pg.execute("INSERT INTO user_sessions (id, user_id, token_hash, expires_at) "
               "VALUES (:id, :u, :t, now() + interval '1 hour')",
               id=session_id, u=user_id, t=hashlib.sha256(token.encode("ascii")).digest())
    pg.execute("INSERT INTO account_tokens (id, user_id, purpose, token_hash, expires_at) "
               "VALUES (:id, :u, 'email_verification', :t, now() + interval '1 day')",
               id=uuid.uuid4(), u=user_id, t=secrets.token_bytes(32))
    pg.execute("INSERT INTO system_settings (key, value) VALUES ('registration_open', 'false')")
    pg.execute("INSERT INTO analyses (id, user_id, analysis_type, input_text, score, risk_level, ai_status, "
               "engine_version, result) VALUES (:id, :u, 'message', 'kept analysis', 1, 'LOW', "
               "'not_configured', 'v', '{}')", id=uuid.uuid4(), u=user_id)
    pg.execute("INSERT INTO audit_events (action, target_user_id) VALUES ('auth.login', :u)", u=user_id)
    return token


@requires_postgres
class TestIdentityTrustMigration(unittest.TestCase):
    def setUp(self) -> None:
        pg.reset_schema(install_key=False)
        _downgrade(BEFORE)
        self.cookie = _seed()
        self.before = pg.scalar(SNAPSHOT)

    def tearDown(self) -> None:
        pg.reset_schema()

    def test_upgrade_changes_no_row_and_existing_sessions_keep_working(self) -> None:
        _upgrade("head")
        self.assertEqual(_version(), AFTER)
        self.assertEqual(pg.scalar(SNAPSHOT), self.before)
        self.assertEqual(pg.scalar("SELECT count(*) FROM phishguard_keys.identity_keys"), 0)
        pg.install_test_key()  # the documented next step
        app = pg.create_app(pg.AuthTestConfig)
        self.addCleanup(app.extensions["database"].dispose)
        client = app.test_client()
        client.set_cookie("phishguard_session", self.cookie)
        session = client.get("/api/auth/session").get_json()
        self.assertTrue(session["authenticated"], session)
        self.assertEqual(session["user"]["email"], "kept@example.com")
        history = client.get("/api/history").get_json()
        self.assertEqual(history["total"], 1)
        self.assertIn("kept analysis", str(history["results"][0]))

    def test_every_new_object_belongs_to_the_table_owner_and_is_hardened(self) -> None:
        _upgrade("head")
        owner = pg.scalar("SELECT tableowner FROM pg_tables WHERE tablename = 'users'")
        with pg.engine().connect() as connection:
            rows = connection.execute(text(
                "SELECT n.nspname, p.proname, p.prosecdef, p.proconfig, pg_get_userbyid(p.proowner) AS owner, "
                "has_function_privilege('public', p.oid, 'EXECUTE') AS public_execute "
                "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
                "WHERE n.nspname IN ('phishguard_auth', 'phishguard_keys') "
                "OR (n.nspname = 'phishguard_rls' AND p.proname LIKE 'assertion%')"
            )).fetchall()
            schema_owners = set(connection.execute(text(
                "SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname IN ('phishguard_auth', "
                "'phishguard_keys')")).scalars())
            table_owner = connection.execute(text(
                "SELECT tableowner FROM pg_tables WHERE schemaname = 'phishguard_keys'")).scalar()
        self.assertEqual(len(rows), 21 + 6 + 2)
        self.assertEqual(schema_owners, {owner})
        self.assertEqual(table_owner, owner)
        for row in rows:
            with self.subTest(function=f"{row.nspname}.{row.proname}"):
                self.assertEqual(row.owner, owner)
                self.assertIn("search_path=pg_catalog, pg_temp", row.proconfig)
                self.assertFalse(row.public_execute)
                definer = (row.nspname == "phishguard_auth" and row.proname != "keep_one_admin") \
                    or row.nspname == "phishguard_rls"
                self.assertEqual(row.prosecdef, definer)
        # Functions created by the owner from now on are not executable by PUBLIC.
        acl = pg.scalar("SELECT array_to_string(defaclacl, ',') FROM pg_default_acl "
                        "WHERE defaclobjtype = 'f' AND defaclnamespace = 0 AND defaclrole = CAST(:o AS regrole)",
                        o=owner)
        self.assertIsNotNone(acl)
        self.assertNotRegex(acl, r"(^|,)=X")

    def test_downgrade_refuses_while_keys_are_installed(self) -> None:
        _upgrade("head")
        pg.install_test_key()
        with patch.dict(os.environ, {"ALLOW_DESTRUCTIVE_DOWNGRADE": ""}):
            with self.assertRaises(RuntimeError) as caught:
                _downgrade(BEFORE)
        self.assertIn("identity key(s) are installed", str(caught.exception))
        self.assertEqual(_version(), AFTER)
        self.assertTrue(_schema_exists("phishguard_auth"))
        self.assertEqual(pg.scalar("SELECT count(*) FROM phishguard_keys.identity_keys"), 1)
        self.assertEqual(pg.scalar(SNAPSHOT), self.before)

    def test_a_deliberate_downgrade_restores_0003_exactly_and_the_pair_repeats(self) -> None:
        _upgrade("head")
        pg.install_test_key()
        with patch.dict(os.environ, {"ALLOW_DESTRUCTIVE_DOWNGRADE": "1"}):
            _downgrade(BEFORE)
        self.assertEqual(_version(), BEFORE)
        self.assertFalse(_schema_exists("phishguard_auth"))
        self.assertFalse(_schema_exists("phishguard_keys"))
        self.assertIsNone(pg.scalar("SELECT to_regprocedure('phishguard_rls.assertion_valid()')"))
        # The 0003 function body is back: an unsigned context is honoured again.
        with pg.engine().connect() as connection:
            access = connection.execute(text(
                "SELECT set_config('phishguard.access', 'standard', true), phishguard_rls.context_access()"
            )).one()[1]
        self.assertEqual(access, "standard")
        if _role_exists():
            for privilege in ("SELECT", "INSERT"):
                self.assertTrue(pg.scalar("SELECT has_table_privilege(:r, 'users', :p)", r=RUNTIME_ROLE, p=privilege))
            self.assertTrue(pg.scalar("SELECT has_column_privilege(:r, 'users', 'role', 'UPDATE')", r=RUNTIME_ROLE))
            self.assertTrue(pg.scalar("SELECT has_table_privilege(:r, 'user_sessions', 'DELETE')", r=RUNTIME_ROLE))
        self.assertEqual(pg.scalar(SNAPSHOT), self.before)

        _upgrade("head")  # and up again
        self.assertEqual(_version(), AFTER)
        self.assertEqual(pg.scalar(SNAPSHOT), self.before)
        if _role_exists():
            self.assertFalse(pg.scalar("SELECT has_table_privilege(:r, 'users', 'INSERT')", r=RUNTIME_ROLE))
            self.assertFalse(pg.scalar("SELECT has_column_privilege(:r, 'users', 'password_hash', 'SELECT')",
                                       r=RUNTIME_ROLE))

    def test_downgrade_never_deletes_what_someone_else_put_in_the_schemas(self) -> None:
        _upgrade("head")
        pg.execute("CREATE FUNCTION phishguard_auth.someone_elses() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$")
        with self.assertRaises(Exception) as caught:
            _downgrade(BEFORE)
        self.assertIn("someone_elses", str(caught.exception))
        # One transaction: the failed downgrade left everything as it was.
        self.assertEqual(_version(), AFTER)
        self.assertIsNotNone(pg.scalar("SELECT to_regprocedure('phishguard_auth.admin_set_role(uuid, text, "
                                       "timestamptz, text)')"))
        self.assertIsNotNone(pg.scalar("SELECT to_regprocedure('phishguard_rls.assertion_valid()')"))
        self.assertEqual(pg.scalar(SNAPSHOT), self.before)

    def test_after_a_downgrade_0003_still_refuses_dead_sessions(self) -> None:
        # setUp walked back through 0004's downgrade, which reinstalls the 0003
        # function text: the session checks in that text must still hold, or a
        # rollback would quietly reopen revoked, expired or suspended identities.
        self.assertEqual(_version(), BEFORE)
        session_id = str(pg.scalar("SELECT id FROM user_sessions"))
        user_id = str(pg.scalar("SELECT user_id FROM user_sessions"))

        def verified(user: str = user_id) -> tuple:
            with pg.engine().connect() as connection:  # one transaction: the context is local to it
                connection.execute(text("SELECT set_config('phishguard.user_id', :u, true), "
                                        "set_config('phishguard.session_id', :s, true)"), {"u": user, "s": session_id})
                return tuple(connection.execute(text(
                    "SELECT phishguard_rls.verified_user()::text, phishguard_rls.verified_role()")).one())

        self.assertEqual(verified(), (user_id, "admin"))  # the live session is honoured
        dead = (
            ("revoked", "UPDATE user_sessions SET revoked_at = now(), revoked_reason = 'logout'",
             "UPDATE user_sessions SET revoked_at = NULL, revoked_reason = NULL"),
            ("expired", "UPDATE user_sessions SET created_at = now() - interval '2 hours', "
                        "expires_at = now() - interval '1 minute'",
             "UPDATE user_sessions SET expires_at = now() + interval '1 hour'"),
            ("suspended", "UPDATE users SET status = 'suspended'", "UPDATE users SET status = 'active'"),
        )
        for name, kill, revive in dead:
            with self.subTest(name):
                pg.execute(kill)
                try:
                    self.assertEqual(verified(), (None, None))
                finally:
                    pg.execute(revive)
        with self.subTest("another user's id with this session"):
            self.assertEqual(verified(str(uuid.uuid4())), (None, None))
        self.assertEqual(verified(), (user_id, "admin"))  # each revive really restored the session

    def test_offline_sql_can_be_reviewed_and_holds_no_key_material(self) -> None:
        import io

        from alembic import command

        config = alembic_config(pg.TEST_DATABASE_URL)
        buffer = io.StringIO()
        config.output_buffer = buffer
        command.upgrade(config, f"{BEFORE}:{AFTER}", sql=True)
        script = buffer.getvalue()
        for expected in ("CREATE SCHEMA phishguard_auth", "CREATE SCHEMA phishguard_keys", "SECURITY DEFINER",
                         "REVOKE ALL ON users, user_sessions, account_tokens, system_settings",
                         "IF EXISTS (SELECT 1 FROM pg_roles", "ALTER DEFAULT PRIVILEGES REVOKE EXECUTE"):
            self.assertIn(expected, script)
        self.assertNotIn("INSERT INTO phishguard_keys", script)
        self.assertNotIn(pg.TEST_IDENTITY_KEY, script)


if __name__ == "__main__":
    unittest.main()
