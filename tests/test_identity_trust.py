"""Identity trust (migration 0004), attacked as the runtime database role.

Threat model: an attacker can run arbitrary SQL as the restricted runtime
role -- a stolen DATABASE_URL, or SQL injection -- but does not have
DB_IDENTITY_KEY. These tests connect exactly like that attacker: as the real
runtime role, over a raw connection with no application hooks, never as the
owner or a superuser. The owner connection is used only to arrange state and
to read the ground truth.

What must hold:

* A context the attacker binds (any user, session or access mode, even a
  live session it read from user_sessions) grants nothing. Only a context
  signed for *this* transaction counts, and a signature cannot be moved to
  another transaction, connection, user, session or access mode.
* No identity table (users, user_sessions, account_tokens, system_settings)
  can be written directly; password hashes and the key store cannot be read.
* Every phishguard_auth function refuses to act without a capability signed
  for that function, those exact arguments and this transaction. Even with
  a valid capability, the functions re-check what the database knows
  (administrator role, account status, single-use tokens, last admin).

Some tests sign with this run's test key to model a key holder (the
application) or a leaked signature; each says so.

Needs TEST_DATABASE_URL (owner) and TEST_RUNTIME_DATABASE_URL (runtime role).
"""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import os
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pg_support as pg
from pg_support import IdentityTestCase, requires_runtime_role
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Connection, Engine
from sqlalchemy.exc import DBAPIError
from sqlalchemy.pool import NullPool

from app.auth import identity_store
from app.db.assertions import (
    ASSERTION_DOMAIN,
    TRANSACTION_BINDING,
    IdentitySigner,
    TransactionBinding,
    canonical,
    canonical_value,
    parse_key,
)
from app.db.context import BIND_CONTEXT
from app.db.engine import Database
from app.services.threat_classifier import classify_message

INSUFFICIENT_PRIVILEGE = "42501"
ARGON2_HASH = "$argon2id$v=19$m=1024,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"
IDENTITY_SNAPSHOT = (
    "SELECT md5(coalesce((SELECT string_agg(u::text, ',' ORDER BY u.id) FROM users u), '') "
    "|| coalesce((SELECT string_agg(s::text, ',' ORDER BY s.id) FROM user_sessions s), '') "
    "|| coalesce((SELECT string_agg(t::text, ',' ORDER BY t.id) FROM account_tokens t), '') "
    "|| coalesce((SELECT string_agg(x::text, ',' ORDER BY x.key) FROM system_settings x), ''))"
)

_attacker: Engine | None = None


def setUpModule() -> None:
    if pg.TEST_DATABASE_URL and pg.RUNTIME_DATABASE_URL:
        pg.reset_schema()


def tearDownModule() -> None:
    global _attacker
    if _attacker is not None:
        _attacker.dispose()
        _attacker = None
    pg.dispose()


def attacker() -> Engine:
    """The runtime role over a raw connection: no application hooks, no key."""
    global _attacker
    if _attacker is None:
        pg.check_test_database_urls()
        _attacker = create_engine(pg.RUNTIME_DATABASE_URL, poolclass=NullPool, hide_parameters=True)
    return _attacker


def binding(connection: Connection) -> TransactionBinding:
    pid, started = connection.execute(TRANSACTION_BINDING).one()
    return TransactionBinding(int(pid), int(started))


def context(user_id: Any = "", session_id: Any = "", access: str = "standard", assertion: str = "") -> dict[str, str]:
    return {"user_id": str(user_id or ""), "session_id": str(session_id or ""), "access": access,
            "assertion": assertion}


def signed(connection: Connection, user_id: Any = "", session_id: Any = "", access: str = "standard",
           signer: IdentitySigner | None = None) -> dict[str, str]:
    """A context signed for ``connection``'s current transaction (what a key holder can make)."""
    values = context(user_id, session_id, access)
    values["assertion"] = (signer or pg.identity_signer()).assertion(
        binding(connection), values["user_id"], values["session_id"], access)
    return values


def call(connection: Connection, name: str, args: tuple, capability: str | None) -> Any:
    params: dict[str, Any] = {f"a{index}": value for index, value in enumerate(args)}
    if identity_store.FUNCTIONS[name][1]:
        params["capability"] = capability
    return connection.execute(identity_store._STATEMENTS[name], params)


def capability(connection: Connection, name: str, args: tuple, signer: IdentitySigner | None = None) -> str:
    """A capability for ``name(*args)`` in this transaction (only a key holder can make one)."""
    return (signer or pg.identity_signer()).capability(binding(connection), name, args)


def altered(value: Any) -> Any:
    """A different value of the same SQL type."""
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, uuid.UUID):
        return uuid.uuid4()
    if isinstance(value, datetime):
        return value + timedelta(microseconds=1)
    if isinstance(value, bytes):
        return bytes(b ^ 0xFF for b in value)
    if isinstance(value, str):
        return value + "x"
    raise TypeError(type(value))


def _load_migration():
    path = Path(__file__).resolve().parent.parent / "migrations" / "versions" / "0004_identity_trust.py"
    spec = importlib.util.spec_from_file_location("phishguard_migration_0004_for_tests", path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


class IdentityTrustTestCase(IdentityTestCase):
    """Alice (user, with a record) and Adam (admin), both signed in through the real API."""

    def setUp(self) -> None:
        super().setUp()
        self.alice = self.user("alice@example.com")
        self.adam = self.user("adam@example.com", role="admin")
        self.alice_record = self.alice.post("/api/analyze", {"message": pg.PHISHING_MESSAGE}).get_json()["id"]
        self.alice_id, self.alice_session = self.identity("alice@example.com")
        self.adam_id, self.adam_session = self.identity("adam@example.com")
        self.now = datetime.now(timezone.utc)

    def identity(self, email: str) -> tuple[uuid.UUID, uuid.UUID]:
        user_id = uuid.UUID(self.user_id(email))
        session_id = pg.scalar(
            "SELECT id FROM user_sessions WHERE user_id = :u AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1",
            u=user_id,
        )
        return user_id, session_id

    def snapshot(self) -> str:
        return pg.scalar(IDENTITY_SNAPSHOT)

    def visible(self, connection: Connection) -> int:
        return connection.execute(text("SELECT count(*) FROM analyses")).scalar_one()

    def assert_refused(self, connection: Connection, sql: str, params: dict | None = None,
                       sqlstate: str = INSUFFICIENT_PRIVILEGE) -> None:
        with self.assertRaises(DBAPIError) as caught:
            with connection.begin_nested():
                connection.execute(text(sql), params or {})
        self.assertEqual(caught.exception.orig.sqlstate, sqlstate, str(caught.exception.orig))

    def assert_call_refused(self, connection: Connection, name: str, args: tuple, capability_value: str | None,
                            sqlstate: str = INSUFFICIENT_PRIVILEGE) -> None:
        with self.assertRaises(DBAPIError) as caught:
            with connection.begin_nested():
                call(connection, name, args, capability_value)
        self.assertEqual(caught.exception.orig.sqlstate, sqlstate, f"{name}: {caught.exception.orig}")

    def samples(self) -> dict[str, tuple]:
        """Well-typed arguments for every capability-checked function."""
        now = self.now
        return {
            "register_user": (uuid.uuid4(), "mallory@example.com", "Mallory", ARGON2_HASH, now),
            "login_credentials": ("alice@example.com",),
            "complete_sign_in": (self.alice_id, ARGON2_HASH, now),
            "record_failed_sign_in": (self.alice_id, 3, now + timedelta(hours=1)),
            "start_session": (uuid.uuid4(), self.alice_id, bytes(32), now, now + timedelta(hours=1),
                              "203.0.113.9", "curl/8"),
            "touch_session": (self.alice_session, now),
            "issue_account_token": (self.alice_id, "password_reset", uuid.uuid4(), bytes(32), now,
                                    now + timedelta(hours=1)),
            "consume_password_reset": ("A" * 43, ARGON2_HASH, now),
            "verify_email": ("A" * 43, now),
            "current_password_hash": (),
            "change_password": (ARGON2_HASH, now),
            "update_display_name": ("Owned", now),
            "revoke_own_session": (self.alice_session, now),
            "revoke_other_sessions": (now,),
            "admin_set_role": (self.alice_id, "admin", now),
            "admin_suspend": (self.alice_id, now),
            "admin_reactivate": (self.alice_id, now),
            "admin_revoke_sessions": (self.alice_id, now),
            "set_registration_open": (False, now),
        }


# -- forged contexts ---------------------------------------------------------------------------------


@requires_runtime_role
@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestForgedContexts(IdentityTrustTestCase):
    def test_a_hand_set_context_naming_a_live_session_grants_nothing(self) -> None:
        """The 0003 attack: read a live session from user_sessions, claim it. Now worthless."""
        with attacker().connect() as connection:
            session_id, user_id = connection.execute(text(
                "SELECT s.id, s.user_id FROM user_sessions s JOIN users u ON u.id = s.user_id "
                "WHERE u.email = 'adam@example.com' AND s.revoked_at IS NULL"
            )).first()  # readable: that is exactly the point
            connection.rollback()
            for access in ("standard", "history_all", "history_legacy", "workspace"):
                with self.subTest(access=access), connection.begin():
                    connection.execute(BIND_CONTEXT, context(user_id, session_id, access))
                    self.assertEqual(self.visible(connection), 0)
                    self.assertIsNone(connection.execute(text("SELECT phishguard_rls.verified_user()")).scalar())
                    self.assertIsNone(connection.execute(text("SELECT phishguard_rls.verified_role()")).scalar())
                    self.assertIsNone(connection.execute(text("SELECT phishguard_rls.context_access()")).scalar())
                    self.assertEqual(connection.execute(text("SELECT phishguard_rls.assertion_state()")).scalar(),
                                     "missing")
            with connection.begin():  # session-level settings are no better
                connection.execute(text(
                    "SELECT set_config('phishguard.user_id', :u, false), set_config('phishguard.session_id', :s, false), "
                    "set_config('phishguard.access', 'history_all', false), "
                    "set_config('phishguard.assertion', :a, false)"
                ), {"u": str(user_id), "s": str(session_id), "a": "test:" + "0" * 64})
                self.assertEqual(self.visible(connection), 0)

    def test_malformed_and_foreign_signatures_are_refused(self) -> None:
        other_key = IdentitySigner(pg.TEST_IDENTITY_KEY_ID, secrets.token_bytes(32))  # same ID, wrong key
        unknown_id = IdentitySigner("nobody", parse_key(pg.TEST_IDENTITY_KEY))       # right key, unknown ID
        with attacker().connect() as connection:
            cases = {
                "garbage": ("not-a-signature", "malformed"),
                "upper-case hex": (pg.TEST_IDENTITY_KEY_ID + ":" + "A" * 64, "malformed"),
                "short": (pg.TEST_IDENTITY_KEY_ID + ":" + "0" * 63, "malformed"),
                "trailing newline": (pg.TEST_IDENTITY_KEY_ID + ":" + "0" * 64 + "\n", "malformed"),
                "zero mac": (pg.TEST_IDENTITY_KEY_ID + ":" + "0" * 64, "invalid"),
            }
            for name, (assertion, state) in cases.items():
                with self.subTest(case=name), connection.begin():
                    connection.execute(BIND_CONTEXT, context(self.alice_id, self.alice_session, assertion=assertion))
                    self.assertEqual(self.visible(connection), 0)
                    self.assertEqual(connection.execute(text("SELECT phishguard_rls.assertion_state()")).scalar(), state)
            for name, signer, state in (("wrong key", other_key, "invalid"), ("unknown key ID", unknown_id,
                                                                               "unknown_key")):
                with self.subTest(case=name), connection.begin():
                    connection.execute(BIND_CONTEXT, signed(connection, self.alice_id, self.alice_session,
                                                            signer=signer))
                    self.assertEqual(self.visible(connection), 0)
                    self.assertEqual(connection.execute(text("SELECT phishguard_rls.assertion_state()")).scalar(), state)

    def test_a_signed_context_cannot_be_edited(self) -> None:
        """Every signed field is bound: user, session and access mode (signature from a key holder)."""
        bob = self.user("bob@example.com")
        bob_id, bob_session = self.identity("bob@example.com")
        # A second live session for Alice, to show the session ID is bound too.
        second = self.browser()
        self.assertEqual(second.login("alice@example.com").status_code, 200)
        _, alice_second_session = self.identity("alice@example.com")
        self.assertNotEqual(alice_second_session, self.alice_session)
        self.assertIsNotNone(bob)
        with attacker().connect() as connection:
            with connection.begin():  # control: the genuine signed context works
                connection.execute(BIND_CONTEXT, signed(connection, self.alice_id, self.alice_session))
                self.assertEqual(self.visible(connection), 1)
            edits = {
                "user": {"user_id": str(bob_id), "session_id": str(bob_session)},
                "session": {"session_id": str(alice_second_session)},
                "access": {"access": "history_all"},
            }
            for name, change in edits.items():
                with self.subTest(edit=name), connection.begin():
                    genuine = signed(connection, self.alice_id, self.alice_session)
                    connection.execute(BIND_CONTEXT, {**genuine, **change})
                    self.assertEqual(connection.execute(text("SELECT phishguard_rls.assertion_state()")).scalar(),
                                     "invalid")
                    self.assertEqual(self.visible(connection), 0)
            with connection.begin():  # an administrator's signature cannot be widened either
                genuine = signed(connection, self.adam_id, self.adam_session)
                connection.execute(BIND_CONTEXT, {**genuine, "access": "history_all"})
                self.assertEqual(self.visible(connection), 0)

    def test_a_signature_is_bound_to_its_transaction_and_connection(self) -> None:
        with attacker().connect() as first, attacker().connect() as second:
            with first.begin():
                stolen = signed(first, self.alice_id, self.alice_session)
                first.execute(BIND_CONTEXT, stolen)
                self.assertEqual(self.visible(first), 1)
                with second.begin():  # same moment, another backend
                    second.execute(BIND_CONTEXT, stolen)
                    self.assertEqual(self.visible(second), 0)
            with first.begin():  # same backend, the next transaction
                first.execute(BIND_CONTEXT, stolen)
                self.assertEqual(self.visible(first), 0)
                self.assertEqual(first.execute(text("SELECT phishguard_rls.assertion_state()")).scalar(), "invalid")

    def test_a_revoked_session_stays_dead_even_with_a_valid_signature(self) -> None:
        """Signatures add to the 0003 checks; they never replace them."""
        pg.execute("UPDATE user_sessions SET revoked_at = now(), revoked_reason = 'admin_revoked' WHERE id = :s",
                   s=self.alice_session)
        with attacker().connect() as connection, connection.begin():
            connection.execute(BIND_CONTEXT, signed(connection, self.alice_id, self.alice_session))
            self.assertEqual(connection.execute(text("SELECT phishguard_rls.assertion_state()")).scalar(), "valid")
            self.assertEqual(self.visible(connection), 0)

    def test_signatures_visible_in_pg_stat_activity_are_useless(self) -> None:
        """The runtime role can see its own sessions' statements; whatever leaks there cannot be replayed."""
        signer = pg.identity_signer()
        database = Database(pg.RUNTIME_DATABASE_URL, pool_size=1, max_overflow=0, identity_signer=signer,
                            identity_provider=lambda: pg_identity(self.alice_id, self.alice_session))
        self.addCleanup(database.dispose)
        with database.session() as victim:
            victim_pid = victim.execute(text("SELECT pg_backend_pid()")).scalar_one()
            with attacker().connect() as connection, connection.begin():
                query = connection.execute(text("SELECT query FROM pg_stat_activity WHERE pid = :p"),
                                           {"p": victim_pid}).scalar() or ""
                observed = re.findall(r"[a-z0-9][a-z0-9_-]{0,31}:[0-9a-f]{64}", query)
                # Worst case: assume the attacker also learned the real assertion.
                observed.append(victim.execute(text("SELECT current_setting('phishguard.assertion')")).scalar_one())
                for assertion in observed:
                    connection.execute(BIND_CONTEXT, context(self.alice_id, self.alice_session, assertion=assertion))
                    self.assertEqual(self.visible(connection), 0)


def pg_identity(user_id: uuid.UUID, session_id: uuid.UUID):
    from app.db.context import DatabaseIdentity

    return DatabaseIdentity.signed_in(user_id, session_id)


# -- direct writes and secrets -------------------------------------------------------------------------


@requires_runtime_role
@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestDirectIdentityWrites(IdentityTrustTestCase):
    def test_no_identity_table_can_be_written_directly(self) -> None:
        before = self.snapshot()
        attacks = {
            "insert an administrator": (
                "INSERT INTO users (id, email, password_hash, role, status) VALUES (:id, 'evil@example.com', :h, "
                "'admin', 'active')", {"id": uuid.uuid4(), "h": ARGON2_HASH}),
            "promote yourself": ("UPDATE users SET role = 'admin' WHERE email = 'alice@example.com'", None),
            "unsuspend": ("UPDATE users SET status = 'active'", None),
            "set a known password": ("UPDATE users SET password_hash = :h", {"h": ARGON2_HASH}),
            "clear a lockout": ("UPDATE users SET locked_until = NULL, failed_login_count = 0", None),
            "delete an account": ("DELETE FROM users", None),
            "plant a session": (
                "INSERT INTO user_sessions (id, user_id, token_hash, expires_at) "
                "SELECT :id, id, :t, now() + interval '1 day' FROM users WHERE email = 'adam@example.com'",
                {"id": uuid.uuid4(), "t": hashlib.sha256(b"x" * 43).digest()}),
            "revive a session": ("UPDATE user_sessions SET revoked_at = NULL, revoked_reason = NULL", None),
            "extend a session": ("UPDATE user_sessions SET last_seen_at = now(), expires_at = now() + "
                                 "interval '1 year'", None),
            "delete sessions": ("DELETE FROM user_sessions", None),
            "plant a reset link": (
                "INSERT INTO account_tokens (id, user_id, purpose, token_hash, expires_at) "
                "SELECT :id, id, 'password_reset', :t, now() + interval '1 hour' FROM users",
                {"id": uuid.uuid4(), "t": hashlib.sha256(b"y" * 43).digest()}),
            "revive a link": ("UPDATE account_tokens SET consumed_at = NULL", None),
            "open registration": ("INSERT INTO system_settings (key, value) VALUES ('registration_open', 'true')",
                                  None),
            "flip a setting": ("UPDATE system_settings SET value = 'true'", None),
            "truncate accounts": ("TRUNCATE users CASCADE", None),
        }
        with attacker().connect() as connection, connection.begin():
            for name, (sql, params) in attacks.items():
                with self.subTest(attack=name):
                    self.assert_refused(connection, sql, params)
            # Even inside a context signed by a key holder: no table privilege, no write.
            connection.execute(BIND_CONTEXT, signed(connection, self.adam_id, self.adam_session))
            self.assert_refused(connection, "UPDATE users SET role = 'admin'")
        self.assertEqual(self.snapshot(), before)

    def test_password_hashes_and_the_key_store_are_unreadable(self) -> None:
        with attacker().connect() as connection, connection.begin():
            for sql in (
                "SELECT password_hash FROM users",
                "SELECT * FROM users",
                "SELECT u FROM users u",
                "SELECT * FROM phishguard_keys.identity_keys",
                "SELECT phishguard_keys.mac('test', 'x')",
                "SELECT phishguard_keys.signature_valid('d', ARRAY['x'], 'test:' || repeat('0', 64))",
                "SELECT phishguard_keys.is_operator()",
                "SELECT phishguard_keys.require_capability('admin_set_role', ARRAY[]::text[], NULL, true)",
                "SELECT phishguard_auth.keep_one_admin(gen_random_uuid())",
            ):
                with self.subTest(sql=sql):
                    self.assert_refused(connection, sql)
            # The readable columns are still there for the application.
            self.assertEqual(connection.execute(text("SELECT count(email) FROM users")).scalar(), 2)

    def test_the_runtime_role_cannot_take_over_the_functions_or_grant_itself_more(self) -> None:
        owner = pg.scalar("SELECT tableowner FROM pg_tables WHERE tablename = 'users'")
        attempts = (
            "CREATE OR REPLACE FUNCTION phishguard_auth.admin_set_role(uuid, text, timestamptz, text) RETURNS text "
            "LANGUAGE sql AS $$ SELECT 'user' $$",
            "CREATE FUNCTION phishguard_auth.backdoor() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$",
            "CREATE OR REPLACE FUNCTION phishguard_rls.assertion_valid() RETURNS boolean LANGUAGE sql AS $$ "
            "SELECT true $$",
            "ALTER FUNCTION phishguard_rls.assertion_valid() SECURITY INVOKER",
            "ALTER FUNCTION phishguard_auth.admin_suspend(uuid, timestamptz, text) OWNER TO CURRENT_USER",
            "ALTER FUNCTION phishguard_auth.admin_suspend(uuid, timestamptz, text) RESET search_path",
            "DROP FUNCTION phishguard_rls.assertion_valid()",
            "GRANT EXECUTE ON FUNCTION phishguard_auth.keep_one_admin(uuid) TO PUBLIC",
            "GRANT USAGE ON SCHEMA phishguard_keys TO CURRENT_USER",
            "GRANT INSERT ON users TO CURRENT_USER",
            "GRANT SELECT (password_hash) ON users TO CURRENT_USER",
            "ALTER SCHEMA phishguard_auth OWNER TO CURRENT_USER",
            "ALTER TABLE phishguard_keys.identity_keys OWNER TO CURRENT_USER",
            f'SET ROLE "{owner}"',
            "CREATE TEMP TABLE scratch (id int)",
        )
        with attacker().connect() as connection, connection.begin():
            for sql in attempts:
                with self.subTest(sql=sql):
                    with self.assertRaises(DBAPIError):
                        with connection.begin_nested():
                            connection.execute(text(sql))
            # Shadowing through search_path: the functions pin their own.
            connection.execute(text("SET LOCAL search_path = public, pg_temp"))
            self.assert_call_refused(connection, "admin_set_role", (self.alice_id, "admin", self.now), None)
            # It can create nothing anywhere (so even its own default privileges are moot).
            for schema in ("public", "phishguard_rls", "phishguard_auth", "phishguard_keys"):
                with self.subTest(schema=schema):
                    self.assertFalse(connection.execute(text(
                        "SELECT has_schema_privilege(current_user, :s, 'CREATE')"), {"s": schema}).scalar())
            self.assertFalse(connection.execute(text(
                "SELECT has_database_privilege(current_user, current_database(), 'CREATE') "
                "OR has_database_privilege(current_user, current_database(), 'TEMP')")).scalar())
        self.assertEqual(pg.scalar("SELECT role FROM users WHERE id = :u", u=self.alice_id), "user")


# -- the account functions --------------------------------------------------------------------------------


@requires_runtime_role
@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestAccountFunctions(IdentityTrustTestCase):
    def test_every_function_refuses_without_a_valid_capability(self) -> None:
        before = self.snapshot()
        forged = (None, "", "garbage", pg.TEST_IDENTITY_KEY_ID + ":" + "0" * 64, "nobody:" + "f" * 64)
        with attacker().connect() as connection, connection.begin():
            # Even from inside Adam's (forged, unsigned) administrator context.
            connection.execute(BIND_CONTEXT, context(self.adam_id, self.adam_session))
            for name, args in self.samples().items():
                for value in forged:
                    with self.subTest(function=name, capability=value):
                        self.assert_call_refused(connection, name, args, value)
        self.assertEqual(self.snapshot(), before)

    def test_a_capability_covers_one_function_its_exact_arguments_and_one_transaction(self) -> None:
        """Signed by a key holder for one call; every reuse is refused (a leaked signature is useless)."""
        before = self.snapshot()
        samples = self.samples()
        with attacker().connect() as connection:
            for name, args in samples.items():
                with connection.begin():
                    genuine = capability(connection, name, args)
                    for index in range(len(args)):
                        changed = args[:index] + (altered(args[index]),) + args[index + 1:]
                        with self.subTest(function=name, argument=index):
                            self.assert_call_refused(connection, name, changed, genuine)
                    # Another function with the same argument types.
                    for other, other_args in samples.items():
                        if other != name and identity_store.FUNCTIONS[other][0] == identity_store.FUNCTIONS[name][0]:
                            with self.subTest(function=other, borrowed_from=name):
                                self.assert_call_refused(connection, other, args, genuine)
                with connection.begin(), self.subTest(function=name, replay="next transaction"):
                    self.assert_call_refused(connection, name, args, genuine)
        self.assertEqual(self.snapshot(), before)

    def test_the_signed_argument_lists_match_the_sql_definitions(self) -> None:
        migration = _load_migration()
        self.assertEqual(sorted(identity_store.signatures()), sorted(migration.AUTH_API))
        with attacker().connect() as connection:
            granted = set(connection.execute(text(
                "SELECT p.oid::regprocedure::text FROM pg_proc p "
                "WHERE p.pronamespace = 'phishguard_auth'::regnamespace "
                "AND has_function_privilege(current_user, p.oid, 'EXECUTE')"
            )).scalars())
        expected = {f"phishguard_auth.{signature}" for signature in migration.AUTH_API}
        normalize = lambda value: value.replace("timestamp with time zone", "timestamptz").replace(", ", ",")  # noqa: E731
        self.assertEqual({normalize(value) for value in granted}, {normalize(value) for value in expected})

    def test_a_valid_capability_still_needs_a_verified_administrator(self) -> None:
        """Defense in depth: even a key holder cannot act as an administrator it is not."""
        bob = self.user("bob@example.com", role="admin")
        self.assertIsNotNone(bob)
        bob_id, _ = self.identity("bob@example.com")
        before = self.snapshot()
        with attacker().connect() as connection:
            with connection.begin():  # signed as Alice, a plain user
                connection.execute(BIND_CONTEXT, signed(connection, self.alice_id, self.alice_session))
                args = (self.alice_id, "admin", self.now)
                self.assert_call_refused(connection, "admin_set_role", args,
                                         capability(connection, "admin_set_role", args), "IA007")
            with connection.begin():  # Adam named, but unsigned: no verified identity at all
                connection.execute(BIND_CONTEXT, context(self.adam_id, self.adam_session))
                args = (self.alice_id, "admin", self.now)
                self.assert_call_refused(connection, "admin_set_role", args,
                                         capability(connection, "admin_set_role", args), "IA007")
            with connection.begin():  # Adam, signed: not on his own account
                connection.execute(BIND_CONTEXT, signed(connection, self.adam_id, self.adam_session))
                args = (self.adam_id, "user", self.now)
                self.assert_call_refused(connection, "admin_set_role", args,
                                         capability(connection, "admin_set_role", args), "IA002")
                args = (self.adam_id, self.now)
                self.assert_call_refused(connection, "admin_suspend", args,
                                         capability(connection, "admin_suspend", args), "IA002")
            pg.execute("UPDATE users SET role = 'user' WHERE id = :u", u=self.adam_id)  # demoted meanwhile
            with connection.begin():
                connection.execute(BIND_CONTEXT, signed(connection, self.adam_id, self.adam_session))
                args = (bob_id, "user", self.now)
                self.assert_call_refused(connection, "admin_set_role", args,
                                         capability(connection, "admin_set_role", args), "IA007")
        pg.execute("UPDATE users SET role = 'admin' WHERE id = :u", u=self.adam_id)
        self.assertEqual(self.snapshot(), before)

    def test_the_functions_recheck_status_tokens_and_their_own_rules(self) -> None:
        """With valid capabilities: what the database knows still decides."""
        pg.execute("UPDATE users SET status = 'suspended' WHERE id = :u", u=self.alice_id)
        token = secrets.token_urlsafe(32)
        checks = (
            ("complete_sign_in", (self.alice_id, None, self.now), "IA005"),
            ("start_session", (uuid.uuid4(), self.alice_id, hashlib.sha256(token.encode()).digest(), self.now,
                               self.now + timedelta(hours=1), None, None), "IA005"),
            ("issue_account_token", (self.alice_id, "password_reset", uuid.uuid4(), bytes(32), self.now,
                                     self.now + timedelta(hours=1)), "IA005"),
            ("issue_account_token", (self.adam_id, "password_reset", uuid.uuid4(), bytes(32), self.now,
                                     self.now + timedelta(days=8)), "IA006"),
            ("register_user", (uuid.uuid4(), "weak@example.com", None, "plaintext", self.now), "IA006"),
            ("consume_password_reset", (token, ARGON2_HASH, self.now), "IA004"),
            ("verify_email", (token, self.now), "IA004"),
            ("update_display_name", ("Nobody", self.now), INSUFFICIENT_PRIVILEGE),  # no verified user
            ("current_password_hash", (), INSUFFICIENT_PRIVILEGE),
            ("revoke_other_sessions", (self.now,), INSUFFICIENT_PRIVILEGE),
        )
        before = self.snapshot()
        with attacker().connect() as connection:
            for name, args, sqlstate in checks:
                with self.subTest(function=name, expected=sqlstate), connection.begin():
                    self.assert_call_refused(connection, name, args, capability(connection, name, args), sqlstate)
        self.assertEqual(self.snapshot(), before)

    def test_registration_always_creates_a_plain_user(self) -> None:
        new_id = uuid.uuid4()
        with attacker().connect() as connection, connection.begin():
            args = (new_id, "fresh@example.com", None, ARGON2_HASH, self.now)
            call(connection, "register_user", args, capability(connection, "register_user", args))
        self.assertEqual(pg.scalar("SELECT role || '/' || status FROM users WHERE id = :u", u=new_id), "user/active")

    def test_a_user_can_only_touch_their_own_sessions(self) -> None:
        bob = self.user("bob@example.com")
        self.assertIsNotNone(bob)
        _, bob_session = self.identity("bob@example.com")
        with attacker().connect() as connection, connection.begin():
            connection.execute(BIND_CONTEXT, signed(connection, self.alice_id, self.alice_session))
            args = (bob_session, self.now)
            self.assertFalse(call(connection, "revoke_own_session", args,
                                  capability(connection, "revoke_own_session", args)).scalar_one())
        self.assertIsNone(pg.scalar("SELECT revoked_at FROM user_sessions WHERE id = :s", s=bob_session))

    def test_signing_out_needs_the_raw_cookie_token(self) -> None:
        token_hash = pg.scalar("SELECT encode(token_hash, 'hex') FROM user_sessions WHERE id = :s",
                               s=self.adam_session)
        with attacker().connect() as connection, connection.begin():
            for guess in (token_hash, token_hash[:43], "A" * 43):
                with self.subTest(guess=guess[:8]):
                    self.assertFalse(call(connection, "end_session", (guess, "logout", self.now), None).scalar_one())
            self.assert_call_refused(connection, "end_session", ("x", "logout", self.now), None, "IA006")
            self.assert_call_refused(connection, "end_session", ("A" * 43, "admin_revoked", self.now), None, "IA006")
        self.assertIsNone(pg.scalar("SELECT revoked_at FROM user_sessions WHERE id = :s", s=self.adam_session))

    def test_operators_act_as_nobody_and_the_last_administrator_stays(self) -> None:
        """The schema owner (the CLI) needs no capability, but the guard rails still hold."""
        owner = Database(pg.TEST_DATABASE_URL, pool_size=1, max_overflow=0)
        self.addCleanup(owner.dispose)
        with owner.engine.connect() as connection:
            with connection.begin():
                self.assertEqual(
                    call(connection, "admin_set_role", (self.alice_id, "analyst", self.now), None).scalar_one(), "user")
            with self.assertRaises(DBAPIError) as caught, connection.begin():
                call(connection, "admin_suspend", (self.adam_id, self.now), None)
            self.assertEqual(caught.exception.orig.sqlstate, "IA003")
            # Not an operator-path function: registration still needs a capability.
            with self.assertRaises(DBAPIError) as caught, connection.begin():
                call(connection, "register_user", (uuid.uuid4(), "op@example.com", None, ARGON2_HASH, self.now), None)
            self.assertEqual(caught.exception.orig.sqlstate, INSUFFICIENT_PRIVILEGE)
        self.assertEqual(pg.scalar("SELECT role FROM users WHERE id = :u", u=self.alice_id), "analyst")
        with attacker().connect() as connection, connection.begin():  # the runtime role is no operator
            self.assert_call_refused(connection, "admin_set_role", (self.alice_id, "admin", self.now), None)


# -- the cryptography itself --------------------------------------------------------------------------------


@requires_runtime_role
class TestSignatureParity(IdentityTestCase):
    """The application (Python) and the database (SQL) must build and MAC identical messages."""

    TRICKY = ["", "|", ":", "~", "1:a", "a|b", "~|~", "ünïcødé ✓", "x" * 300, "\t\n", None, "null", "NULL"]

    def test_canonical_messages_are_identical_and_unambiguous(self) -> None:
        with pg.engine().connect() as connection:  # the owner: the runtime role cannot call these
            for parts in ([], [None], [""], self.TRICKY, ["a", "b|c"], ["a|b", "c"], ["~"], [None, None]):
                with self.subTest(parts=parts):
                    sql = connection.execute(text("SELECT phishguard_keys.canonical(CAST(:p AS text[]))"),
                                             {"p": parts}).scalar_one()
                    self.assertEqual(sql, canonical(parts))
        self.assertNotEqual(canonical(["a", "b|c"]), canonical(["a|b", "c"]))
        self.assertNotEqual(canonical([None]), canonical(["~"]))
        self.assertNotEqual(canonical([""]), canonical([None]))

    def test_argument_encodings_match(self) -> None:
        moment = datetime(2026, 12, 11, 9, 30, 15, 123456, tzinfo=timezone.utc)
        early = datetime(1969, 12, 31, 23, 59, 59, 999999, tzinfo=timezone.utc)
        identifier = uuid.UUID("0f0e0d0c-0b0a-4908-8706-050403020100")
        with pg.engine().connect() as connection:
            row = connection.execute(text(
                "SELECT phishguard_keys.micros(CAST(:m AS timestamptz))::text, phishguard_keys.micros(CAST(:e AS "
                "timestamptz))::text, CAST(:u AS uuid)::text, encode(CAST(:b AS bytea), 'hex'), "
                "CAST(:i AS integer)::text, CAST(:t AS boolean)::text, CAST(:f AS boolean)::text"
            ), {"m": moment, "e": early, "u": identifier, "b": b"\x00\xff\x10", "i": -7, "t": True, "f": False}).one()
        self.assertEqual(list(row), [canonical_value(v) for v in (moment, early, identifier, b"\x00\xff\x10", -7,
                                                                   True, False)])

    def test_the_database_mac_is_hmac_sha256(self) -> None:
        key = parse_key(pg.TEST_IDENTITY_KEY)
        with pg.engine().connect() as connection:
            for message in ("", "phishguard", "ünïcødé ✓|" * 50):
                with self.subTest(length=len(message)):
                    sql = connection.execute(text("SELECT phishguard_keys.mac(:k, :m)"),
                                             {"k": pg.TEST_IDENTITY_KEY_ID, "m": message}).scalar_one()
                    self.assertEqual(sql, hmac.new(key, message.encode(), hashlib.sha256).hexdigest())
            self.assertIsNone(connection.execute(text("SELECT phishguard_keys.mac('nobody', 'x')")).scalar())

    def test_an_assertion_signed_in_python_verifies_in_sql(self) -> None:
        signer = pg.identity_signer()
        with attacker().connect() as connection, connection.begin():
            bound = binding(connection)
            connection.execute(BIND_CONTEXT, context("", "", "standard", signer.assertion(bound, "", "", "standard")))
            self.assertEqual(connection.execute(text("SELECT phishguard_rls.assertion_state()")).scalar(), "valid")
        # The message layout, spelled out once.
        expected = canonical([ASSERTION_DOMAIN, signer.key_id, str(bound.backend_pid), str(bound.transaction_start_us),
                              "", "", "standard"])
        mac = hmac.new(parse_key(pg.TEST_IDENTITY_KEY), expected.encode(), hashlib.sha256).hexdigest()
        self.assertEqual(signer.assertion(bound, "", "", "standard"), f"{signer.key_id}:{mac}")

    def test_the_signer_never_shows_its_key(self) -> None:
        signer = pg.identity_signer()
        self.assertNotIn(pg.TEST_IDENTITY_KEY, repr(signer))
        self.assertNotIn(parse_key(pg.TEST_IDENTITY_KEY).hex(), repr(signer))


# -- the application without (or with the wrong) key ------------------------------------------------------------


class _NoKeyConfig(pg.AuthTestConfig):
    DB_IDENTITY_KEY = None


class _WrongKeyConfig(pg.AuthTestConfig):
    DB_IDENTITY_KEY = secrets.token_urlsafe(32)  # right key ID, wrong key


class _NoKeyWorkspaceConfig(_NoKeyConfig):
    AUTH_ENABLED = False


class _PostureConfig(pg.AuthTestConfig):
    DB_REQUIRE_ROW_SECURITY = True


@requires_runtime_role
@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestFailClosed(IdentityTestCase):
    def test_without_the_right_key_nothing_is_created_or_revealed(self) -> None:
        owner = self.browser()
        self.assertEqual(owner.register("owner@example.com").status_code, 201)
        record = owner.post("/api/analyze", {"message": pg.PHISHING_MESSAGE}).get_json()["id"]
        token = owner.session_token()
        before = pg.scalar(IDENTITY_SNAPSHOT)
        for config in (_NoKeyConfig, _WrongKeyConfig):
            with self.subTest(config=config.__name__):
                self.use_config(config)
                browser = self.browser()
                response = browser.register("someone@example.com")
                self.assertEqual(response.status_code, 503, response.get_json())
                self.assertEqual(response.get_json()["error"]["code"], "STORAGE_UNAVAILABLE")
                self.assertEqual(browser.login("owner@example.com").status_code, 503)
                # A valid cookie: the session resolves (reads need no key), the data does not.
                self.client_with_cookie = self.app.test_client()
                self.client_with_cookie.set_cookie("phishguard_session", token)
                listing = self.client_with_cookie.get("/api/history")
                self.assertNotIn(record, str(listing.get_json()))
        self.assertEqual(pg.scalar(IDENTITY_SNAPSHOT), before)

    def test_a_keyless_workspace_reads_and_writes_nothing(self) -> None:
        legacy = classify_message("Stored before: verify your password now.")
        pg.add_legacy_record(legacy)  # signed with the right key, as the workspace once did
        self.use_config(_NoKeyWorkspaceConfig)
        client = self.app.test_client()
        # The analysis itself is still answered; storing it is refused by the database.
        response = client.post("/api/analyze", json={"message": pg.BENIGN_MESSAGE})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(pg.scalar("SELECT count(*) FROM analyses"), 1)
        listing = client.get("/api/history")
        self.assertNotIn(legacy.id, str(listing.get_json()))

    def test_readiness_reports_the_key_state(self) -> None:
        for config, state, status in ((_PostureConfig, "enforced", 200),
                                      (type("P", (_PostureConfig,), {"DB_IDENTITY_KEY": None}), "no_key", 503),
                                      (type("P", (_PostureConfig,), {"DB_IDENTITY_KEY": _WrongKeyConfig.DB_IDENTITY_KEY}),
                                       "key_mismatch", 503),
                                      (type("P", (_PostureConfig,), {"DB_IDENTITY_KEY_ID": "unknown"}),
                                       "key_not_installed", 503)):
            with self.subTest(state=state):
                self.use_config(config)
                ready = self.app.test_client().get("/health/ready")
                self.assertEqual(ready.get_json()["checks"]["identity_trust"], state)
                self.assertEqual(ready.status_code, status)


# -- key management ------------------------------------------------------------------------------------------


class _OperatorConfig(pg.AuthTestConfig):
    pass


class _RotatedConfig(pg.AuthTestConfig):
    DB_IDENTITY_KEY = secrets.token_urlsafe(48)
    DB_IDENTITY_KEY_ID = "test-2"


class _RuntimeAsOperatorConfig(pg.AuthTestConfig):
    MIGRATION_DATABASE_URL = pg.RUNTIME_DATABASE_URL


@requires_runtime_role
@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestKeyManagement(IdentityTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.addCleanup(pg.install_test_key)  # back to exactly this run's key

    def cli(self, *args: str):
        return self.app.test_cli_runner().invoke(args=list(args))

    def test_rotation_without_downtime(self) -> None:
        alice = self.user("alice@example.com")
        self.assertEqual(self.cli("db", "identity-key", "status").exit_code, 0)

        self.use_config(_RotatedConfig)
        result = self.cli("db", "identity-key", "install")
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertNotIn(_RotatedConfig.DB_IDENTITY_KEY, result.output)
        # Both keys verify now: the old deployment and the new one overlap safely.
        self.assertEqual(self.browser().register("new-key@example.com").status_code, 201)
        self.assertEqual(alice.post("/api/analyze", {"message": pg.BENIGN_MESSAGE}).status_code, 200)

        retired = self.cli("db", "identity-key", "retire", pg.TEST_IDENTITY_KEY_ID)
        self.assertEqual(retired.exit_code, 0, retired.output)
        status = self.cli("db", "identity-key", "status")
        self.assertEqual(status.exit_code, 0, status.output)
        self.assertIn("test-2\tactive", status.output)
        self.assertIn(f"{pg.TEST_IDENTITY_KEY_ID}\tretired", status.output)
        self.assertNotIn(_RotatedConfig.DB_IDENTITY_KEY, status.output)

        self.use_config(pg.AuthTestConfig)  # a straggler still on the retired key fails closed
        self.assertEqual(self.browser().register("old-key@example.com").status_code, 503)
        reinstall = self.cli("db", "identity-key", "install")  # key IDs are never reused
        self.assertNotEqual(reinstall.exit_code, 0)
        self.assertIn("already exists", reinstall.output)

    def test_the_last_active_key_is_not_retired_by_accident(self) -> None:
        result = self.cli("db", "identity-key", "retire", pg.TEST_IDENTITY_KEY_ID)
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("last active key", result.output)
        self.assertEqual(pg.scalar("SELECT count(*) FROM phishguard_keys.identity_keys WHERE retired_at IS NULL"), 1)

    def test_key_commands_need_the_owner(self) -> None:
        self.use_config(_RuntimeAsOperatorConfig)
        for args in (("db", "identity-key", "status"), ("db", "identity-key", "install")):
            with self.subTest(args=args):
                result = self.cli(*args)
                self.assertNotEqual(result.exit_code, 0)
                self.assertIn("schema owner", result.output)

    def test_status_says_when_the_configured_key_differs(self) -> None:
        self.use_config(_WrongKeyConfig)
        result = self.cli("db", "identity-key", "status")
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("DIFFERS", result.output)
        self.assertNotIn(_WrongKeyConfig.DB_IDENTITY_KEY, result.output)

    def test_account_commands_run_as_the_owner_only(self) -> None:
        self.use_config(_RuntimeAsOperatorConfig)
        refused = self.app.test_cli_runner().invoke(args=["users", "list"])
        self.assertNotEqual(refused.exit_code, 0)
        self.assertIn("schema owner", refused.output)

        self.use_config(_OperatorConfig)
        runner = self.app.test_cli_runner()
        created = runner.invoke(args=["users", "create-admin", "--email", "ops@example.com", "--password-stdin"],
                                input=pg.PASSWORD + "\n")
        self.assertEqual(created.exit_code, 0, created.output)
        self.user("worker@example.com")
        promoted = runner.invoke(args=["users", "set-role", "worker@example.com", "analyst"])
        self.assertEqual(promoted.exit_code, 0, promoted.output)
        self.assertEqual(pg.scalar("SELECT role FROM users WHERE email = 'worker@example.com'"), "analyst")
        last = runner.invoke(args=["users", "suspend", "ops@example.com"])
        self.assertNotEqual(last.exit_code, 0)
        self.assertIn("At least one active administrator must remain", last.output)
