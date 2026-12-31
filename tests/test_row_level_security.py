"""PostgreSQL row-level security, attacked with the real runtime role (opt-in).

Needs TEST_DATABASE_URL (schema owner) *and* TEST_RUNTIME_DATABASE_URL (the
restricted runtime role on the same database). Every protection below is
demonstrated on the runtime role's own connections -- never with the owner
or a superuser, which would prove nothing.

What is covered:

* the deployment posture: no superuser/BYPASSRLS, RLS forced, read+append
  privileges only, nothing to create, alter or grant;
* identity isolation with direct SQL that has no ownership filter at all,
  including missing, malformed, mismatched, revoked and expired contexts;
* attacks: foreign-owner inserts, updates, deletes, truncation, evidence
  attached to someone else's analysis, owner-only modes, COPY, pg_stats;
* role separation: user, analyst, admin; explicit admin elevation only; the
  aggregate function for analysts; a demotion counting immediately;
* privilege escalation attempts on policies, ownership, roles and functions;
* pooling: one physical connection reused across identities, rollbacks and
  exceptions, a planted session-level setting;
* concurrency: many identities sharing a small pool at once;
* the application on top: workspace mode, purge, readiness, global
  statistics equal to the per-row queries.

Passing runs show these behaviours for the cases exercised; they are not a
proof that no other path exists. docs/SECURITY.md lists what RLS does not
protect against (arbitrary SQL as the runtime role, a compromised owner).
"""

from __future__ import annotations

import os
import threading
import unittest
import uuid
from datetime import datetime, time, timedelta, timezone
from typing import Any
from unittest.mock import patch

import pg_support as pg
from pg_support import IdentityTestCase, requires_runtime_role
from sqlalchemy import create_engine, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import DBAPIError
from sqlalchemy.pool import NullPool

from app import create_app
from app.db import history_repository as repository
from app.db.assertions import TRANSACTION_BINDING, TransactionBinding
from app.db.context import ANONYMOUS, BIND_CONTEXT, DatabaseIdentity
from app.db.engine import Database
from app.db.history_repository import PostgresHistoryStore
from app.db.models import Analysis
from app.services.history_service import EVERYONE, UNOWNED, OwnerScope
from app.services.threat_classifier import classify_message
from app.utils.errors import DatabaseAccessDenied, StorageUnavailableError

LINK_MESSAGE = "Your parcel is held. Pay the fee at http://dhl-parcel-fee.top/pay?id=8812 within 24 hours."
INSUFFICIENT_PRIVILEGE = "42501"
HISTORY_TABLES = ("analyses", "url_findings", "detection_indicators")

_runtime_engine: Engine | None = None


def setUpModule() -> None:
    if pg.TEST_DATABASE_URL and pg.RUNTIME_DATABASE_URL:
        pg.reset_schema()


def tearDownModule() -> None:
    global _runtime_engine
    if _runtime_engine is not None:
        _runtime_engine.dispose()
        _runtime_engine = None
    pg.dispose()


def runtime_engine() -> Engine:
    """Raw connections as the runtime role: no application hooks, no implicit context."""
    global _runtime_engine
    if _runtime_engine is None:
        pg.check_test_database_urls()
        _runtime_engine = create_engine(pg.RUNTIME_DATABASE_URL, poolclass=NullPool, hide_parameters=True)
    return _runtime_engine


def bind(connection, context: dict[str, str]) -> None:
    """Bind ``context`` the way the application does: signed with this run's key.

    Since migration 0004 the database ignores an unsigned context (that attack
    is tested in tests/test_identity_trust.py). These tests check what the
    0003 policies do with a context the application vouches for -- including
    wrong ones (another user's ID, a revoked session, a malformed value): the
    signature proves who bound the context, not that it is right.
    """
    bound = {"assertion": "", **context}
    if not bound["assertion"]:
        pid, started = connection.execute(TRANSACTION_BINDING).one()
        bound["assertion"] = pg.identity_signer().assertion(
            TransactionBinding(pid, started), bound["user_id"], bound["session_id"], bound["access"])
    connection.execute(BIND_CONTEXT, bound)


def as_runtime(sql: str, context: dict[str, str] | None = None, **params: Any):
    """Run ``sql`` as the runtime role, optionally after binding a (signed, possibly wrong) context."""
    with runtime_engine().begin() as connection:
        if context is not None:
            bind(connection, context)
        result = connection.execute(text(sql), params)
        return result.fetchall() if result.returns_rows else result.rowcount


def runtime_ids(context: dict[str, str] | None, table: str = "analyses") -> set[str]:
    column = "id" if table == "analyses" else "analysis_id"
    return {row[0].hex for row in as_runtime(f"SELECT {column} FROM {table}", context)}


def owner_ids(where: str = "true", **params: Any) -> set[str]:
    """Ground truth: the owner in the operator's maintenance context sees every row."""
    with pg.engine().connect() as connection:
        return {row[0].hex for row in connection.execute(text(f"SELECT id FROM analyses WHERE {where}"), params)}


def ctx(user_id: Any = "", session_id: Any = "", access: str = "standard") -> dict[str, str]:
    return {"user_id": str(user_id), "session_id": str(session_id), "access": access, "assertion": ""}


class RowSecurityTestCase(IdentityTestCase):
    """Four accounts with records of their own, plus one legacy (unowned) record."""

    def setUp(self) -> None:
        super().setUp()
        self.alice = self.user("alice@example.com")
        self.bob = self.user("bob@example.com")
        self.ana = self.user("ana@example.com", role="analyst")
        self.adam = self.user("adam@example.com", role="admin")
        self.alice_ids = {
            self.alice.post("/api/analyze", {"message": pg.PHISHING_MESSAGE}).get_json()["id"],
            self.alice.post("/api/url-check", {"url": "http://paypa1-secure-login.top/verify"}).get_json()["id"],
        }
        self.bob_ids = {self.bob.post("/api/analyze", {"message": LINK_MESSAGE}).get_json()["id"]}
        self.ana_ids = {self.ana.post("/api/analyze", {"message": pg.BENIGN_MESSAGE}).get_json()["id"]}
        self.adam_ids = {self.adam.post("/api/url-check", {"url": "https://example.com"}).get_json()["id"]}
        legacy = classify_message("A note written before accounts existed: verify your password now.")
        pg.add_legacy_record(legacy)
        self.legacy_ids = {legacy.id}
        self.all_ids = self.alice_ids | self.bob_ids | self.ana_ids | self.adam_ids | self.legacy_ids
        self.assertEqual(owner_ids(), self.all_ids)

    def identity(self, email: str) -> tuple[uuid.UUID, uuid.UUID]:
        user_id = uuid.UUID(self.user_id(email))
        session_id = pg.scalar(
            "SELECT id FROM user_sessions WHERE user_id = :u AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1",
            u=user_id,
        )
        return user_id, session_id

    def context(self, email: str, access: str = "standard") -> dict[str, str]:
        user_id, session_id = self.identity(email)
        return ctx(user_id, session_id, access)

    def assert_denied(self, sql: str, context: dict[str, str] | None = None, **params: Any) -> None:
        with self.assertRaises(DBAPIError) as caught:
            as_runtime(sql, context, **params)
        self.assertEqual(caught.exception.orig.sqlstate, INSUFFICIENT_PRIVILEGE, str(caught.exception.orig))

    def analysis_owned_by(self, record_id: str) -> str | None:
        owner = pg.scalar("SELECT user_id FROM analyses WHERE id = :id", id=uuid.UUID(record_id))
        return str(owner) if owner else None


# -- the deployment ---------------------------------------------------------------------


@requires_runtime_role
class TestRuntimeRolePosture(unittest.TestCase):
    def runtime_role(self) -> str:
        return as_runtime("SELECT current_user")[0][0]

    def test_runtime_role_is_not_privileged_and_not_the_owner(self) -> None:
        role = self.runtime_role()
        row = pg.scalar(
            "SELECT row(rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolreplication)::text "
            "FROM pg_roles WHERE rolname = :r", r=role,
        )
        self.assertEqual(row, "(f,f,f,f,f)")
        for table in HISTORY_TABLES:
            with self.subTest(table=table):
                self.assertFalse(pg.scalar(
                    "SELECT pg_has_role(:r, relowner, 'MEMBER') FROM pg_class WHERE oid = to_regclass(:t)",
                    r=role, t=f"public.{table}",
                ))

    def test_row_security_is_enabled_and_forced_on_every_history_table(self) -> None:
        for table in HISTORY_TABLES:
            with self.subTest(table=table):
                self.assertEqual(pg.scalar(
                    "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid = to_regclass(:t)",
                    t=f"public.{table}",
                ), True)

    def test_history_is_read_and_append_only_for_the_runtime_role(self) -> None:
        role = self.runtime_role()
        for table in HISTORY_TABLES:
            for privilege, expected in (("SELECT", True), ("INSERT", True), ("UPDATE", False), ("DELETE", False),
                                        ("TRUNCATE", False), ("REFERENCES", False), ("TRIGGER", False)):
                with self.subTest(table=table, privilege=privilege):
                    self.assertEqual(pg.scalar("SELECT has_table_privilege(:r, :t, :p)",
                                               r=role, t=f"public.{table}", p=privilege), expected)
        for privilege, expected in (("SELECT", True), ("INSERT", False), ("DELETE", False), ("UPDATE", False)):
            with self.subTest(table="alembic_version", privilege=privilege):
                self.assertEqual(pg.scalar("SELECT has_table_privilege(:r, 'alembic_version', :p)",
                                           r=role, p=privilege), expected)

    def test_runtime_role_cannot_create_anything(self) -> None:
        role = self.runtime_role()
        self.assertFalse(pg.scalar("SELECT has_schema_privilege(:r, 'public', 'CREATE')", r=role))
        self.assertFalse(pg.scalar("SELECT has_schema_privilege(:r, 'phishguard_rls', 'CREATE')", r=role))
        self.assertFalse(pg.scalar("SELECT has_database_privilege(:r, current_database(), 'CREATE')", r=role))
        self.assertFalse(pg.scalar("SELECT has_database_privilege(:r, current_database(), 'TEMP')", r=role))

    def test_future_tables_start_read_only_for_the_runtime_role(self) -> None:
        role = self.runtime_role()
        acl = pg.scalar(
            "SELECT array_to_string(defaclacl, ',') FROM pg_default_acl "
            "WHERE defaclobjtype = 'r' AND defaclnamespace = 'public'::regnamespace"
        )
        self.assertIn(f"{role}=r/", acl)
        self.assertNotIn(f"{role}=ar", acl)

    def test_functions_are_hardened(self) -> None:
        with pg.engine().connect() as connection:
            rows = connection.execute(text(
                "SELECT p.proname, p.prosecdef, p.proconfig, "
                "has_function_privilege('public', p.oid, 'EXECUTE') AS public_execute "
                "FROM pg_proc p WHERE p.pronamespace = 'phishguard_rls'::regnamespace"
            )).fetchall()
        self.assertEqual(
            {row.proname for row in rows},
            {"context_user", "context_session", "context_access", "context_is_anonymous",
             "verified_user", "verified_role", "global_statistics",
             "assertion_valid", "assertion_state", "soc_incident_guard",
             "soc_incident_append_event"},  # migrations 0004 and 0007
        )
        for row in rows:
            with self.subTest(function=row.proname):
                # Only the aggregate function, the two assertion checks, and the
                # SOC append trigger (which writes protected events) run with owner rights.
                self.assertEqual(row.prosecdef,
                                 row.proname in ("global_statistics", "assertion_valid", "assertion_state",
                                                 "soc_incident_append_event"))
                self.assertIn("search_path=pg_catalog, pg_temp", row.proconfig)
                self.assertFalse(row.public_execute)
                if row.proname in ("soc_incident_guard", "soc_incident_append_event"):
                    self.assertFalse(pg.scalar("SELECT has_function_privilege(:role, :fn, 'EXECUTE')",
                                               role=self.runtime_role(), fn=f"phishguard_rls.{row.proname}()"))

    def test_the_application_reports_the_posture(self) -> None:
        runtime = Database(pg.RUNTIME_DATABASE_URL, identity_signer=pg.identity_signer(), pool_size=1, max_overflow=0)
        owner = Database(pg.TEST_DATABASE_URL, pool_size=1, max_overflow=0)
        try:
            self.assertEqual(runtime.row_security_state(), "enforced")
            self.assertEqual(owner.row_security_state(), "weak")  # the owner can switch RLS off
        finally:
            runtime.dispose()
            owner.dispose()


# -- identity isolation -----------------------------------------------------------------------


@requires_runtime_role
@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestIdentityIsolation(RowSecurityTestCase):
    def test_each_user_sees_exactly_their_own_records_without_any_filter(self) -> None:
        self.assertEqual(runtime_ids(self.context("alice@example.com")), self.alice_ids)
        self.assertEqual(runtime_ids(self.context("bob@example.com")), self.bob_ids)
        self.assertEqual(runtime_ids(self.context("ana@example.com")), self.ana_ids)

    def test_evidence_follows_its_analysis(self) -> None:
        alice = self.context("alice@example.com")
        for table in ("url_findings", "detection_indicators"):
            with self.subTest(table=table):
                visible = runtime_ids(alice, table)
                self.assertTrue(visible)
                self.assertLessEqual(visible, self.alice_ids)
        bob_findings = runtime_ids(self.context("bob@example.com"), "url_findings")
        self.assertEqual(bob_findings, self.bob_ids)

    def test_no_context_sees_nothing(self) -> None:
        for table in HISTORY_TABLES:
            with self.subTest(table=table):
                self.assertEqual(as_runtime(f"SELECT count(*) FROM {table}")[0][0], 0)
                self.assertEqual(as_runtime(f"SELECT count(*) FROM {table}", ctx())[0][0], 0)

    def test_malformed_contexts_fail_closed(self) -> None:
        user_id, session_id = self.identity("alice@example.com")
        forged = (
            ctx("not-a-uuid", session_id),
            ctx(str(user_id).upper(), session_id),
            ctx(user_id, str(session_id).upper()),
            ctx(uuid.UUID(int=0), session_id),
            ctx(f"{user_id}' OR '1'='1", session_id),
            ctx(user_id, ""),
            ctx("", session_id),
            ctx(user_id, session_id, access=""),
            ctx(user_id, session_id, access="STANDARD"),
            ctx(user_id, session_id, access="admin"),
            ctx(user_id, session_id, access="standard; history_all"),
        )
        for context in forged:
            with self.subTest(context=context):
                self.assertEqual(runtime_ids(context), set())

    def test_naming_another_user_needs_their_live_session(self) -> None:
        alice_user, alice_session = self.identity("alice@example.com")
        bob_user, bob_session = self.identity("bob@example.com")
        self.assertEqual(runtime_ids(ctx(bob_user, alice_session)), set())   # my session, their ID
        self.assertEqual(runtime_ids(ctx(alice_user, bob_session)), set())   # their session, my ID
        self.assertEqual(runtime_ids(ctx(bob_user, uuid.uuid4())), set())    # a guessed session

    def test_revoked_expired_and_suspended_identities_see_nothing(self) -> None:
        alice = self.context("alice@example.com")
        bob = self.context("bob@example.com")
        ana = self.context("ana@example.com")
        pg.execute("UPDATE user_sessions SET revoked_at = now(), revoked_reason = 'logout' WHERE id = :s",
                   s=uuid.UUID(alice["session_id"]))
        pg.execute("UPDATE user_sessions SET created_at = now() - interval '2 days', "
                   "expires_at = now() - interval '1 second' WHERE id = :s", s=uuid.UUID(bob["session_id"]))
        pg.execute("UPDATE users SET status = 'suspended' WHERE email = 'ana@example.com'")
        for context in (alice, bob, ana):
            with self.subTest(user=context["user_id"]):
                self.assertEqual(runtime_ids(context), set())

    def test_the_api_isolates_users_through_the_runtime_role(self) -> None:
        self.assertEqual({item["id"] for item in self.alice.get("/api/history").get_json()["results"]}, self.alice_ids)
        self.assertEqual({item["id"] for item in self.bob.get("/api/history").get_json()["results"]}, self.bob_ids)
        for record_id in self.bob_ids | self.legacy_ids:
            self.assertEqual(self.alice.get(f"/api/history/{record_id}").status_code, 404)


# -- direct SQL attacks -----------------------------------------------------------------------


_INSERT = (
    "INSERT INTO analyses (id, analysis_type, input_text, score, risk_level, ai_status, engine_version, "
    "result, user_id) VALUES (:id, 'message', 'forged', 1, 'LOW', 'not_configured', 'v', '{}', :owner)"
)


@requires_runtime_role
@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestDirectSqlAttacks(RowSecurityTestCase):
    def test_inserting_for_someone_else_or_for_nobody_is_refused(self) -> None:
        alice = self.context("alice@example.com")
        bob_user = uuid.UUID(self.user_id("bob@example.com"))
        self.assert_denied(_INSERT, alice, id=uuid.uuid4(), owner=bob_user)
        self.assert_denied(_INSERT, alice, id=uuid.uuid4(), owner=None)        # a fake "legacy" record
        self.assert_denied(_INSERT, None, id=uuid.uuid4(), owner=None)         # no context at all
        self.assert_denied(_INSERT, ctx(access="workspace") | {"user_id": alice["user_id"]},
                           id=uuid.uuid4(), owner=None)
        own = uuid.uuid4()
        as_runtime(_INSERT, alice, id=own, owner=uuid.UUID(alice["user_id"]))  # but writing your own works
        self.assertEqual(self.analysis_owned_by(own.hex), alice["user_id"])
        self.assertEqual(owner_ids(), self.all_ids | {own.hex})

    def test_evidence_cannot_be_attached_to_someone_elses_analysis(self) -> None:
        alice = self.context("alice@example.com")
        bob_record = uuid.UUID(next(iter(self.bob_ids)))
        self.assert_denied(
            "INSERT INTO url_findings (analysis_id, position, url, hostname, score, risk_level, classification, "
            "confidence) VALUES (:a, 9, 'http://x.test', 'x.test', 1, 'LOW', 'UNKNOWN', 'low')", alice, a=bob_record,
        )
        self.assert_denied(
            "INSERT INTO detection_indicators (analysis_id, category, code) VALUES (:a, 'keyword', 'x')",
            alice, a=bob_record,
        )

    def test_history_can_never_be_changed_or_deleted_by_the_runtime_role(self) -> None:
        alice = self.context("alice@example.com")
        own = uuid.UUID(next(iter(self.alice_ids)))
        others = uuid.UUID(next(iter(self.bob_ids)))
        for record in (own, others):
            with self.subTest(record=record.hex):
                self.assert_denied("UPDATE analyses SET score = 0 WHERE id = :id", alice, id=record)
                self.assert_denied("UPDATE analyses SET user_id = :u WHERE id = :id", alice, id=record,
                                   u=uuid.UUID(alice["user_id"]))
                self.assert_denied("DELETE FROM analyses WHERE id = :id", alice, id=record)
        for table in HISTORY_TABLES:
            with self.subTest(table=table):
                self.assert_denied(f"DELETE FROM {table}", alice)
                self.assert_denied(f"TRUNCATE {table}", alice)  # TRUNCATE would bypass RLS: no privilege at all
        self.assertEqual(owner_ids(), self.all_ids)

    def test_legacy_records_stay_hidden_from_users_and_analysts(self) -> None:
        for email in ("alice@example.com", "ana@example.com"):
            for access in ("standard", "history_all", "history_legacy", "workspace"):
                with self.subTest(email=email, access=access):
                    self.assertEqual(runtime_ids(self.context(email, access)) & self.legacy_ids, set())

    def test_owner_only_modes_give_the_runtime_role_nothing(self) -> None:
        for access in ("maintenance", "aggregate"):
            with self.subTest(access=access):
                self.assertEqual(runtime_ids(ctx(access=access)), set())
                self.assertEqual(runtime_ids(self.context("alice@example.com", access)), self.alice_ids)
                self.assert_denied("DELETE FROM analyses", ctx(access=access))
                self.assert_denied(_INSERT, ctx(access=access), id=uuid.uuid4(), owner=None)

    def test_copy_obeys_the_policies(self) -> None:
        alice = self.context("alice@example.com")
        with runtime_engine().begin() as connection:
            bind(connection, alice)
            cursor = connection.connection.driver_connection.cursor()
            with cursor.copy("COPY analyses (id) TO STDOUT") as copy:
                copied = {uuid.UUID(row[0]).hex for row in copy.rows()}
        self.assertEqual(copied, self.alice_ids)

    def test_planner_statistics_do_not_leak_values(self) -> None:
        with pg.engine().begin() as connection:
            connection.execute(text("ANALYZE analyses, url_findings, detection_indicators"))
        leaked = as_runtime(
            "SELECT count(*) FROM pg_stats WHERE schemaname = 'public' "
            "AND tablename IN ('analyses', 'url_findings', 'detection_indicators')",
            self.context("alice@example.com"),
        )[0][0]
        self.assertEqual(leaked, 0)

    def test_a_query_with_no_ownership_filter_is_still_scoped(self) -> None:
        """The case RLS exists for: application code that forgets the WHERE clause."""
        user_id, session_id = self.identity("bob@example.com")
        database = Database(pg.RUNTIME_DATABASE_URL, identity_signer=pg.identity_signer(), pool_size=1, max_overflow=0,
                            identity_provider=lambda: DatabaseIdentity.signed_in(user_id, session_id))
        try:
            with database.session(read_only=True) as session:
                unfiltered = {row.hex for row in session.scalars(select(Analysis.id))}
            store = PostgresHistoryStore(database)
            everyone, total = store.query(owner=EVERYONE)              # a wrong scope from buggy code
            someone_else = store.query(owner=OwnerScope.owned_by(uuid.UUID(self.user_id("alice@example.com"))))
            with self.assertRaises(DatabaseAccessDenied):
                store.stats(owner=EVERYONE)                             # not an analyst
        finally:
            database.dispose()
        self.assertEqual(unfiltered, self.bob_ids)
        self.assertEqual({item.id for item in everyone}, self.bob_ids)
        self.assertEqual(total, len(self.bob_ids))
        self.assertEqual(someone_else, ([], 0))


# -- role separation ----------------------------------------------------------------------------


@requires_runtime_role
@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestRoleSeparation(RowSecurityTestCase):
    def statistics(self, context: dict[str, str]) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        return as_runtime("SELECT phishguard_rls.global_statistics(:a, :b)", context,
                          a=now - timedelta(days=14), b=now + timedelta(days=1))[0][0]

    def test_administrators_get_no_implicit_wide_access(self) -> None:
        self.assertEqual(runtime_ids(self.context("adam@example.com")), self.adam_ids)

    def test_administrators_widen_access_only_when_they_ask(self) -> None:
        self.assertEqual(runtime_ids(self.context("adam@example.com", "history_all")), self.all_ids)
        self.assertEqual(runtime_ids(self.context("adam@example.com", "history_legacy")),
                         self.adam_ids | self.legacy_ids)
        findings = runtime_ids(self.context("adam@example.com", "history_all"), "url_findings")
        with pg.engine().connect() as connection:
            every_finding = {row[0].hex for row in connection.execute(text("SELECT analysis_id FROM url_findings"))}
        self.assertEqual(findings, every_finding)

    def test_analysts_and_users_get_no_row_access_beyond_their_own(self) -> None:
        for email, own in (("ana@example.com", self.ana_ids), ("alice@example.com", self.alice_ids)):
            for access in ("history_all", "history_legacy"):
                with self.subTest(email=email, access=access):
                    self.assertEqual(runtime_ids(self.context(email, access)), own)

    def test_organization_wide_counts_need_an_analyst_and_hold_no_content(self) -> None:
        for context in (None, ctx(), self.context("alice@example.com"), ctx(access="aggregate"),
                        self.context("alice@example.com", "aggregate")):
            with self.subTest(context=context):
                with self.assertRaises(DBAPIError) as caught:
                    self.statistics(context)  # type: ignore[arg-type]
                self.assertEqual(caught.exception.orig.sqlstate, INSUFFICIENT_PRIVILEGE)
        for email in ("ana@example.com", "adam@example.com"):
            with self.subTest(email=email):
                stats = self.statistics(self.context(email))
                self.assertEqual(set(stats), {"levels", "timeline", "patterns", "signals", "classifications"})
                self.assertEqual(sum(row[2] for row in stats["levels"]), len(self.all_ids))
                serialized = str(stats)
                for secret in ("paypa1-secure-login", "dhl-parcel-fee", "quarterly report", "verify your password",
                               *self.all_ids):
                    self.assertNotIn(secret, serialized)

    def test_the_aggregate_mode_ends_with_the_function(self) -> None:
        ana = self.context("ana@example.com")
        now = datetime.now(timezone.utc)
        with runtime_engine().begin() as connection:
            bind(connection, ana)
            connection.execute(text("SELECT phishguard_rls.global_statistics(:a, :b)"),
                               {"a": now - timedelta(days=1), "b": now})
            self.assertEqual(connection.execute(text("SELECT current_setting('phishguard.access')")).scalar(),
                             "standard")
            ids = {row[0].hex for row in connection.execute(text("SELECT id FROM analyses"))}
        self.assertEqual(ids, self.ana_ids)

    def test_a_demotion_counts_at_the_very_next_statement(self) -> None:
        admin_all = self.context("adam@example.com", "history_all")
        with runtime_engine().connect() as connection:
            with connection.begin():
                bind(connection, admin_all)
                self.assertEqual(connection.execute(text("SELECT count(*) FROM analyses")).scalar(),
                                 len(self.all_ids))
            pg.execute("UPDATE users SET role = 'user' WHERE email = 'adam@example.com'")
            with connection.begin():
                bind(connection, admin_all)
                remaining = {row[0].hex for row in connection.execute(text("SELECT id FROM analyses"))}
        self.assertEqual(remaining, self.adam_ids)

    def test_the_api_keeps_analysts_to_counts(self) -> None:
        counts = self.ana.get("/api/stats?scope=all")
        self.assertEqual(counts.status_code, 200)
        self.assertEqual(counts.get_json()["total_analyzed"], len(self.all_ids))
        self.assertEqual(self.ana.get("/api/history?scope=all").status_code, 403)
        for record_id in self.alice_ids | self.legacy_ids:
            self.assertEqual(self.ana.get(f"/api/history/{record_id}").status_code, 404)

    def test_global_statistics_match_the_per_row_queries(self) -> None:
        """The database function and the SQLAlchemy queries compute the same five aggregates."""
        today = datetime.now(timezone.utc).date()
        start = datetime.combine(today - timedelta(days=13), time.min, tzinfo=timezone.utc)
        end = datetime.combine(today + timedelta(days=1), time.min, tzinfo=timezone.utc)
        owner = Database(pg.TEST_DATABASE_URL, pool_size=1, max_overflow=0)
        user_id, session_id = self.identity("ana@example.com")
        analyst = Database(pg.RUNTIME_DATABASE_URL, identity_signer=pg.identity_signer(), pool_size=1, max_overflow=0,
                           identity_provider=lambda: DatabaseIdentity.signed_in(user_id, session_id))
        try:
            with owner.maintenance_session() as session:
                expected = repository._scoped_statistics(session, [], start, end)
            with analyst.session(read_only=True) as session:
                actual = repository._global_statistics(session, start, end)
        finally:
            owner.dispose()
            analyst.dispose()
        for name in expected._fields:
            with self.subTest(aggregate=name):
                self.assertEqual(sorted(map(tuple, getattr(actual, name)), key=str),
                                 sorted(map(tuple, getattr(expected, name)), key=str))
        self.assertEqual([row[0] for row in actual.patterns], [row[0] for row in expected.patterns])  # same order


# -- privilege escalation --------------------------------------------------------------------------


@requires_runtime_role
@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestPrivilegeEscalation(RowSecurityTestCase):
    def test_the_runtime_role_cannot_switch_off_or_rewrite_the_policies(self) -> None:
        owner = pg.scalar("SELECT tableowner FROM pg_tables WHERE tablename = 'analyses'")
        attempts = (
            "ALTER TABLE analyses DISABLE ROW LEVEL SECURITY",
            "ALTER TABLE analyses NO FORCE ROW LEVEL SECURITY",
            "DROP POLICY analyses_owner_select ON analyses",
            "ALTER POLICY analyses_owner_select ON analyses USING (true)",
            "CREATE POLICY open_door ON analyses FOR SELECT USING (true)",
            "ALTER TABLE analyses OWNER TO CURRENT_USER",
            "ALTER TABLE analyses ADD COLUMN backdoor int",
            "CREATE INDEX ON analyses (score)",
            "LOCK TABLE analyses IN ACCESS EXCLUSIVE MODE",
            "ALTER ROLE CURRENT_USER BYPASSRLS",
            "ALTER ROLE CURRENT_USER SUPERUSER",
            f'SET ROLE "{owner}"',
            f'SET SESSION AUTHORIZATION "{owner}"',
            "CREATE TABLE public.shadow_copy (id uuid)",
            "CREATE SCHEMA shadow",
            "CREATE TEMP TABLE scratch (id uuid)",
            "CREATE OR REPLACE FUNCTION phishguard_rls.verified_role() RETURNS text LANGUAGE sql AS $$ SELECT 'admin' $$",
            "ALTER FUNCTION phishguard_rls.global_statistics(timestamptz, timestamptz) SECURITY INVOKER",
            "ALTER FUNCTION phishguard_rls.verified_user() OWNER TO CURRENT_USER",
            "DROP FUNCTION phishguard_rls.context_access()",
            "SELECT pg_read_file('postgresql.conf')",
        )
        for sql in attempts:
            with self.subTest(sql=sql):
                self.assert_denied(sql, self.context("adam@example.com"))
        self.assertEqual(pg.scalar("SELECT count(*) FROM pg_policies WHERE tablename = 'analyses'"), 10)

    def test_granting_itself_more_has_no_effect(self) -> None:
        role = as_runtime("SELECT current_user")[0][0]
        as_runtime(f"GRANT UPDATE, DELETE, TRUNCATE ON analyses TO {role}")  # PostgreSQL only warns
        for privilege in ("UPDATE", "DELETE", "TRUNCATE"):
            self.assertFalse(pg.scalar("SELECT has_table_privilege(:r, 'analyses', :p)", r=role, p=privilege))

    def test_the_audit_trail_cannot_be_rewritten(self) -> None:
        before = pg.scalar("SELECT count(*) FROM audit_events")
        for sql in ("UPDATE audit_events SET action = 'auth.login'", "DELETE FROM audit_events",
                    "TRUNCATE audit_events"):
            with self.subTest(sql=sql):
                self.assert_denied(sql, self.context("adam@example.com"))
        self.assertEqual(pg.scalar("SELECT count(*) FROM audit_events"), before)


# -- connection pooling ------------------------------------------------------------------------------


class _Switchable:
    def __init__(self) -> None:
        self.identity: DatabaseIdentity = ANONYMOUS

    def __call__(self) -> DatabaseIdentity:
        return self.identity


@requires_runtime_role
@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestConnectionPooling(RowSecurityTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.provider = _Switchable()
        # One physical connection: every transaction below reuses it.
        self.database = Database(pg.RUNTIME_DATABASE_URL, identity_signer=pg.identity_signer(), pool_size=1, max_overflow=0,
                                 identity_provider=self.provider)
        self.addCleanup(self.database.dispose)

    def signed_in(self, email: str) -> DatabaseIdentity:
        return DatabaseIdentity.signed_in(*self.identity(email))

    def visible(self, **session_options: Any) -> tuple[int, set[str]]:
        with self.database.session(**session_options) as session:
            pid = session.execute(text("SELECT pg_backend_pid()")).scalar_one()
            ids = {row[0].hex for row in session.execute(text("SELECT id FROM analyses"))}
        return pid, ids

    def leftover_settings(self) -> tuple[str, ...]:
        with self.database.engine.connect() as connection:
            return tuple(connection.execute(text(
                "SELECT coalesce(current_setting('phishguard.user_id', true), ''), "
                "coalesce(current_setting('phishguard.session_id', true), ''), "
                "coalesce(current_setting('phishguard.access', true), '')"
            )).one())

    def test_the_next_identity_on_the_same_connection_sees_only_its_own(self) -> None:
        self.provider.identity = self.signed_in("alice@example.com")
        first_pid, alice = self.visible()
        self.provider.identity = self.signed_in("bob@example.com")
        second_pid, bob = self.visible(read_only=True)
        self.provider.identity = ANONYMOUS
        third_pid, anonymous = self.visible()
        self.assertEqual(first_pid, second_pid)
        self.assertEqual(second_pid, third_pid)
        self.assertEqual((alice, bob, anonymous), (self.alice_ids, self.bob_ids, set()))

    def test_the_context_ends_with_the_transaction(self) -> None:
        self.provider.identity = self.signed_in("adam@example.com")
        self.assertEqual(self.visible(elevation="all")[1], self.all_ids)
        self.assertEqual(self.leftover_settings(), ("", "", ""))

    def test_rollbacks_and_exceptions_leave_nothing_behind(self) -> None:
        self.provider.identity = self.signed_in("adam@example.com")
        with self.assertRaises(RuntimeError):
            with self.database.session(elevation="all") as session:
                self.assertEqual(len(session.execute(text("SELECT id FROM analyses")).all()), len(self.all_ids))
                raise RuntimeError("request failed half-way")
        with self.assertRaises(DBAPIError):
            with self.database.session() as session:
                session.execute(text("SELECT 1/0"))
        self.assertEqual(self.leftover_settings(), ("", "", ""))
        self.provider.identity = ANONYMOUS
        self.assertEqual(self.visible()[1], set())

    def test_a_planted_session_level_identity_does_not_reach_application_transactions(self) -> None:
        user_id, session_id = self.identity("adam@example.com")
        with self.database.engine.connect() as connection:
            connection.execute(text(
                "SELECT set_config('phishguard.user_id', :u, false), set_config('phishguard.session_id', :s, false), "
                "set_config('phishguard.access', 'history_all', false)"
            ), {"u": str(user_id), "s": str(session_id)})
            connection.commit()
        self.provider.identity = self.signed_in("bob@example.com")
        self.assertEqual(self.visible()[1], self.bob_ids)
        self.provider.identity = ANONYMOUS
        self.assertEqual(self.visible()[1], set())

    def test_a_revoked_session_loses_access_mid_request(self) -> None:
        identity = self.signed_in("alice@example.com")
        self.provider.identity = identity  # resolved at the start of the request
        self.assertEqual(self.visible()[1], self.alice_ids)
        pg.execute("UPDATE user_sessions SET revoked_at = now(), revoked_reason = 'admin_revoked' WHERE id = :s",
                   s=identity.session_id)
        self.assertEqual(self.visible()[1], set())  # the next transaction of the same request


# -- concurrency --------------------------------------------------------------------------------------


@requires_runtime_role
@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestConcurrentIdentities(RowSecurityTestCase):
    ROUNDS = 25

    def test_many_identities_share_a_small_pool_without_crossing(self) -> None:
        local = threading.local()
        database = Database(pg.RUNTIME_DATABASE_URL, identity_signer=pg.identity_signer(), pool_size=3, max_overflow=0, pool_timeout=30,
                            identity_provider=lambda: getattr(local, "identity", ANONYMOUS))
        self.addCleanup(database.dispose)
        admin = DatabaseIdentity.signed_in(*self.identity("adam@example.com"))
        workers = (
            (DatabaseIdentity.signed_in(*self.identity("alice@example.com")), None, self.alice_ids, False),
            (DatabaseIdentity.signed_in(*self.identity("bob@example.com")), None, self.bob_ids, False),
            (DatabaseIdentity.signed_in(*self.identity("ana@example.com")), "all", self.ana_ids, False),
            (admin, None, self.adam_ids, False),
            (admin, "all", self.all_ids, False),
            (admin, "unowned", self.adam_ids | self.legacy_ids, False),
            (ANONYMOUS, "all", set(), False),
            (DatabaseIdentity.signed_in(*self.identity("bob@example.com")), None, self.bob_ids, True),
        )
        barrier = threading.Barrier(len(workers))
        failures: list[str] = []
        served: dict[int, set[DatabaseIdentity]] = {}
        lock = threading.Lock()

        def run(identity: DatabaseIdentity, elevation: str | None, expected: set[str], fail: bool) -> None:
            local.identity = identity
            try:
                barrier.wait(timeout=30)
                for round_number in range(self.ROUNDS):
                    try:
                        with database.session(read_only=True, elevation=elevation) as session:
                            pid = session.execute(text("SELECT pg_backend_pid()")).scalar_one()
                            seen = {row[0].hex for row in session.execute(text("SELECT id FROM analyses"))}
                            if fail and round_number % 2:
                                raise RuntimeError("rolled back on purpose")
                    except RuntimeError:
                        continue
                    with lock:
                        served.setdefault(pid, set()).add(identity)
                    if seen != expected:
                        failures.append(f"{identity} {elevation}: saw {len(seen)} rows, expected {len(expected)}")
            except BaseException as exc:  # noqa: BLE001 -- reported below
                failures.append(repr(exc))

        threads = [threading.Thread(target=run, args=worker) for worker in workers]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=180)
        self.assertEqual(failures, [])
        self.assertLessEqual(len(served), 3)
        self.assertTrue(any(len(identities) > 1 for identities in served.values()),
                        "connections were not shared between identities")

    def test_concurrent_requests_from_different_users_stay_isolated(self) -> None:
        browsers = ((self.alice, self.alice_ids), (self.bob, self.bob_ids), (self.ana, self.ana_ids),
                    (self.adam, self.adam_ids))
        barrier = threading.Barrier(len(browsers))
        failures: list[str] = []

        def run(browser, expected: set[str]) -> None:
            try:
                barrier.wait(timeout=30)
                for _ in range(10):
                    ids = {item["id"] for item in browser.get("/api/history").get_json()["results"]}
                    if ids != expected:
                        failures.append(f"saw {sorted(ids)}, expected {sorted(expected)}")
            except BaseException as exc:  # noqa: BLE001
                failures.append(repr(exc))

        threads = [threading.Thread(target=run, args=pair) for pair in browsers]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=120)
        self.assertEqual(failures, [])


# -- the application on top -----------------------------------------------------------------------


class _WorkspaceConfig(pg.AuthTestConfig):
    AUTH_ENABLED = False


class _ProductionPostureConfig(pg.AuthTestConfig):
    DB_REQUIRE_ROW_SECURITY = True


class _OwnerAppConfig(_ProductionPostureConfig):
    DATABASE_URL = pg.TEST_DATABASE_URL


class _PurgeAsRuntimeConfig(pg.AuthTestConfig):
    MIGRATION_DATABASE_URL = pg.RUNTIME_DATABASE_URL


@requires_runtime_role
@patch.dict(os.environ, {"ANTHROPIC_API_KEY": ""})
class TestApplicationIntegration(RowSecurityTestCase):
    def test_the_local_workspace_sees_unowned_records_only(self) -> None:
        workspace = create_app(_WorkspaceConfig)
        self.addCleanup(workspace.extensions["database"].dispose)
        client = workspace.test_client()
        created = client.post("/api/analyze", json={"message": pg.BENIGN_MESSAGE}).get_json()["id"]
        self.assertIsNone(self.analysis_owned_by(created))
        listed = {item["id"] for item in client.get("/api/history?limit=200").get_json()["results"]}
        self.assertEqual(listed, self.legacy_ids | {created})
        self.assertEqual(client.get("/api/stats").get_json()["total_analyzed"], 2)
        self.assertEqual(workspace.extensions["history_store"].query(owner=UNOWNED)[1], 2)

    def test_the_purge_refuses_the_runtime_role(self) -> None:
        self.use_config(_PurgeAsRuntimeConfig)
        result = self.app.test_cli_runner().invoke(args=["history", "purge", "--older-than-days", "1", "--yes"])
        self.assertNotEqual(result.exit_code, 0)
        self.assertIn("must connect as the schema owner", result.output)
        self.assertEqual(owner_ids(), self.all_ids)

    def test_the_purge_runs_as_the_owner_and_is_audited(self) -> None:
        old = next(iter(self.bob_ids))
        pg.execute("UPDATE analyses SET created_at = now() - interval '400 days' WHERE id = :id", id=uuid.UUID(old))
        runner = self.app.test_cli_runner()
        dry = runner.invoke(args=["history", "purge", "--older-than-days", "30"])
        self.assertIn("Dry run: 1", dry.output)
        self.assertEqual(pg.scalar("SELECT count(*) FROM audit_events WHERE action = 'history.purged'"), 0)
        done = runner.invoke(args=["history", "purge", "--older-than-days", "30", "--yes"])
        self.assertEqual(done.exit_code, 0, done.output)
        self.assertEqual(owner_ids(), self.all_ids - {old})
        details = pg.scalar("SELECT details FROM audit_events WHERE action = 'history.purged'")
        self.assertEqual((details["deleted"], details["retention_days"]), (1, 30))

    def test_readiness_requires_enforced_row_security_when_configured(self) -> None:
        self.use_config(_ProductionPostureConfig)
        ready = self.app.test_client().get("/health/ready")
        self.assertEqual(ready.status_code, 200)
        self.assertEqual(ready.get_json()["checks"]["row_security"], "enforced")
        self.assertEqual(ready.get_json()["checks"]["identity_trust"], "enforced")  # migration 0004

        self.use_config(_OwnerAppConfig)  # a single-role deployment: the owner can switch RLS off
        not_ready = self.app.test_client().get("/health/ready")
        self.assertEqual(not_ready.status_code, 503)
        self.assertEqual(not_ready.get_json(), {
            "status": "not_ready",
            "checks": {"database": "ok", "schema": "ok", "row_security": "weak", "identity_trust": "weak"},
        })

    def test_a_signed_in_deployment_cannot_create_legacy_records(self) -> None:
        store = self.app.extensions["history_store"]
        with self.app.app_context():
            with self.assertRaises(StorageUnavailableError) as caught:
                store.add(classify_message(pg.BENIGN_MESSAGE), owner_id=None)
        self.assertEqual(caught.exception.__cause__.orig.sqlstate, INSUFFICIENT_PRIVILEGE)
        self.assertEqual(owner_ids("user_id IS NULL"), self.legacy_ids)


if __name__ == "__main__":
    unittest.main()
