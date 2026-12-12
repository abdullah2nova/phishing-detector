"""PgBouncer (or another pooler) between the application and PostgreSQL (opt-in).

Not collected by a plain ``pytest`` run (the file name does not start with
``test_``), because ordinary CI fails on any skipped test and these need a
pooler. Run it by naming it: ``pytest tests/pooler_compat.py``.

Runs only when TEST_POOLER_URL names the RUNTIME role on the test database
through a pooler, next to TEST_DATABASE_URL (the owner, connected directly).
TEST_POOLER_MODE says how the pooler hands out server connections:
``transaction`` or ``session``. The CI workflow .github/workflows/pgbouncer.yml
starts a throwaway PgBouncer with a server pool of 2, so clients share
server connections, and runs this module plus the whole PostgreSQL suite
through it.

Security properties are asserted outright: they must hold in every mode.
Compatibility facts (what the pooler does with a startup parameter, prepared
statements, session-level settings, the transport probe) are asserted as the
behaviour documented in docs/SCALABILITY.md, so a pooler that behaves
differently fails here instead of silently changing a guarantee.
"""

from __future__ import annotations

import os
import threading
from contextlib import suppress
import time
import unittest

import pg_support as pg
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError, OperationalError
from sqlalchemy.pool import NullPool

from app.db.context import ANONYMOUS
from app.db.engine import Database
from app.services import threat_classifier

POOLER_URL = os.environ.get("TEST_POOLER_URL", "").strip()
POOLER_MODE = os.environ.get("TEST_POOLER_MODE", "").strip()
# A throwaway superuser on the same server (CI only): needed to change the
# runtime role's defaults and to end its server connections.
ADMIN_URL = os.environ.get("TEST_POOLER_ADMIN_URL", "").strip()
# What this pooler does with libpq's "options" startup parameter (where the
# application puts statement_timeout): "applied", "ignored" or "refused".
EXPECT_OPTIONS = os.environ.get("TEST_POOLER_EXPECT_OPTIONS", "").strip()
# Whether psycopg's automatic prepared statements survive transaction pooling.
EXPECT_PREPARED = os.environ.get("TEST_POOLER_EXPECT_PREPARED", "").strip()

requires_pooler = unittest.skipUnless(
    POOLER_URL and pg.TEST_DATABASE_URL and POOLER_MODE in ("transaction", "session"),
    "TEST_POOLER_URL, TEST_POOLER_MODE and TEST_DATABASE_URL are needed (see .github/workflows/pgbouncer.yml).",
)


def report(title: str, message: str) -> None:
    """One line the CI workflow turns into an annotation (the measured fact, not a verdict)."""
    print(f"POOLER-FINDING {title}: {message}", flush=True)


def raw_engine(**connect_args):
    engine = create_engine(POOLER_URL, poolclass=NullPool, connect_args=connect_args)
    return engine


@requires_pooler
class TestPoolerCompatibility(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        pg.reset_schema()

    def database(self, **kwargs) -> Database:
        kwargs.setdefault("statement_timeout_ms", 0)
        kwargs.setdefault("tcp_user_timeout_ms", 0)
        database = Database(POOLER_URL, identity_signer=pg.identity_signer(), **kwargs)
        self.addCleanup(database.engine.dispose)
        return database

    # -- startup parameters -------------------------------------------------

    def test_statement_timeout_from_the_startup_options(self) -> None:
        """The application sends statement_timeout as libpq "options" (-c ...)."""
        database = self.database(statement_timeout_ms=1234)
        try:
            with database.engine.connect() as connection:
                value = connection.execute(text("SHOW statement_timeout")).scalar()
        except OperationalError as exc:
            observed = "refused"
            report("startup options", f"connection refused: {str(exc.orig).strip().splitlines()[0]}")
        else:
            observed = "applied" if value == "1234ms" else "ignored"
            report("startup options", f"connected; statement_timeout = {value}")
        if EXPECT_OPTIONS:
            self.assertEqual(observed, EXPECT_OPTIONS)

    @unittest.skipUnless(ADMIN_URL, "TEST_POOLER_ADMIN_URL (a throwaway superuser) is needed.")
    def test_role_default_statement_timeout_applies_through_the_pooler(self) -> None:
        """The pooler-safe alternative: a default on the runtime role (an administrator sets it)."""
        admin = create_engine(ADMIN_URL, poolclass=NullPool, isolation_level="AUTOCOMMIT")
        self.addCleanup(admin.dispose)
        engine = raw_engine()
        self.addCleanup(engine.dispose)
        role, database = engine.url.username, pg.engine().url.database

        def as_admin(sql: str, **params) -> None:
            with admin.connect() as connection:
                connection.execute(text(sql), params)

        as_admin(f'ALTER ROLE "{role}" IN DATABASE "{database}" SET statement_timeout = 4321')
        self.addCleanup(as_admin, f'ALTER ROLE "{role}" IN DATABASE "{database}" RESET statement_timeout')
        # A backend reads role defaults when it logs in: end the pooler's
        # existing server connections so that it opens fresh ones.
        as_admin("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = :r", r=role)
        value = None
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and value != "4321ms":
            try:
                with engine.connect() as connection:
                    value = connection.execute(text("SELECT current_setting('statement_timeout')")).scalar()
            except DBAPIError:
                value = None  # the pooler noticed a terminated server connection; it retries with a new one
            if value != "4321ms":
                time.sleep(0.3)
        report("role default", f"statement_timeout through the pooler after ALTER ROLE ... SET: {value}")
        self.assertEqual(value, "4321ms")

    # -- transaction-local identity ------------------------------------------

    def test_transaction_local_context_never_reaches_another_client(self) -> None:
        engine = raw_engine()
        self.addCleanup(engine.dispose)
        for _ in range(20):  # pool of 2: the clients share server connections
            with engine.begin() as connection:
                connection.execute(text(
                    "SELECT set_config('phishguard.user_id', '00000000-0000-0000-0000-00000000000a', true), "
                    "set_config('phishguard.access', 'history_all', true)"))
            with engine.connect() as connection:
                user, access = connection.execute(text(
                    "SELECT current_setting('phishguard.user_id', true), current_setting('phishguard.access', true)"
                )).one()
            self.assertIn(user, ("", None))
            self.assertIn(access, ("", None))

    def test_a_session_level_value_planted_by_one_client_never_widens_another_clients_transaction(self) -> None:
        planter = raw_engine()
        self.addCleanup(planter.dispose)
        # The runtime role may set custom settings at session level; with a
        # transaction pooler that server connection then serves other clients.
        for _ in range(4):
            with planter.connect() as connection:
                connection.execute(text("SELECT set_config('phishguard.access', 'history_all', false)"))
                connection.commit()
        pg.truncate_all()
        pg.add_legacy_record(threat_classifier.classify_message("only an administrator may list this"))
        leaked = 0
        probe = raw_engine()
        self.addCleanup(probe.dispose)
        for _ in range(10):
            with probe.connect() as connection:
                if connection.execute(text("SELECT current_setting('phishguard.access', true)")).scalar() == "history_all":
                    leaked += 1
        report("session-level settings", f"{POOLER_MODE} mode: a value one client SET was visible to another "
                                         f"client in {leaked} of 10 fresh connections")
        if POOLER_MODE == "session":
            self.assertEqual(leaked, 0, "session mode must reset (DISCARD ALL) before reusing a server connection")
        # Whatever leaked, every application transaction binds all four values itself.
        database = self.database()
        for _ in range(10):
            with database.session() as session:
                access = session.execute(text("SELECT current_setting('phishguard.access', true)")).scalar()
                self.assertNotEqual(access, "history_all")
                self.assertEqual(session.execute(text("SELECT count(*) FROM analyses")).scalar(), 0)
        self.assertEqual(database.identity(), ANONYMOUS)

    def test_the_signature_binding_stays_on_one_server_connection_for_the_whole_transaction(self) -> None:
        """Assertions bind pg_backend_pid() and now(); the pooler must not move a transaction between backends."""
        database = self.database()
        for _ in range(10):
            with database.session() as session:
                binding = database._binding(session)
                for _ in range(5):
                    pid, started = session.execute(text(
                        "SELECT pg_backend_pid(), (extract(epoch FROM now()) * 1000000)::bigint")).one()
                    self.assertEqual((pid, started), (binding.backend_pid, binding.transaction_start_us))

    # -- prepared statements -------------------------------------------------

    def test_automatic_prepared_statements(self) -> None:
        """psycopg prepares a statement on its 5th use on one client connection."""
        database = self.database(pool_size=4, max_overflow=0)
        errors: list[str] = []
        lock = threading.Lock()

        def worker() -> None:
            for i in range(30):
                try:
                    with database.engine.connect() as connection:
                        connection.execute(text("SELECT CAST(:n AS integer) + 1"), {"n": i}).scalar()
                        connection.commit()
                except DBAPIError as exc:
                    with lock:
                        errors.append(str(exc.orig).strip().splitlines()[0])

        threads = [threading.Thread(target=worker) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=120)
        sample = errors[0] if errors else "none"
        report("prepared statements", f"{POOLER_MODE} mode: {len(errors)} of 240 queries failed; first error: {sample}")
        if EXPECT_PREPARED == "work":
            self.assertEqual(errors, [])
        elif EXPECT_PREPARED == "break":
            self.assertTrue(errors)

    # -- cleanup -------------------------------------------------------------

    def test_a_client_that_disappears_mid_transaction_releases_its_locks(self) -> None:
        engine = raw_engine()
        self.addCleanup(engine.dispose)
        holder = engine.raw_connection()
        holder.cursor().execute("SELECT pg_advisory_xact_lock(8675309)")
        # Close the client side without COMMIT or ROLLBACK, as a crashed worker would.
        holder.dbapi_connection.pgconn.finish()
        with suppress(Exception):
            holder.invalidate()
        other = raw_engine()
        self.addCleanup(other.dispose)
        started = time.monotonic()
        acquired = False
        while time.monotonic() - started < 10 and not acquired:
            with other.begin() as connection:
                acquired = connection.execute(text("SELECT pg_try_advisory_xact_lock(8675309)")).scalar()
            if not acquired:
                time.sleep(0.2)
        report("abandoned transaction", f"lock released after {time.monotonic() - started:.2f} s")
        self.assertTrue(acquired)

    # -- transport -----------------------------------------------------------

    def test_the_transport_probe_sees_the_pooler_to_server_leg(self) -> None:
        database = self.database()
        state = database.transport_state()
        report("transport probe", f"pg_stat_ssl through the pooler reports {state!r}: the pooler-to-PostgreSQL "
                                  "leg, not the application-to-pooler leg")
        self.assertIn(state, ("plaintext",) + tuple(f"TLSv1.{n}" for n in (2, 3)))


if __name__ == "__main__":
    unittest.main()
