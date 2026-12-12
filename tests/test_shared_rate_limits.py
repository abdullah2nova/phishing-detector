"""Shared rate limits and AI budget (migration 0005), against real PostgreSQL (opt-in).

Every test that matters for production runs the way production does: several
independent application instances (each with its own engine and pool, as
separate Gunicorn workers or containers would have), connected as the
restricted runtime role, counting in the one database.

What is proven here:

* instances share one limit (no per-process multiplication);
* concurrent requests at the boundary: exactly ``limit`` are allowed;
* the daily AI budget, the per-account AI budget, and that no AI call is made
  once a budget is used up -- also under concurrency;
* counters expire with their window and are purged;
* the database being unavailable: 503 (closed) or loud per-process fallback
  (local), AI always skipped; and recovery when it comes back;
* switching endpoints, rotating IPv6 addresses inside a /64 or sending
  X-Forwarded-For does not get a client a fresh allowance;
* the runtime role can count hits but cannot read, lower or reset counters,
  and no raw identifier reaches the database.
"""

from __future__ import annotations

import os
import threading
import time
import unittest
from contextlib import ExitStack
from unittest.mock import patch

import pg_support as pg
from pg_support import AuthTestConfig, IdentityTestCase, requires_postgres, requires_runtime_role
from net_faults import FaultProxy
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.pool import NullPool

from app import create_app
from app.limits import Bucket, LimitBackendUnavailable, PostgresRateLimiter, client_network
from app.services import threat_classifier
from config import TestingConfig

RUNTIME_ROLE = os.environ.get("DB_RUNTIME_ROLE", "").strip() or "phishguard_app"
MESSAGE = "Your parcel is waiting, confirm delivery at http://parcel-check.example/track"


class WorkspaceDatabaseConfig(TestingConfig):
    """Sign-in off, history and counters in PostgreSQL (the runtime role when configured)."""

    HISTORY_BACKEND = "database"
    DATABASE_URL = pg.APP_DATABASE_URL
    DB_SSLMODE = None
    DB_POOL_SIZE = 4
    DB_MAX_OVERFLOW = 4
    DB_POOL_TIMEOUT = 5
    DB_CONNECT_TIMEOUT = 2
    DB_STARTUP_CHECK = False
    AUTH_ENABLED = False
    DB_IDENTITY_KEY = pg.TEST_IDENTITY_KEY
    DB_IDENTITY_KEY_ID = pg.TEST_IDENTITY_KEY_ID
    RATE_LIMIT_BACKEND = "database"
    RATE_LIMIT_FAILURE_MODE = "closed"
    RATE_LIMIT = 0
    AI_MAX_CALLS_PER_MINUTE = 0
    AI_MAX_CALLS_PER_DAY = 0
    AI_MAX_CALLS_PER_USER_PER_DAY = 0


def config(base: type = WorkspaceDatabaseConfig, **settings) -> type:
    return type("SharedLimitTestConfig", (base,), settings)


class CountingAnthropic:
    """Stands in for the anthropic module: counts calls, never touches the network."""

    lock = threading.Lock()
    calls = 0

    class Anthropic:
        def __init__(self, timeout=None, max_retries=None) -> None:
            self.messages = self

        def create(self, **kwargs):
            with CountingAnthropic.lock:
                CountingAnthropic.calls += 1

            class Block:
                type = "text"
                text = '{"score": 20, "confidence": "low", "summary": "ok", "red_flags": []}'

            class Response:
                content = [Block()]

            return Response()


def setUpModule() -> None:
    if pg.TEST_DATABASE_URL:
        pg.reset_schema()


def tearDownModule() -> None:
    if pg.TEST_DATABASE_URL:
        pg.dispose()


class SharedLimitTestCase(unittest.TestCase):
    def setUp(self) -> None:
        pg.truncate_all()
        self._apps = []
        CountingAnthropic.calls = 0

    def tearDown(self) -> None:
        for app in self._apps:
            app.extensions["database"].dispose()

    def instances(self, count: int, test_config: type) -> list:
        """``count`` independent application instances, each with its own pool."""
        apps = [create_app(test_config) for _ in range(count)]
        self._apps.extend(apps)
        return apps

    def ai_enabled(self) -> None:
        stack = ExitStack()
        stack.enter_context(patch.dict(os.environ, {"ANTHROPIC_API_KEY": "test-key-not-real"}))
        stack.enter_context(patch.object(threat_classifier, "anthropic", CountingAnthropic))
        self.addCleanup(stack.close)

    @staticmethod
    def analyze(app, ip: str = "203.0.113.10", path: str = "/api/analyze", headers=None):
        body = {"message": MESSAGE} if path == "/api/analyze" else {"url": "http://parcel-check.example/track"}
        return app.test_client().post(path, json=body, environ_base={"REMOTE_ADDR": ip}, headers=headers or {})

    def counters(self) -> int:
        return pg.scalar("SELECT count(*) FROM phishguard_limits.counters")


@requires_postgres
class TestInstancesShareOneLimit(SharedLimitTestCase):
    def test_three_instances_together_get_exactly_the_limit(self) -> None:
        apps = self.instances(3, config(RATE_LIMIT=5))
        statuses = [self.analyze(apps[i % 3]).status_code for i in range(8)]
        self.assertEqual(statuses, [200] * 5 + [429] * 3)
        # A different client network still has its whole allowance, on any instance.
        self.assertEqual(self.analyze(apps[2], ip="198.51.100.20").status_code, 200)

    def test_switching_endpoints_or_instances_does_not_double_the_allowance(self) -> None:
        first, second = self.instances(2, config(RATE_LIMIT=4))
        statuses = [
            self.analyze(first, path="/api/analyze").status_code,
            self.analyze(second, path="/api/url-check").status_code,
            self.analyze(first, path="/api/url-check").status_code,
            self.analyze(second, path="/api/analyze").status_code,
            self.analyze(first, path="/api/url-check").status_code,
            self.analyze(second, path="/api/analyze").status_code,
        ]
        self.assertEqual(statuses, [200, 200, 200, 200, 429, 429])

    def test_rotating_ipv6_addresses_inside_one_64_shares_one_allowance(self) -> None:
        first, second = self.instances(2, config(RATE_LIMIT=3))
        addresses = [f"2001:db8:1:2::{n:x}" for n in range(1, 7)]
        statuses = [self.analyze((first, second)[n % 2], ip=address).status_code
                    for n, address in enumerate(addresses)]
        self.assertEqual(statuses, [200, 200, 200, 429, 429, 429])
        # The neighbouring /64 is another client network.
        self.assertEqual(self.analyze(first, ip="2001:db8:1:3::1").status_code, 200)

    def test_x_forwarded_for_is_ignored_without_a_trusted_proxy(self) -> None:
        (app,) = self.instances(1, config(RATE_LIMIT=2))
        statuses = [self.analyze(app, headers={"X-Forwarded-For": f"192.0.2.{n}"}).status_code for n in range(4)]
        self.assertEqual(statuses, [200, 200, 429, 429])

    def test_no_raw_identifier_reaches_the_database(self) -> None:
        (app,) = self.instances(1, config(RATE_LIMIT=5, AI_MAX_CALLS_PER_USER_PER_DAY=5))
        self.ai_enabled()
        self.assertEqual(self.analyze(app, ip="203.0.113.77").status_code, 200)
        self.assertEqual(self.analyze(app, ip="2001:db8:aa:bb::1").status_code, 200)
        rows = pg.scalar("SELECT string_agg(c::text, '|') FROM phishguard_limits.counters c")
        self.assertGreaterEqual(self.counters(), 4)
        for fragment in ("203.0.113.77", "2001:db8:aa:bb", "analysis", "ai:"):
            self.assertNotIn(fragment, rows)
        self.assertEqual(pg.scalar("SELECT min(octet_length(bucket)) FROM phishguard_limits.counters"), 32)


@requires_postgres
class TestBoundaryUnderConcurrency(SharedLimitTestCase):
    THREADS = 24
    LIMIT = 7

    def test_concurrent_requests_across_instances_get_exactly_the_limit(self) -> None:
        apps = self.instances(3, config(RATE_LIMIT=self.LIMIT, DB_POOL_SIZE=self.THREADS, DB_POOL_TIMEOUT=30))
        barrier = threading.Barrier(self.THREADS)
        statuses: list[int] = []
        lock = threading.Lock()

        def worker(n: int) -> None:
            client = apps[n % 3].test_client()
            barrier.wait()
            status = client.post("/api/url-check", json={"url": "http://a.example/"},
                                 environ_base={"REMOTE_ADDR": "203.0.113.50"}).status_code
            with lock:
                statuses.append(status)

        threads = [threading.Thread(target=worker, args=(n,)) for n in range(self.THREADS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        self.assertEqual(len(statuses), self.THREADS)
        self.assertEqual(statuses.count(200), self.LIMIT, statuses)
        self.assertEqual(statuses.count(429), self.THREADS - self.LIMIT, statuses)

    def test_no_ai_call_beyond_the_daily_budget_under_concurrency(self) -> None:
        budget = 5
        apps = self.instances(3, config(AI_MAX_CALLS_PER_DAY=budget, DB_POOL_SIZE=self.THREADS, DB_POOL_TIMEOUT=30))
        self.ai_enabled()
        barrier = threading.Barrier(self.THREADS)
        errors: list[str | None] = []
        lock = threading.Lock()

        def worker(n: int) -> None:
            client = apps[n % 3].test_client()
            barrier.wait()
            response = client.post("/api/analyze", json={"message": MESSAGE},
                                   environ_base={"REMOTE_ADDR": f"198.51.100.{n + 1}"})
            with lock:
                errors.append(response.get_json()["ai"]["error"] if response.status_code == 200 else "HTTP")

        threads = [threading.Thread(target=worker, args=(n,)) for n in range(self.THREADS)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=60)
        self.assertEqual(len(errors), self.THREADS)
        self.assertNotIn("HTTP", errors)
        self.assertEqual(CountingAnthropic.calls, budget)
        self.assertEqual(errors.count(None), budget)
        self.assertEqual(sum("usage limit has been reached" in (e or "") for e in errors), self.THREADS - budget)


@requires_postgres
class TestAiBudgets(SharedLimitTestCase):
    def test_the_daily_budget_is_shared_by_every_instance(self) -> None:
        apps = self.instances(2, config(AI_MAX_CALLS_PER_DAY=3))
        self.ai_enabled()
        results = [self.analyze(apps[n % 2], ip=f"192.0.2.{n + 1}").get_json()["ai"]["error"] for n in range(5)]
        self.assertEqual(results[:3], [None, None, None])
        self.assertTrue(all("usage limit" in error for error in results[3:]), results)
        self.assertEqual(CountingAnthropic.calls, 3)

    def test_one_identity_cannot_spend_everyone_elses_budget(self) -> None:
        apps = self.instances(2, config(AI_MAX_CALLS_PER_DAY=100, AI_MAX_CALLS_PER_USER_PER_DAY=2))
        self.ai_enabled()
        mine = [self.analyze(apps[n % 2], ip="2001:db8:5::1").get_json()["ai"]["error"] for n in range(4)]
        self.assertEqual(mine[:2], [None, None])
        self.assertTrue(all("usage limit" in error for error in mine[2:]))
        # Another client still gets AI; the shared day budget only counted the calls really made.
        self.assertIsNone(self.analyze(apps[0], ip="2001:db8:6::1").get_json()["ai"]["error"])
        self.assertEqual(CountingAnthropic.calls, 3)

    def test_a_refused_reservation_spends_nothing(self) -> None:
        # The per-identity budget is used up; the global budgets must not have moved.
        (app,) = self.instances(1, config(AI_MAX_CALLS_PER_DAY=3, AI_MAX_CALLS_PER_USER_PER_DAY=1))
        self.ai_enabled()
        self.assertIsNone(self.analyze(app, ip="192.0.2.1").get_json()["ai"]["error"])
        for _ in range(5):
            self.assertIn("usage limit", self.analyze(app, ip="192.0.2.1").get_json()["ai"]["error"])
        others = [self.analyze(app, ip=f"192.0.2.{n}").get_json()["ai"]["error"] for n in (2, 3)]
        self.assertEqual(others, [None, None])
        self.assertEqual(CountingAnthropic.calls, 3)


@requires_postgres
class TestSignedInAccounts(IdentityTestCase):
    """USER_RATE_LIMIT and the per-account AI budget follow the account, not the address."""

    config = config(AuthTestConfig, RATE_LIMIT_BACKEND="database", RATE_LIMIT_FAILURE_MODE="closed",
                    RATE_LIMIT=0, USER_RATE_LIMIT=3)

    def test_the_account_limit_follows_the_user_across_addresses_and_endpoints(self) -> None:
        alice = self.user("alice@example.com")
        statuses = []
        for n in range(5):
            path, body = (("/api/analyze", {"message": MESSAGE}) if n % 2 == 0
                          else ("/api/url-check", {"url": "http://a.example/"}))
            response = alice.client.post(path, json=body, headers={"X-CSRF-Token": alice.csrf},
                                         environ_base={"REMOTE_ADDR": f"192.0.2.{n + 1}"})
            statuses.append(response.status_code)
        self.assertEqual(statuses, [200, 200, 200, 429, 429])
        # Bob, on the same address as Alice's last request, is not affected.
        bob = self.user("bob@example.com")
        response = bob.client.post("/api/analyze", json={"message": MESSAGE}, headers={"X-CSRF-Token": bob.csrf},
                                   environ_base={"REMOTE_ADDR": "192.0.2.5"})
        self.assertEqual(response.status_code, 200)

    def test_an_anonymous_request_is_refused_before_it_can_spend_anything(self) -> None:
        response = self.browser().client.post("/api/analyze", json={"message": MESSAGE})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(pg.scalar("SELECT count(*) FROM phishguard_limits.counters"), 0)


@requires_postgres
class TestCountersExpire(SharedLimitTestCase):
    def limiter(self) -> PostgresRateLimiter:
        engine = create_engine(pg.APP_DATABASE_URL, poolclass=NullPool)
        self.addCleanup(engine.dispose)
        return PostgresRateLimiter(engine, b"test-secret")

    def test_a_full_bucket_opens_again_in_the_next_window(self) -> None:
        limiter = self.limiter()
        bucket = Bucket("expiry:test", 2, 1)
        # Start right after a window boundary so the three calls share one window.
        time.sleep(1 - (time.time() % 1) + 0.02)
        self.assertEqual([limiter.take([bucket]) for _ in range(3)], [0, 0, 1])
        time.sleep(1.05)
        self.assertEqual(limiter.take([bucket]), 0)

    def test_expired_counters_are_purged_and_live_ones_kept(self) -> None:
        limiter = self.limiter()
        limiter.take([Bucket("short", 5, 1)])
        limiter.take([Bucket("long", 5, 3_600)])
        self.assertEqual(self.counters(), 2)
        time.sleep(1.1)
        self.assertEqual(limiter.purge_expired(), 1)
        self.assertEqual(self.counters(), 1)
        self.assertEqual(limiter.take([Bucket("long", 5, 3_600)]), 0)  # still counting

    def test_purging_happens_by_itself_now_and_then(self) -> None:
        engine = create_engine(pg.APP_DATABASE_URL, poolclass=NullPool)
        self.addCleanup(engine.dispose)
        now = [1_000.0]
        limiter = PostgresRateLimiter(engine, b"test-secret", clock=lambda: now[0])
        limiter.take([Bucket("short", 5, 1)])
        time.sleep(1.1)
        limiter.take([Bucket("other", 5, 3_600)])
        self.assertEqual(self.counters(), 2)  # not yet: the interval has not passed
        now[0] += 301
        limiter.take([Bucket("other", 5, 3_600)])
        self.assertEqual(self.counters(), 1)


@requires_postgres
class TestBackendOutageAndRecovery(SharedLimitTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.proxy = FaultProxy.for_url(pg.APP_DATABASE_URL)
        self.addCleanup(self.proxy.close)

    def through_proxy(self, **settings) -> type:
        return config(DATABASE_URL=self.proxy.url_for(pg.APP_DATABASE_URL), **settings)

    def test_closed_mode_answers_503_while_down_and_recovers(self) -> None:
        (app,) = self.instances(1, self.through_proxy(RATE_LIMIT=3, RATE_LIMIT_FAILURE_MODE="closed"))
        self.assertEqual(self.analyze(app).status_code, 200)
        self.proxy.cut()
        with self.assertLogs(app.logger, level="ERROR") as logs:
            response = self.analyze(app)
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.get_json()["error"]["code"], "SERVICE_UNAVAILABLE")
        self.assertIn("rate_limit_backend_unavailable", [record.getMessage() for record in logs.records])
        self.proxy.restore()
        # Recovery: the counter continued where it was (1 used), the limit still holds.
        self.assertEqual([self.analyze(app).status_code for _ in range(3)], [200, 200, 429])

    def test_local_mode_falls_back_loudly_and_still_limits(self) -> None:
        (app,) = self.instances(1, self.through_proxy(RATE_LIMIT=2, RATE_LIMIT_FAILURE_MODE="local",
                                                      STORE_ANALYSIS_HISTORY=False))
        self.proxy.cut()
        with self.assertLogs(app.logger, level="ERROR") as logs:
            statuses = [self.analyze(app).status_code for _ in range(3)]
        self.assertEqual(statuses, [200, 200, 429])
        failures = [record for record in logs.records if record.getMessage() == "rate_limit_backend_unavailable"]
        self.assertEqual(len(failures), 3)  # every fallback decision is logged, none silently
        self.assertTrue(all(record.reason == "fallback_local" for record in failures))

    def test_the_ai_budget_fails_closed_whatever_the_mode(self) -> None:
        (app,) = self.instances(1, self.through_proxy(RATE_LIMIT_FAILURE_MODE="local", AI_MAX_CALLS_PER_DAY=100,
                                                      STORE_ANALYSIS_HISTORY=False))
        self.ai_enabled()
        self.proxy.cut()
        response = self.analyze(app)
        self.assertEqual(response.status_code, 200)  # the rule-based analysis still completes
        self.assertIn("could not be checked", response.get_json()["ai"]["error"])
        self.assertEqual(CountingAnthropic.calls, 0)
        self.proxy.restore()
        self.assertIsNone(self.analyze(app).get_json()["ai"]["error"])
        self.assertEqual(CountingAnthropic.calls, 1)

    def test_a_locked_bucket_fails_within_the_lock_timeout(self) -> None:
        engine = create_engine(pg.APP_DATABASE_URL, poolclass=NullPool)
        self.addCleanup(engine.dispose)
        limiter = PostgresRateLimiter(engine, b"test-secret")
        bucket = Bucket("hot", 100, 60)
        self.assertEqual(limiter.take([bucket]), 0)
        with pg.engine().connect() as blocker:
            transaction = blocker.begin()
            blocker.execute(text("SELECT 1 FROM phishguard_limits.counters WHERE bucket = :b FOR UPDATE"),
                            {"b": limiter.digest(bucket)})
            started = time.monotonic()
            with self.assertRaises(LimitBackendUnavailable):
                limiter.take([bucket])
            waited = time.monotonic() - started
            transaction.rollback()
        self.assertLess(waited, 4.0)
        self.assertGreaterEqual(waited, 1.5)
        self.assertEqual(limiter.take([bucket]), 0)


@requires_runtime_role
class TestRuntimeRoleCannotTamper(unittest.TestCase):
    def setUp(self) -> None:
        pg.truncate_all()
        self.runtime = create_engine(pg.RUNTIME_DATABASE_URL, poolclass=NullPool)
        self.addCleanup(self.runtime.dispose)

    def refused(self, sql: str, **params) -> None:
        with self.runtime.connect() as connection:
            with self.assertRaises(DBAPIError) as caught:
                connection.execute(text(sql), params)
        self.assertEqual(getattr(caught.exception.orig, "sqlstate", None), "42501", sql)

    def test_counters_can_be_counted_but_not_read_lowered_or_reset(self) -> None:
        limiter = PostgresRateLimiter(self.runtime, b"test-secret")
        self.assertEqual(limiter.take([Bucket("tamper", 1, 60)]), 0)
        self.refused("SELECT * FROM phishguard_limits.counters")
        self.refused("UPDATE phishguard_limits.counters SET hits = 0")
        self.refused("DELETE FROM phishguard_limits.counters")
        self.refused("TRUNCATE phishguard_limits.counters")
        self.refused("INSERT INTO phishguard_limits.counters VALUES (:b, now(), 0, now())", b=b"x" * 32)
        self.assertEqual(limiter.take([Bucket("tamper", 1, 60)]), 1)

    def test_take_refuses_malformed_input(self) -> None:
        cases = (
            ("SELECT phishguard_limits.take(ARRAY[:b]::bytea[], ARRAY[0], ARRAY[60])", {"b": b"x" * 32}),
            ("SELECT phishguard_limits.take(ARRAY[:b]::bytea[], ARRAY[1], ARRAY[0])", {"b": b"x" * 32}),
            ("SELECT phishguard_limits.take(ARRAY[:b]::bytea[], ARRAY[1], ARRAY[60])", {"b": b"short"}),
            ("SELECT phishguard_limits.take(ARRAY[:b, :b]::bytea[], ARRAY[1, 1], ARRAY[60, 60])", {"b": b"x" * 32}),
            ("SELECT phishguard_limits.take(ARRAY[:b]::bytea[], ARRAY[1, 2], ARRAY[60])", {"b": b"x" * 32}),
            ("SELECT phishguard_limits.take(ARRAY[]::bytea[], ARRAY[]::int[], ARRAY[]::int[])", {}),
            ("SELECT phishguard_limits.purge_expired(0)", {}),
        )
        for sql, params in cases:
            with self.subTest(sql=sql), self.runtime.connect() as connection:
                with self.assertRaises(DBAPIError) as caught:
                    connection.execute(text(sql), params)
                self.assertEqual(caught.exception.orig.sqlstate, "22023")


@requires_postgres
class TestMigration(unittest.TestCase):
    def test_objects_belong_to_the_table_owner_and_are_hardened(self) -> None:
        owner = pg.scalar("SELECT tableowner FROM pg_tables WHERE tablename = 'users'")
        with pg.engine().connect() as connection:
            rows = connection.execute(text(
                "SELECT p.proname, p.prosecdef, p.proconfig, pg_get_userbyid(p.proowner) AS owner, "
                "has_function_privilege('public', p.oid, 'EXECUTE') AS public_execute "
                "FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'phishguard_limits'"
            )).fetchall()
            table_owner = connection.execute(text(
                "SELECT tableowner FROM pg_tables WHERE schemaname = 'phishguard_limits'")).scalar()
        self.assertEqual(sorted(row.proname for row in rows), ["purge_expired", "take"])
        self.assertEqual(table_owner, owner)
        for row in rows:
            with self.subTest(function=row.proname):
                self.assertEqual(row.owner, owner)
                self.assertTrue(row.prosecdef)
                self.assertIn("search_path=pg_catalog, pg_temp", row.proconfig)
                self.assertTrue(any(setting.startswith("lock_timeout=") for setting in row.proconfig))
                self.assertFalse(row.public_execute)
        if pg.scalar("SELECT count(*) FROM pg_roles WHERE rolname = :r", r=RUNTIME_ROLE):
            self.assertFalse(pg.scalar("SELECT has_table_privilege(:r, 'phishguard_limits.counters', 'SELECT')",
                                       r=RUNTIME_ROLE))
            self.assertTrue(pg.scalar(
                "SELECT has_function_privilege(:r, 'phishguard_limits.take(bytea[], integer[], integer[])', "
                "'EXECUTE')", r=RUNTIME_ROLE))

    def test_downgrade_and_upgrade_leave_every_other_object_and_row_alone(self) -> None:
        from alembic import command

        from app.db.schema import alembic_config

        pg.truncate_all()
        pg.add_legacy_record(threat_classifier.classify_message("kept analysis"))
        before = pg.scalar("SELECT md5(string_agg(a::text, ',')) FROM analyses a")
        cfg = alembic_config(pg.TEST_DATABASE_URL)
        try:
            command.downgrade(cfg, "0004_identity_trust")
            self.assertIsNone(pg.scalar("SELECT to_regnamespace('phishguard_limits')"))
            self.assertEqual(pg.scalar("SELECT md5(string_agg(a::text, ',')) FROM analyses a"), before)
        finally:
            command.upgrade(cfg, "head")
        self.assertIsNotNone(pg.scalar("SELECT to_regclass('phishguard_limits.counters')"))
        self.assertEqual(pg.scalar("SELECT md5(string_agg(a::text, ',')) FROM analyses a"), before)


class TestClientNetwork(unittest.TestCase):
    def test_identifiers(self) -> None:
        cases = {
            "203.0.113.9": "203.0.113.9",
            "2001:db8:1:2:aaaa:bbbb:cccc:dddd": "2001:db8:1:2::/64",
            "2001:db8:1:2::1": "2001:db8:1:2::/64",
            "::ffff:198.51.100.4": "198.51.100.4",
            "not-an-address": "unknown",
            "": "unknown",
            None: "unknown",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(client_network(raw), expected)


if __name__ == "__main__":
    unittest.main()
