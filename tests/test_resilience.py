"""Failure injection: what the service does when its dependencies misbehave.

* AI provider (the real SDK against a local fake provider): timeout, 429,
  500 -- one call per analysis (no SDK retries), bounded time, categorised,
  the analysis still answers 200.
* PostgreSQL (through a fault-injection proxy, opt-in): outage and recovery,
  pool exhaustion, a blocked table hitting statement_timeout, added network
  latency, intermittent outages -- bounded waits, no 500, no leaked
  connections, no duplicate or phantom history rows.
* Gunicorn (POSIX only; runs in CI): SIGTERM while a request is in flight
  lets it finish, then the server exits cleanly.
"""

from __future__ import annotations

import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import unittest
import urllib.request
import uuid
from pathlib import Path
from unittest.mock import patch

import pg_support as pg
from fake_ai_provider import FakeAiProvider
from net_faults import FaultProxy
from pg_support import requires_postgres
from sqlalchemy import text

from app import create_app
from app.observability import AI_CALLS, HISTORY_STORE_FAILURES
from config import TestingConfig

ROOT = Path(__file__).resolve().parent.parent
MESSAGE = "Your invoice is overdue, pay now at http://billing-update.example/pay"


def counter(metric, **labels) -> float:
    return (metric.labels(**labels) if labels else metric)._value.get()


class AiConfig(TestingConfig):
    REQUEST_TIMEOUT = 0.5
    AI_MAX_CALLS_PER_MINUTE = 100


class TestAiProviderFailures(unittest.TestCase):
    def setUp(self) -> None:
        self.provider = FakeAiProvider()
        self.addCleanup(self.provider.close)
        environment = patch.dict(os.environ, {"ANTHROPIC_API_KEY": "fake-key-not-real",
                                              "ANTHROPIC_BASE_URL": self.provider.base_url})
        environment.start()
        self.addCleanup(environment.stop)
        self.client = create_app(AiConfig).test_client()

    def analyze(self):
        started = time.monotonic()
        response = self.client.post("/api/analyze", json={"message": MESSAGE})
        return response, time.monotonic() - started

    def test_a_working_provider_through_the_real_sdk(self) -> None:
        before = counter(AI_CALLS, outcome="ok")
        response, _ = self.analyze()
        self.assertEqual(response.status_code, 200)
        self.assertIsNone(response.get_json()["ai"]["error"])
        self.assertEqual(response.get_json()["ai"]["score"], 42)
        self.assertEqual(self.provider.requests, 1)
        self.assertEqual(counter(AI_CALLS, outcome="ok") - before, 1)

    def test_a_hanging_provider_costs_one_call_and_at_most_the_timeout(self) -> None:
        self.provider.delay = 5.0
        before = counter(AI_CALLS, outcome="timeout")
        response, elapsed = self.analyze()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["ai"]["error"], "AI analysis is temporarily unavailable.")
        self.assertIn("overall_score", response.get_json())
        # The provider would answer after 5 s: finishing well before that shows
        # the 0.5 s timeout fired. (The rest of the analysis takes 0.5-1 s on a
        # slow machine, so the bound leaves room for that, not for waiting.)
        # The request count below is what proves there was no retry.
        self.assertLess(elapsed, 4.0)
        self.assertEqual(self.provider.requests, 1)
        self.assertEqual(counter(AI_CALLS, outcome="timeout") - before, 1)

    def test_rate_limited_and_failing_providers_are_not_retried(self) -> None:
        for status, outcome in ((429, "rate_limited"), (500, "provider_error"), (529, "provider_error"),
                                (401, "auth")):
            with self.subTest(status=status):
                self.provider.status = status
                self.provider.requests = 0
                before = counter(AI_CALLS, outcome=outcome)
                response, _ = self.analyze()
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.get_json()["ai"]["error"], "AI analysis is temporarily unavailable.")
                # Exactly one upstream request: the SDK default (max_retries=2)
                # would make 3. A wall-clock bound would add nothing here but
                # flakiness, since the fake provider answers at once either way.
                self.assertEqual(self.provider.requests, 1)
                self.assertEqual(counter(AI_CALLS, outcome=outcome) - before, 1)


class ResilienceDatabaseConfig(TestingConfig):
    HISTORY_BACKEND = "database"
    DATABASE_URL = pg.APP_DATABASE_URL
    DB_SSLMODE = None
    DB_POOL_SIZE = 2
    DB_MAX_OVERFLOW = 0
    DB_POOL_TIMEOUT = 1
    DB_CONNECT_TIMEOUT = 2
    DB_STATEMENT_TIMEOUT_MS = 500
    DB_STARTUP_CHECK = False
    AUTH_ENABLED = False
    DB_IDENTITY_KEY = pg.TEST_IDENTITY_KEY
    DB_IDENTITY_KEY_ID = pg.TEST_IDENTITY_KEY_ID
    RATE_LIMIT_BACKEND = "database"
    RATE_LIMIT_FAILURE_MODE = "closed"
    RATE_LIMIT = 1_000


def setUpModule() -> None:
    if pg.TEST_DATABASE_URL:
        pg.reset_schema()


def tearDownModule() -> None:
    if pg.TEST_DATABASE_URL:
        pg.dispose()


@requires_postgres
class TestDatabaseFailures(unittest.TestCase):
    def setUp(self) -> None:
        pg.truncate_all()
        self.proxy = FaultProxy.for_url(pg.APP_DATABASE_URL)
        self.addCleanup(self.proxy.close)

    def app(self, **settings):
        config = type("C", (ResilienceDatabaseConfig,), {
            "DATABASE_URL": self.proxy.url_for(pg.APP_DATABASE_URL), **settings})
        app = create_app(config)
        self.addCleanup(app.extensions["database"].dispose)
        return app

    @staticmethod
    def stored() -> int:
        return pg.scalar("SELECT count(*) FROM analyses")

    def timed_post(self, client, path: str = "/api/analyze"):
        body = {"message": MESSAGE} if path == "/api/analyze" else {"url": "http://a.example/"}
        started = time.monotonic()
        response = client.post(path, json=body)
        return response, time.monotonic() - started

    def test_outage_and_recovery_without_server_errors(self) -> None:
        app = self.app(RATE_LIMIT=0)  # no limiter call: the analysis itself must survive the outage
        client = app.test_client()
        self.assertEqual(self.timed_post(client)[0].status_code, 200)
        self.proxy.cut()
        failures = counter(HISTORY_STORE_FAILURES)
        response, elapsed = self.timed_post(client)
        self.assertEqual(response.status_code, 200)  # answered, not stored
        self.assertLess(elapsed, 5)
        self.assertEqual(counter(HISTORY_STORE_FAILURES) - failures, 1)
        ready = client.get("/health/ready")
        self.assertEqual(ready.status_code, 503)
        self.assertEqual(ready.get_json()["checks"]["database"], "unavailable")
        self.proxy.restore()
        self.assertEqual(self.timed_post(client)[0].status_code, 200)
        self.assertEqual(client.get("/health/ready").status_code, 200)
        self.assertEqual(self.stored(), 2)  # before and after; nothing from the outage, nothing twice

    def test_intermittent_outages_store_each_answered_analysis_at_most_once(self) -> None:
        app = self.app(RATE_LIMIT=0)
        client = app.test_client()
        up = 0
        ids = []
        for n in range(12):
            (self.proxy.restore if n % 3 else self.proxy.cut)()
            response = client.post("/api/url-check", json={"url": f"http://host-{n}.example/"})
            self.assertEqual(response.status_code, 200)
            ids.append(response.get_json()["id"])
            up += bool(n % 3)
        self.proxy.restore()
        self.assertEqual(self.stored(), up)
        self.assertEqual(pg.scalar("SELECT count(DISTINCT id) FROM analyses"), up)
        stored_ids = {uuid.UUID(str(value)) for value in pg.scalar("SELECT array_agg(id) FROM analyses")}
        self.assertLessEqual(stored_ids, {uuid.UUID(value) for value in ids})

    def test_pool_exhaustion_fails_fast_and_leaks_nothing(self) -> None:
        app = self.app(DB_POOL_SIZE=1, DB_POOL_TIMEOUT=0.5)
        client = app.test_client()
        engine = app.extensions["database"].engine
        held = engine.connect()  # every connection of this worker is busy
        try:
            response, elapsed = self.timed_post(client)
            self.assertEqual(response.status_code, 503)  # the shared limiter cannot be asked: fail closed
            self.assertLess(elapsed, 3)
        finally:
            held.close()
        self.assertEqual(self.timed_post(client)[0].status_code, 200)
        self.assertEqual(engine.pool.checkedout(), 0)

    def test_a_blocked_table_hits_the_statement_timeout_not_the_worker_timeout(self) -> None:
        app = self.app()
        client = app.test_client()
        failures = counter(HISTORY_STORE_FAILURES)
        with pg.engine().connect() as blocker:
            transaction = blocker.begin()
            blocker.execute(text("LOCK TABLE analyses IN ACCESS EXCLUSIVE MODE"))
            response, elapsed = self.timed_post(client)
            transaction.rollback()
        self.assertEqual(response.status_code, 200)
        self.assertLess(elapsed, 3)  # DB_STATEMENT_TIMEOUT_MS = 500
        self.assertEqual(counter(HISTORY_STORE_FAILURES) - failures, 1)
        self.assertEqual(self.stored(), 0)
        self.assertEqual(self.timed_post(client)[0].status_code, 200)
        self.assertEqual(self.stored(), 1)
        self.assertEqual(app.extensions["database"].engine.pool.checkedout(), 0)

    def test_network_latency_slows_requests_but_they_complete(self) -> None:
        app = self.app()
        client = app.test_client()
        self.proxy.latency = 0.05
        response, elapsed = self.timed_post(client)
        self.assertEqual(response.status_code, 200)
        self.assertGreater(elapsed, 0.1)
        self.assertLess(elapsed, 5)
        self.assertEqual(self.stored(), 1)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _gunicorn() -> str | None:
    if os.name != "posix":
        return None
    beside_python = Path(sys.executable).parent / "gunicorn"
    return str(beside_python) if beside_python.exists() else shutil.which("gunicorn")


@unittest.skipUnless(_gunicorn(), "Gunicorn runs on Linux/macOS only (exercised in CI).")
class TestGracefulShutdown(unittest.TestCase):
    def test_sigterm_lets_the_in_flight_request_finish(self) -> None:
        provider = FakeAiProvider(delay=2.0)
        self.addCleanup(provider.close)
        port = _free_port()
        gunicorn = _gunicorn()
        env = {**os.environ, "APP_ENV": "development", "PORT": str(port), "WEB_CONCURRENCY": "1",
               "GUNICORN_THREADS": "2", "RATE_LIMIT": "0", "HISTORY_BACKEND": "memory",
               "ANTHROPIC_API_KEY": "fake-key-not-real", "ANTHROPIC_BASE_URL": provider.base_url,
               "REQUEST_TIMEOUT": "10", "FLASK_SKIP_DOTENV": "1"}
        env.pop("PROMETHEUS_MULTIPROC_DIR", None)
        server = subprocess.Popen([gunicorn, "wsgi:app"], cwd=ROOT, env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.addCleanup(lambda: server.poll() is None and server.kill())
        deadline = time.monotonic() + 30
        while True:
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1).read()
                break
            except OSError:
                if time.monotonic() > deadline or server.poll() is not None:
                    self.fail("gunicorn did not start")
                time.sleep(0.2)

        result: dict = {}

        def in_flight() -> None:
            request = urllib.request.Request(f"http://127.0.0.1:{port}/api/analyze", method="POST",
                                             data=b'{"message": "slow AI please"}',
                                             headers={"Content-Type": "application/json"})
            with urllib.request.urlopen(request, timeout=20) as response:
                result["status"] = response.status
                result["body"] = response.read()

        thread = threading.Thread(target=in_flight)
        thread.start()
        deadline = time.monotonic() + 10
        while provider.requests == 0 and time.monotonic() < deadline:
            time.sleep(0.05)  # the request is inside the AI call now
        server.send_signal(signal.SIGTERM)
        thread.join(timeout=30)
        exit_code = server.wait(timeout=30)
        self.assertEqual(result.get("status"), 200, server.stderr.read().decode(errors="replace")[-2000:])
        self.assertIn(b'"summary":"Synthetic verdict', result["body"].replace(b": ", b":"))
        self.assertEqual(exit_code, 0)


if __name__ == "__main__":
    unittest.main()
