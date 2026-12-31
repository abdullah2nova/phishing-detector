"""Shared fixtures for PostgreSQL-backed identity tests.

Opt-in exactly like tests/test_postgres_history.py: set TEST_DATABASE_URL to
a disposable database whose name contains "test". Each module resets the
schema once and every test starts from empty tables. Production data is
never touched -- the name check refuses anything else.

Two roles, as in production:

* TEST_DATABASE_URL -- the schema owner. Fixtures migrate, truncate and
  inspect with it. Its connections run in the ``maintenance`` context, the
  documented operator view, so direct SQL sees every row despite FORCE ROW
  LEVEL SECURITY.
* TEST_RUNTIME_DATABASE_URL (optional, recommended) -- the runtime role on
  the same database. When set, the application under test connects with it,
  so every API test runs through row-level security exactly as deployed.
  The adversarial row-level security tests require it.

Identity trust (migration 0004): each test run generates its own random
identity key (never written anywhere but the disposable test database),
installs it after migrating, and gives it to the application under test.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import unittest
from contextlib import contextmanager
from datetime import timedelta
from typing import Any, Iterator
from unittest.mock import patch

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.pool import NullPool

from app import create_app
from app.auth import clock
from app.db.assertions import IdentitySigner, parse_key
from app.db.schema import alembic_config
from config import TestingConfig, normalize_database_url

TEST_DATABASE_URL = normalize_database_url(os.environ.get("TEST_DATABASE_URL"), setting="TEST_DATABASE_URL")
requires_postgres = unittest.skipUnless(
    TEST_DATABASE_URL, "TEST_DATABASE_URL is not set; PostgreSQL integration tests skipped."
)
RUNTIME_DATABASE_URL = normalize_database_url(
    os.environ.get("TEST_RUNTIME_DATABASE_URL"), setting="TEST_RUNTIME_DATABASE_URL"
)
requires_runtime_role = unittest.skipUnless(
    TEST_DATABASE_URL and RUNTIME_DATABASE_URL,
    "TEST_DATABASE_URL and TEST_RUNTIME_DATABASE_URL are needed: row-level security is proven "
    "with the restricted runtime role, never with the owner or a superuser.",
)
# The application connects as the runtime role when one is configured.
APP_DATABASE_URL = RUNTIME_DATABASE_URL or TEST_DATABASE_URL
# Direct SQL from fixtures: the owner in the operator's maintenance context.
INSPECTION_OPTIONS = "-c phishguard.access=maintenance"

ALL_TABLES = (
    "soc_incident_events, soc_incidents, detection_indicators, url_findings, analyses, "
    "audit_events, system_settings, account_tokens, user_sessions, users"
)
RLS_SCHEMA = "phishguard_rls"
IDENTITY_SCHEMAS = ("phishguard_auth", "phishguard_keys")
LIMITS_SCHEMA = "phishguard_limits"
# A fresh key per test run: legitimate application code signs with it; tests
# playing an attacker never see it.
TEST_IDENTITY_KEY = secrets.token_urlsafe(32)
TEST_IDENTITY_KEY_ID = "test"
PASSWORD = "Tangerine-Orbit-Lantern-58"
OTHER_PASSWORD = "Quiet-Harbor-Signal-1907"
PHISHING_MESSAGE = (
    "URGENT: Your account will be suspended. Verify your password now at "
    "http://paypa1-secure-login.top/verify?id=99"
)
BENIGN_MESSAGE = "Hi team, the quarterly report is attached. Lunch is at noon on Friday."

_engine: Engine | None = None


def check_test_database_urls() -> None:
    """Refuse anything but a disposable test database, reached the same way by both roles."""
    owner = make_url(TEST_DATABASE_URL)
    if "test" not in (owner.database or "").lower():
        raise RuntimeError("Refusing to run: the TEST_DATABASE_URL database name must contain 'test'.")
    if RUNTIME_DATABASE_URL:
        runtime = make_url(RUNTIME_DATABASE_URL)
        # Through a pooler on the same host (.github/workflows/pgbouncer.yml)
        # only the port differs; the pooler must forward to the same database.
        same = ((runtime.host, runtime.database) == (owner.host, owner.database)
                and (runtime.port == owner.port or os.environ.get("TEST_RUNTIME_THROUGH_POOLER") == "1"))
        if not same:
            raise RuntimeError("TEST_RUNTIME_DATABASE_URL must name the same server and database as TEST_DATABASE_URL.")
        if runtime.username == owner.username:
            raise RuntimeError("TEST_RUNTIME_DATABASE_URL must use the runtime role, not the schema owner.")


def engine() -> Engine:
    global _engine
    if _engine is None:
        check_test_database_urls()
        _engine = create_engine(
            TEST_DATABASE_URL,
            poolclass=NullPool,
            hide_parameters=True,
            connect_args={"options": INSPECTION_OPTIONS},
        )
    return _engine


def identity_signer() -> IdentitySigner:
    return IdentitySigner(TEST_IDENTITY_KEY_ID, parse_key(TEST_IDENTITY_KEY))


def drop_schema() -> None:
    """Drop every PhishGuard table and schema (disposable test database only)."""
    with engine().begin() as connection:
        connection.execute(text(f"DROP TABLE IF EXISTS {ALL_TABLES}, alembic_version CASCADE"))
        for schema in (RLS_SCHEMA, *IDENTITY_SCHEMAS, LIMITS_SCHEMA):
            connection.execute(text(f"DROP SCHEMA IF EXISTS {schema} CASCADE"))


def install_test_key() -> None:
    """(Re)install this run's key (disposable test database only)."""
    from app.db import identity_keys

    remove_test_keys()
    with engine().begin() as connection:
        identity_keys.install(connection, identity_signer())


def remove_test_keys() -> None:
    """Empty the key store, as an operator would before deliberately downgrading past 0004."""
    with engine().begin() as connection:
        if connection.execute(text("SELECT to_regclass('phishguard_keys.identity_keys') IS NOT NULL")).scalar():
            connection.execute(text("DELETE FROM phishguard_keys.identity_keys"))


def reset_schema(*, install_key: bool = True) -> None:
    """Drop every PhishGuard table, migrate an empty schema to head and install the test key.

    ``install_key=False`` leaves the key store empty, as right after ``flask db
    upgrade``: migration tests that walk back past 0004 need that (its
    downgrade refuses while keys are installed).
    """
    from alembic import command

    drop_schema()
    command.upgrade(alembic_config(TEST_DATABASE_URL), "head")
    if install_key:
        install_test_key()


def add_legacy_record(record: Any) -> None:
    """Store ``record`` with no owner, the way legacy analyses came to exist.

    Legacy records predate accounts: the sign-in-free workspace wrote them.
    Row-level security refuses unowned writes from a signed-in deployment,
    so this writes through the application's store on a workspace-context
    connection (the runtime role when configured), exactly as they originally were.
    """
    from app.db.context import WORKSPACE
    from app.db.engine import Database
    from app.db.history_repository import PostgresHistoryStore

    database = Database(APP_DATABASE_URL, pool_size=1, max_overflow=0, identity_provider=lambda: WORKSPACE,
                        identity_signer=identity_signer())
    try:
        PostgresHistoryStore(database).add(record, owner_id=None)
    finally:
        database.dispose()


def truncate_all() -> None:
    with engine().begin() as connection:
        connection.execute(text(f"TRUNCATE {ALL_TABLES} RESTART IDENTITY CASCADE"))
        if connection.execute(text(f"SELECT to_regclass('{LIMITS_SCHEMA}.counters') IS NOT NULL")).scalar():
            connection.execute(text(f"TRUNCATE {LIMITS_SCHEMA}.counters"))


def scalar(sql: str, **params: Any) -> Any:
    with engine().connect() as connection:
        return connection.execute(text(sql), params).scalar()


def execute(sql: str, **params: Any) -> None:
    with engine().begin() as connection:
        connection.execute(text(sql), params)


def dispose() -> None:
    global _engine
    if _engine is not None:
        _engine.dispose()
        _engine = None


@contextmanager
def time_travel(delta: timedelta) -> Iterator[None]:
    """Run the block as if ``delta`` had passed (identity code only)."""
    real_utcnow = clock.utcnow
    with patch.object(clock, "utcnow", lambda: real_utcnow() + delta):
        yield


class AuthTestConfig(TestingConfig):
    HISTORY_BACKEND = "database"
    DATABASE_URL = APP_DATABASE_URL
    MIGRATION_DATABASE_URL = TEST_DATABASE_URL
    DB_SSLMODE = None
    DB_POOL_SIZE = 2
    DB_MAX_OVERFLOW = 2
    DB_STARTUP_CHECK = False
    AUTH_ENABLED = True
    DB_IDENTITY_KEY = TEST_IDENTITY_KEY
    DB_IDENTITY_KEY_ID = TEST_IDENTITY_KEY_ID


class Browser:
    """A test client that behaves like the console: cookie jar plus in-memory CSRF token."""

    def __init__(self, app) -> None:
        self.client = app.test_client()
        self.csrf: str | None = None

    def _headers(self, extra: dict[str, str] | None) -> dict[str, str]:
        headers = {"X-CSRF-Token": self.csrf} if self.csrf else {}
        headers.update(extra or {})
        return headers

    def get(self, path: str, **kwargs):
        return self.client.get(path, **kwargs)

    def post(self, path: str, json: Any = None, headers: dict[str, str] | None = None):
        return self.client.post(path, json=json if json is not None else {}, headers=self._headers(headers))

    def put(self, path: str, json: Any = None, headers: dict[str, str] | None = None):
        return self.client.put(path, json=json if json is not None else {}, headers=self._headers(headers))

    def patch(self, path: str, json: Any = None, headers: dict[str, str] | None = None):
        return self.client.patch(path, json=json if json is not None else {}, headers=self._headers(headers))

    def delete(self, path: str, headers: dict[str, str] | None = None):
        return self.client.delete(path, headers=self._headers(headers))

    def register(self, email: str, password: str = PASSWORD, **extra: Any):
        response = self.post("/api/auth/register", {"email": email, "password": password, **extra})
        self._remember(response)
        return response

    def login(self, email: str, password: str = PASSWORD):
        response = self.post("/api/auth/login", {"email": email, "password": password})
        self._remember(response)
        return response

    def logout(self):
        return self.post("/api/auth/logout")

    def refresh(self):
        response = self.get("/api/auth/session")
        self.csrf = (response.get_json() or {}).get("csrf_token")
        return response

    def session_token(self) -> str | None:
        cookie = self.client.get_cookie("phishguard_session")
        return cookie.value if cookie is not None else None

    def _remember(self, response) -> None:
        body = response.get_json(silent=True) or {}
        if body.get("csrf_token"):
            self.csrf = body["csrf_token"]


def digest(token: str) -> bytes:
    return hashlib.sha256(token.encode("ascii")).digest()


class IdentityTestCase(unittest.TestCase):
    """Fresh tables and a fresh auth-enabled app for every test."""

    config: type = AuthTestConfig

    def setUp(self) -> None:
        truncate_all()
        self.app = create_app(self.config)

    def tearDown(self) -> None:
        self.app.extensions["database"].dispose()

    def use_config(self, config: type) -> None:
        """Swap in an app built from ``config`` (same database, fresh pool)."""
        self.app.extensions["database"].dispose()
        self.app = create_app(config)

    def browser(self) -> Browser:
        return Browser(self.app)

    def user(self, email: str, *, role: str = "user", password: str = PASSWORD) -> Browser:
        """A signed-in browser for a new account with ``role`` (set the way an operator would)."""
        browser = self.browser()
        response = browser.register(email, password)
        if response.status_code == 202:
            # Email delivery configured: registration never signs in directly.
            response = browser.login(email, password)
            self.assertEqual(response.status_code, 200, response.get_json())
        else:
            self.assertEqual(response.status_code, 201, response.get_json())
        if role != "user":
            execute("UPDATE users SET role = :role WHERE email = :email", role=role, email=email)
        return browser

    def user_id(self, email: str) -> str:
        return str(scalar("SELECT id FROM users WHERE email = :email", email=email))
