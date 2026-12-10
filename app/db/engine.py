"""Connection management: one SQLAlchemy engine (and pool) per Flask app.

Security notes
--------------
* ``hide_parameters=True`` keeps bound values (message text, URLs) out of
  SQLAlchemy exception messages and therefore out of logs.
* The database URL is never logged. ``safe_target`` exposes only
  ``host:port/database`` for diagnostics -- no user name, no password.
* Every statement uses bound parameters; nothing is string-formatted into SQL.
"""

from __future__ import annotations

import logging
import re
import time
from contextlib import contextmanager
from typing import Any, Iterator, Mapping

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import Session, sessionmaker

_WHITESPACE = re.compile(r"\s+")
MAX_LOGGED_STATEMENT_LENGTH = 500


class Database:
    """Owns the engine, hands out transactional sessions, and answers health probes."""

    def __init__(
        self,
        url: str,
        *,
        pool_size: int = 5,
        max_overflow: int = 5,
        pool_timeout: float = 10.0,
        pool_recycle: int = 1_800,
        connect_timeout: int = 5,
        statement_timeout_ms: int = 5_000,
        sslmode: str | None = None,
        slow_query_ms: int = 0,
        logger: logging.Logger | None = None,
        application_name: str = "phishguard",
    ) -> None:
        self._url = make_url(url)
        self._logger = logger or logging.getLogger(__name__)

        connect_args: dict[str, Any] = {
            "connect_timeout": connect_timeout,
            "application_name": application_name,
        }
        if statement_timeout_ms:
            connect_args["options"] = f"-c statement_timeout={int(statement_timeout_ms)}"
        # An explicit sslmode in the URL (e.g. verify-full) is never weakened.
        if sslmode and "sslmode" not in self._url.query:
            connect_args["sslmode"] = sslmode
        self.connect_args = dict(connect_args)

        self.engine: Engine = create_engine(
            self._url,
            pool_size=pool_size,
            max_overflow=max_overflow,
            pool_timeout=pool_timeout,
            pool_recycle=pool_recycle if pool_recycle > 0 else -1,
            pool_pre_ping=True,
            pool_use_lifo=True,
            hide_parameters=True,
            connect_args=connect_args,
        )
        self._sessions = sessionmaker(self.engine, expire_on_commit=False)
        if slow_query_ms > 0:
            _install_slow_query_logging(self.engine, slow_query_ms, self._logger)

    @classmethod
    def from_config(cls, config: Mapping[str, Any], *, logger: logging.Logger | None = None) -> "Database":
        return cls(
            config["DATABASE_URL"],
            pool_size=config.get("DB_POOL_SIZE", 5),
            max_overflow=config.get("DB_MAX_OVERFLOW", 5),
            pool_timeout=config.get("DB_POOL_TIMEOUT", 10.0),
            pool_recycle=config.get("DB_POOL_RECYCLE", 1_800),
            connect_timeout=config.get("DB_CONNECT_TIMEOUT", 5),
            statement_timeout_ms=config.get("DB_STATEMENT_TIMEOUT_MS", 5_000),
            sslmode=config.get("DB_SSLMODE"),
            slow_query_ms=config.get("DB_SLOW_QUERY_MS", 0),
            logger=logger,
        )

    @property
    def safe_target(self) -> str:
        """``host:port/database`` for logs -- never the user name or password."""
        return f"{self._url.host or 'localhost'}:{self._url.port or 5432}/{self._url.database or ''}"

    @contextmanager
    def session(self, *, read_only: bool = False) -> Iterator[Session]:
        """One unit of work: commits on success, rolls back on any error.

        ``read_only`` runs a REPEATABLE READ, READ ONLY transaction so that
        several aggregate queries observe one consistent snapshot.
        """
        with self._sessions.begin() as session:
            if read_only:
                session.connection(execution_options={
                    "isolation_level": "REPEATABLE READ",
                    "postgresql_readonly": True,
                })
            yield session

    def ping(self) -> None:
        """Round-trip ``SELECT 1``; raises a SQLAlchemy error when unreachable."""
        with self.engine.connect() as connection:
            connection.execute(text("SELECT 1"))

    def current_revision(self) -> str | None:
        """The applied Alembic revision, or ``None`` when no migration has run.

        Raises a SQLAlchemy error when the database cannot be reached.
        """
        with self.engine.connect() as connection:
            has_table = connection.execute(
                text("SELECT to_regclass('alembic_version') IS NOT NULL")
            ).scalar_one()
            if not has_table:
                return None
            return connection.execute(text("SELECT version_num FROM alembic_version")).scalar()

    def pool_status(self) -> dict[str, int]:
        """Point-in-time pool counters for monitoring (`flask db status`)."""
        pool = self.engine.pool
        return {
            "size": pool.size(),
            "checked_out": pool.checkedout(),
            "checked_in": pool.checkedin(),
            "overflow": pool.overflow(),
        }

    def dispose(self) -> None:
        self.engine.dispose()


def _compact_statement(statement: str) -> str:
    compact = _WHITESPACE.sub(" ", statement).strip()
    if len(compact) > MAX_LOGGED_STATEMENT_LENGTH:
        return compact[:MAX_LOGGED_STATEMENT_LENGTH] + "..."
    return compact


def _install_slow_query_logging(engine: Engine, threshold_ms: int, logger: logging.Logger) -> None:
    """Log statements slower than ``threshold_ms``.

    Only the SQL text (with placeholders) is logged. Bound parameters -- which
    contain analyzed messages and URLs -- are never logged.
    """

    @event.listens_for(engine, "before_cursor_execute")
    def _start_timer(conn, cursor, statement, parameters, context, executemany):  # noqa: ANN001
        conn.info["phishguard_query_started"] = time.perf_counter()

    @event.listens_for(engine, "after_cursor_execute")
    def _log_if_slow(conn, cursor, statement, parameters, context, executemany):  # noqa: ANN001
        started = conn.info.pop("phishguard_query_started", None)
        if started is None:
            return
        elapsed_ms = (time.perf_counter() - started) * 1000
        if elapsed_ms >= threshold_ms:
            logger.warning("slow_query", extra={
                "duration_ms": round(elapsed_ms, 1),
                "statement": _compact_statement(statement),
            })
