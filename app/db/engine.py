"""Connection management: one SQLAlchemy engine (and pool) per Flask app.

Security notes
--------------
* Row-level security: every transaction opened through ``session()`` first
  binds the caller's identity as transaction-local settings (see
  ``app/db/context.py``). It happens in one ``after_begin`` hook, so no
  repository method can forget it, and the settings end with the
  transaction, so a pooled connection never keeps them.
* Identity trust (migration 0004): the context is signed for this one
  transaction with ``DB_IDENTITY_KEY`` (``app/db/assertions.py``), and every
  change to accounts, sessions or one-time tokens goes through a database
  function that demands a signed capability (``capability()``). The runtime
  role cannot produce either without the key.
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
from typing import Any, Callable, Iterator, Mapping

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Connection, Engine, make_url
from sqlalchemy.orm import Session, SessionTransaction, sessionmaker

from app.db.assertions import (
    TRANSACTION_BINDING,
    IdentitySigner,
    TransactionBinding,
    check_key_id,
    parse_key,
)
from app.db.context import (
    ACCESS_MAINTENANCE,
    ACCESS_STANDARD,
    ANONYMOUS,
    BIND_CONTEXT,
    ELEVATIONS,
    DatabaseIdentity,
    access_mode,
    context_parameters,
    needs_assertion,
)

_WHITESPACE = re.compile(r"\s+")
MAX_LOGGED_STATEMENT_LENGTH = 500

IdentityProvider = Callable[[], DatabaseIdentity]

# Tables whose rows the database itself restricts (migration 0003).
PROTECTED_TABLES = ("analyses", "url_findings", "detection_indicators")

# Session.info keys: what a transaction asked for, and the mode it was bound to.
_ELEVATION = "phishguard_elevation"
_MAINTENANCE = "phishguard_maintenance"
_BINDING = "phishguard_binding"
ACCESS_INFO_KEY = "phishguard_access"


class IdentityKeyMissing(RuntimeError):
    """No DB_IDENTITY_KEY is configured, so nothing can be signed (fails closed)."""


DEFAULT_KEY_ID = "k1"


def signer_from_config(config: Mapping[str, Any]) -> IdentitySigner | None:
    """The signer for ``DB_IDENTITY_KEY`` / ``DB_IDENTITY_KEY_ID``, or None when no key is set.

    A key that is set but malformed stops startup (IdentityKeyError): a typo
    must never silently fall back to "no key".
    """
    raw = config.get("DB_IDENTITY_KEY")
    if raw is None or not str(raw).strip():
        return None
    key_id = check_key_id(str(config.get("DB_IDENTITY_KEY_ID") or DEFAULT_KEY_ID).strip())
    return IdentitySigner(key_id, parse_key(str(raw)))


# Whether the connected role is actually held to the policies. Catalog only.
_ROW_SECURITY_PROBE = text(
    "SELECT r.rolsuper OR r.rolbypassrls AS bypasses, "
    "count(c.oid) AS tables, "
    "coalesce(bool_and(c.relrowsecurity AND c.relforcerowsecurity), false) AS forced, "
    "coalesce(bool_or(pg_has_role(current_user, c.relowner, 'MEMBER')), false) AS owns, "
    "coalesce(bool_or(has_table_privilege(c.oid, 'UPDATE') OR has_table_privilege(c.oid, 'DELETE') "
    "OR has_table_privilege(c.oid, 'TRUNCATE')), false) AS can_rewrite "
    "FROM pg_roles r LEFT JOIN pg_class c ON c.oid IN ("
    "to_regclass('public.analyses'), to_regclass('public.url_findings'), "
    "to_regclass('public.detection_indicators')) "
    "WHERE r.rolname = current_user GROUP BY r.rolsuper, r.rolbypassrls"
)


# Whether the connected role can change identities directly or read secrets
# (migration 0004 removes all of these from the runtime role). Catalog only.
_IDENTITY_PRIVILEGE_PROBE = text(
    "SELECT to_regnamespace('phishguard_keys') IS NOT NULL AND to_regprocedure("
    "'phishguard_rls.assertion_state()') IS NOT NULL AS migrated, "
    "r.rolsuper AS superuser, "
    "coalesce(bool_or(has_table_privilege(c.oid, 'INSERT') OR has_table_privilege(c.oid, 'UPDATE') "
    "OR has_table_privilege(c.oid, 'DELETE') OR has_table_privilege(c.oid, 'TRUNCATE')), false) AS can_write, "
    "coalesce(bool_or(c.relname = 'users' AND has_column_privilege(c.oid, 'password_hash', 'SELECT')), false) "
    "AS reads_hashes "
    "FROM pg_roles r LEFT JOIN pg_class c ON c.oid IN ("
    "to_regclass('public.users'), to_regclass('public.user_sessions'), "
    "to_regclass('public.account_tokens'), to_regclass('public.system_settings')) "
    "WHERE r.rolname = current_user GROUP BY r.rolsuper"
)
_SEES_KEYS = text("SELECT has_schema_privilege('phishguard_keys', 'USAGE')")
_ASSERTION_STATE = text("SELECT phishguard_rls.assertion_state()")
# Every role may read pg_stat_ssl for its own backend.
_TRANSPORT_PROBE = text("SELECT ssl, version FROM pg_stat_ssl WHERE pid = pg_backend_pid()")


def _anonymous() -> DatabaseIdentity:
    return ANONYMOUS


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
        tcp_user_timeout_ms: int = 10_000,
        sslmode: str | None = None,
        slow_query_ms: int = 0,
        logger: logging.Logger | None = None,
        application_name: str = "phishguard",
        identity_provider: IdentityProvider | None = None,
        identity_signer: IdentitySigner | None = None,
    ) -> None:
        self._url = make_url(url)
        # Without a signer every signed context is bound unsigned, and the
        # database refuses it: no rows, no account changes (fail closed).
        self._signer = identity_signer
        self._logger = logger or logging.getLogger(__name__)
        # Until the application installs one, every transaction is anonymous
        # and protected rows stay invisible (fail closed).
        self._identity_provider: IdentityProvider = identity_provider or _anonymous

        connect_args: dict[str, Any] = {
            "connect_timeout": connect_timeout,
            "application_name": application_name,
        }
        if statement_timeout_ms:
            connect_args["options"] = f"-c statement_timeout={int(statement_timeout_ms)}"
        if tcp_user_timeout_ms:
            # A dead peer is noticed in seconds, not after the kernel's default
            # retransmission limit (about 15 minutes): keepalives probe after
            # 10 s of silence, and unacknowledged data or probes end the
            # connection after tcp_user_timeout. The request then fails with
            # a database error (503) and the pool opens a fresh connection.
            connect_args.update({
                "keepalives": 1,
                "keepalives_idle": 10,
                "keepalives_interval": 5,
                "keepalives_count": 3,
                "tcp_user_timeout": int(tcp_user_timeout_ms),
            })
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
        event.listen(self._sessions, "after_begin", self._bind_identity)
        if slow_query_ms > 0:
            _install_slow_query_logging(self.engine, slow_query_ms, self._logger)

    @classmethod
    def from_config(
        cls,
        config: Mapping[str, Any],
        *,
        logger: logging.Logger | None = None,
        url: str | None = None,
    ) -> "Database":
        """Build from Flask config; ``url`` overrides DATABASE_URL (the purge uses the owner's URL)."""
        return cls(
            url or config["DATABASE_URL"],
            identity_signer=signer_from_config(config),
            pool_size=config.get("DB_POOL_SIZE", 5),
            max_overflow=config.get("DB_MAX_OVERFLOW", 5),
            pool_timeout=config.get("DB_POOL_TIMEOUT", 10.0),
            pool_recycle=config.get("DB_POOL_RECYCLE", 1_800),
            connect_timeout=config.get("DB_CONNECT_TIMEOUT", 5),
            statement_timeout_ms=config.get("DB_STATEMENT_TIMEOUT_MS", 5_000),
            tcp_user_timeout_ms=config.get("DB_TCP_USER_TIMEOUT_MS", 10_000),
            sslmode=config.get("DB_SSLMODE"),
            slow_query_ms=config.get("DB_SLOW_QUERY_MS", 0),
            logger=logger,
        )

    @property
    def redacted_url(self) -> str:
        """The URL with its password masked: enough to read the host and query (sslmode), never a secret."""
        return self._url.render_as_string(hide_password=True)

    @property
    def safe_target(self) -> str:
        """``host:port/database`` for logs -- never the user name or password."""
        return f"{self._url.host or 'localhost'}:{self._url.port or 5432}/{self._url.database or ''}"

    def use_identity_provider(self, provider: IdentityProvider) -> None:
        """Install the callable that says who the current caller is (app/auth/runtime.py)."""
        if not callable(provider):
            raise TypeError("The identity provider must be callable.")
        self._identity_provider = provider

    @property
    def signer(self) -> IdentitySigner | None:
        return self._signer

    def identity(self) -> DatabaseIdentity:
        identity = self._identity_provider()
        if not isinstance(identity, DatabaseIdentity):
            raise TypeError(f"The identity provider returned {type(identity).__name__}, not a DatabaseIdentity.")
        return identity

    @contextmanager
    def session(self, *, read_only: bool = False, elevation: str | None = None) -> Iterator[Session]:
        """One unit of work: commits on success, rolls back on any error.

        ``read_only`` runs a REPEATABLE READ, READ ONLY transaction so that
        several aggregate queries observe one consistent snapshot.

        ``elevation`` ("all" or "unowned") asks for a wider history read. It
        only names the request; the database grants it solely to a verified,
        active administrator, and the caller is responsible for the audit.
        """
        if elevation not in ELEVATIONS:
            raise ValueError(f"Unknown elevation: {elevation!r}.")
        with self._transaction({_ELEVATION: elevation}, read_only=read_only) as session:
            yield session

    @contextmanager
    def maintenance_session(self) -> Iterator[Session]:
        """Operator maintenance (the retention purge) across every owner.

        The maintenance policies apply to the schema owner role only: opened
        on the runtime role's connection, this sees no protected rows at all.
        """
        with self._transaction({_MAINTENANCE: True}, read_only=False) as session:
            yield session

    @contextmanager
    def _transaction(self, info: dict[str, Any], *, read_only: bool) -> Iterator[Session]:
        with self._sessions(info=dict(info)) as session, session.begin():
            if read_only:
                session.connection(execution_options={
                    "isolation_level": "REPEATABLE READ",
                    "postgresql_readonly": True,
                })
            yield session

    def _bind_identity(self, session: Session, transaction: SessionTransaction, connection: Connection) -> None:
        """First statements of every transaction: bind identity and access mode, transaction-locally.

        A context the database only honours when signed costs one extra round
        trip: the server's backend PID and transaction start time, which the
        signature is bound to.
        """
        session.info[_BINDING] = None
        if session.info.get(_MAINTENANCE):
            identity, access = ANONYMOUS, ACCESS_MAINTENANCE
        else:
            identity = self.identity()
            access = access_mode(identity, session.info.get(_ELEVATION))
        assertion = ""
        if needs_assertion(identity, access) and self._signer is not None:
            binding = self._binding(session, connection)
            assertion = self._signer.assertion(
                binding,
                str(identity.user_id) if identity.user_id else "",
                str(identity.session_id) if identity.session_id else "",
                access,
            )
        connection.execute(BIND_CONTEXT, context_parameters(identity, access, assertion))
        session.info[ACCESS_INFO_KEY] = access

    def _binding(self, session: Session, connection: Connection | None = None) -> TransactionBinding:
        binding = session.info.get(_BINDING)
        if binding is None:
            row = (connection or session.connection()).execute(TRANSACTION_BINDING).one()
            binding = TransactionBinding(int(row[0]), int(row[1]))
            session.info[_BINDING] = binding
        return binding

    def capability(self, session: Session, purpose: str, *args: object) -> str:
        """Authorize one call of ``phishguard_auth.<purpose>(*args, capability)`` in this transaction.

        The signature covers the purpose, every argument and this transaction,
        so it cannot be reused for other arguments or replayed later.
        """
        if self._signer is None:
            raise IdentityKeyMissing("DB_IDENTITY_KEY is not configured.")
        return self._signer.capability(self._binding(session), purpose, args)

    def transport_state(self) -> str:
        """What one pooled connection actually negotiated: ``TLSv1.3`` (etc.) or ``plaintext``.

        Configuration says what is *allowed*; this says what happened. Raises a
        SQLAlchemy error when the database cannot be reached.
        """
        with self.engine.connect() as connection:
            row = connection.execute(_TRANSPORT_PROBE).first()
        if row is None or not row.ssl:
            return "plaintext"
        return str(row.version or "tls")

    def row_security_state(self) -> str:
        """Whether this connection's role is really held to the row-level security policies.

        ``enforced``  RLS is on and forced, and the role cannot switch it off or bypass it
        ``weak``      the role owns the tables, or may UPDATE/DELETE/TRUNCATE them
        ``bypassed``  superuser/BYPASSRLS role, or RLS is off on a protected table
        ``missing``   the protected tables do not exist (schema not migrated)

        Raises a SQLAlchemy error when the database cannot be reached.
        """
        with self.engine.connect() as connection:
            row = connection.execute(_ROW_SECURITY_PROBE).one()
        if row.tables < len(PROTECTED_TABLES):
            return "missing"
        if row.bypasses or not row.forced:
            return "bypassed"
        if row.owns or row.can_rewrite:
            return "weak"
        return "enforced"

    def identity_trust_state(self) -> str:
        """Whether identities on this connection can be trusted (migration 0004).

        ``enforced``          the role cannot write identity tables, read password
                              hashes or see the key store, and a context signed
                              with the configured key verifies in the database
        ``weak``              the role can do one of those things (owner, superuser,
                              or grants added by hand)
        ``no_key``            DB_IDENTITY_KEY is not configured
        ``key_not_installed`` the configured key ID is unknown or retired in the database
        ``key_mismatch``      the key ID is installed with different key material
        ``missing``           migration 0004 is not applied

        Raises a SQLAlchemy error when the database cannot be reached.
        """
        with self.engine.connect() as connection:
            row = connection.execute(_IDENTITY_PRIVILEGE_PROBE).one()
            if not row.migrated:
                return "missing"
            if row.superuser or row.can_write or row.reads_hashes or connection.execute(_SEES_KEYS).scalar():
                return "weak"
            if self._signer is None:
                return "no_key"
            connection.rollback()  # end the probe's implicit transaction; sign a fresh one
            with connection.begin():
                pid, started = connection.execute(TRANSACTION_BINDING).one()
                assertion = self._signer.assertion(TransactionBinding(int(pid), int(started)), "", "", ACCESS_STANDARD)
                connection.execute(BIND_CONTEXT, context_parameters(ANONYMOUS, ACCESS_STANDARD, assertion))
                state = connection.execute(_ASSERTION_STATE).scalar()
        return {"valid": "enforced", "unknown_key": "key_not_installed"}.get(state, "key_mismatch")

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
