"""PostgreSQL persistence for analysis history (SQLAlchemy 2.x + psycopg 3).

Layout:
    engine.py              connection pool, sessions, health probes
    models.py              ORM models (schema source of truth for migrations)
    history_repository.py  PostgresHistoryStore -- same interface as the in-memory store
    schema.py              Alembic helpers (expected head, applied revision)
    cli.py                 `flask db ...` and `flask history purge`
"""

from __future__ import annotations

from flask import Flask
from sqlalchemy.exc import SQLAlchemyError

from app.db.engine import Database
from app.db.history_repository import PostgresHistoryStore
from app.db.schema import schema_state

__all__ = ["Database", "PostgresHistoryStore", "init_database", "check_database"]


def init_database(app: Flask) -> PostgresHistoryStore:
    """Create the engine and history store for ``app`` and register both."""
    database = Database.from_config(app.config, logger=app.logger)
    app.extensions["database"] = database
    store = PostgresHistoryStore(database, retention_days=app.config.get("HISTORY_RETENTION_DAYS", 0))
    if app.config.get("DB_STARTUP_CHECK", True):
        check_database(app, database)
    return store


def check_database(app: Flask, database: Database) -> str:
    """Probe connectivity and schema once and log a clear, credential-free outcome.

    Never raises: the application still starts when PostgreSQL is down, so
    liveness stays green while /health/ready reports the outage.
    """
    try:
        state = schema_state(database.current_revision())
    except SQLAlchemyError as exc:
        app.logger.warning("database_unavailable", extra={
            "database": database.safe_target,
            "error_type": type(exc).__name__,
        })
        return "unavailable"

    if state in ("ok", "unknown"):
        app.logger.info("database_connected", extra={"database": database.safe_target, "schema": state})
    else:
        app.logger.warning("database_schema_not_current", extra={
            "database": database.safe_target,
            "schema": state,
        })
    _log_transport(app, database)
    _log_row_security(app, database)
    _log_identity_trust(app, database)
    return state


def _log_transport(app: Flask, database: Database) -> None:
    """Record how the runtime connection is protected: what is allowed and what was negotiated.

    Production configuration already refuses settings that allow clear text;
    this also catches a server that negotiated less than expected, and flags
    encrypted connections whose server identity is not verified.
    """
    from config import database_transport

    url = app.config.get("DATABASE_URL")
    if not url:
        return
    allowed = database_transport(url, app.config.get("DB_SSLMODE"),
                                 terminated_locally=bool(app.config.get("DB_TLS_TERMINATED_LOCALLY")))
    try:
        negotiated = database.transport_state()
    except SQLAlchemyError as exc:
        app.logger.warning("database_transport_unknown", extra={"error_type": type(exc).__name__})
        return
    reason = f"{allowed} negotiated={negotiated}"
    production = app.config.get("ENVIRONMENT") == "production"
    if allowed == "verified" or not production:
        app.logger.info("database_transport", extra={"reason": reason})
    elif negotiated == "plaintext" and allowed != "local_proxy":
        app.logger.error("database_transport_not_encrypted", extra={"reason": reason})
    else:
        app.logger.warning("database_transport_server_not_verified", extra={"reason": reason})


def _log_row_security(app: Flask, database: Database) -> None:
    """Say loudly when the runtime role is not held to row-level security."""
    try:
        posture = database.row_security_state()
    except SQLAlchemyError as exc:
        app.logger.warning("database_row_security_unknown", extra={"error_type": type(exc).__name__})
        return
    if posture == "enforced":
        app.logger.info("database_row_security", extra={"reason": posture})
        return
    log = app.logger.error if app.config.get("DB_REQUIRE_ROW_SECURITY") else app.logger.warning
    log("database_row_security_not_enforced", extra={"reason": posture})


def _log_identity_trust(app: Flask, database: Database) -> None:
    """Say loudly when identities on the runtime connection cannot be trusted (migration 0004)."""
    try:
        posture = database.identity_trust_state()
    except SQLAlchemyError as exc:
        app.logger.warning("database_identity_trust_unknown", extra={"error_type": type(exc).__name__})
        return
    if posture == "enforced":
        app.logger.info("database_identity_trust", extra={"reason": posture})
        return
    log = app.logger.error if app.config.get("DB_REQUIRE_ROW_SECURITY") else app.logger.warning
    log("database_identity_trust_not_enforced", extra={"reason": posture})
