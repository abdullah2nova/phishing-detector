"""Alembic environment for PhishGuard.

Connection resolution order:
1. ``config.attributes["connection"]``   -- an open connection (tests)
2. ``config.attributes["database_url"]`` -- passed by `flask db ...`
3. ``MIGRATION_DATABASE_URL`` then ``DATABASE_URL`` from the environment
   (a local ``.env`` is loaded first when python-dotenv is installed;
   existing environment variables are never overridden).

The URL is never logged or written to alembic.ini.

TLS: ``config.attributes["sslmode"]`` (DB_SSLMODE, passed by `flask db ...`),
else the DB_SSLMODE environment variable, applies unless the URL names its own
sslmode -- the same rule as the application's engine. With APP_ENV=production
an unset DB_SSLMODE means "require" and a connection that could fall back to
clear text is refused, also for plain `alembic` (config.migration_sslmode).
Elsewhere, without either setting, libpq's default ("prefer") applies.
"""

from __future__ import annotations

import os
from logging.config import fileConfig

from alembic import context
from sqlalchemy import create_engine, pool

from app.db.models import Base

alembic_cfg = context.config

if alembic_cfg.config_file_name and alembic_cfg.attributes.get("configure_logger", True):
    fileConfig(alembic_cfg.config_file_name, disable_existing_loggers=False)

target_metadata = Base.metadata

# Fail fast instead of queueing behind long-running application locks.
MIGRATION_LOCK_TIMEOUT_MS = 10_000


def _database_url() -> str:
    url = alembic_cfg.attributes.get("database_url")
    if url:
        return url
    try:
        from dotenv import load_dotenv
    except ImportError:  # pragma: no cover - optional convenience
        pass
    else:
        load_dotenv(override=False)

    from config import normalize_database_url

    for name in ("MIGRATION_DATABASE_URL", "DATABASE_URL"):
        value = normalize_database_url(os.environ.get(name), setting=name)
        if value:
            return value
    raise RuntimeError("Set MIGRATION_DATABASE_URL or DATABASE_URL to a PostgreSQL URL before migrating.")


def _connect_args(url: str) -> dict:
    from config import _get_flag, _url_parameter, migration_sslmode

    args = {
        "connect_timeout": 10,
        "application_name": "phishguard-migrations",
        "options": f"-c lock_timeout={MIGRATION_LOCK_TIMEOUT_MS}",
    }
    sslmode = migration_sslmode(
        url,
        alembic_cfg.attributes.get("sslmode") or os.environ.get("DB_SSLMODE"),
        environment=os.environ.get("APP_ENV", "development"),
        terminated_locally=_get_flag("DB_TLS_TERMINATED_LOCALLY", False),
    )
    # An explicit sslmode in the URL (e.g. verify-full) is never weakened.
    if sslmode and _url_parameter(url, "sslmode") is None:
        args["sslmode"] = sslmode
    return args


def _configure(**kwargs) -> None:
    context.configure(
        target_metadata=target_metadata,
        compare_type=True,
        compare_server_default=True,
        **kwargs,
    )


# The whole run -- every revision between start and target -- is one
# transaction (PostgreSQL DDL is transactional). If any step fails, for
# example a downgrade guard refusing to drop data, the database stays at
# the revision it started from instead of stopping half-way.
SINGLE_TRANSACTION = {"transaction_per_migration": False}


def run_migrations_offline() -> None:
    """Emit SQL to stdout (``--sql``) for review by a DBA; nothing is executed."""
    _configure(url=_database_url(), literal_binds=True, dialect_opts={"paramstyle": "named"})
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    connection = alembic_cfg.attributes.get("connection")
    if connection is not None:
        _configure(connection=connection, **SINGLE_TRANSACTION)
        with context.begin_transaction():
            context.run_migrations()
        return

    url = _database_url()
    engine = create_engine(
        url,
        poolclass=pool.NullPool,
        hide_parameters=True,
        connect_args=_connect_args(url),
    )
    try:
        with engine.connect() as connection:
            _configure(connection=connection, **SINGLE_TRANSACTION)
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
