"""Operator commands.

    flask db upgrade [REVISION] [--sql]   apply migrations (default: head)
    flask db downgrade REVISION           revert migrations (guarded when data exists)
    flask db revision -m MSG [--autogenerate]  draft a new migration for review
    flask db current                      applied vs. expected revision
    flask db check                        fail if models and database schema differ
    flask db status                       connectivity, schema, row security, identity trust, pool, size
    flask db identity-key install         store DB_IDENTITY_KEY's HMAC pads (migration 0004)
    flask db identity-key retire KEY_ID   stop accepting a key (after rotating to a new one)
    flask db identity-key status          stored keys and whether DB_IDENTITY_KEY matches one
    flask history purge                   retention: delete old analyses (dry run by default)

Migrations and the retention purge connect with MIGRATION_DATABASE_URL when
set (schema owner role), otherwise DATABASE_URL. The runtime role cannot
delete stored analyses (migration 0003), so the purge refuses to run on its
connection. Nothing here prints a connection string, and the identity-key
commands never print key material.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import click
from flask import current_app
from flask.cli import AppGroup
from sqlalchemy import text
from sqlalchemy.exc import ProgrammingError, SQLAlchemyError

from app.db import identity_keys
from app.db.engine import Database, signer_from_config
from app.db.history_repository import PURGE_BATCH_SIZE, HistoryRetention, PostgresHistoryStore
from app.db.schema import alembic_config, expected_head, schema_state
from app.utils.errors import StorageUnavailableError

db_cli = AppGroup("db", help="Manage the PostgreSQL schema (Alembic migrations).")
history_cli = AppGroup("history", help="Manage stored analysis history.")


def _migration_url() -> str:
    url = current_app.config.get("MIGRATION_DATABASE_URL") or current_app.config.get("DATABASE_URL")
    if not url:
        raise click.ClickException("Set DATABASE_URL (or MIGRATION_DATABASE_URL) to a PostgreSQL URL first.")
    return url


def _alembic():
    """Alembic config for the owner URL, with the same DB_SSLMODE the application uses."""
    return alembic_config(_migration_url(), sslmode=current_app.config.get("DB_SSLMODE"))


def _database():
    database = current_app.extensions.get("database")
    if database is None:
        raise click.ClickException(
            "The PostgreSQL history backend is not active. Set DATABASE_URL "
            "(and leave HISTORY_BACKEND unset or set it to 'database')."
        )
    return database


@db_cli.command("upgrade")
@click.argument("revision", default="head")
@click.option("--sql", is_flag=True, help="Print the SQL for review instead of executing it.")
def upgrade_command(revision: str, sql: bool) -> None:
    """Apply migrations up to REVISION (default: head). Safe to re-run."""
    from alembic import command

    command.upgrade(_alembic(), revision, sql=sql)
    if not sql:
        click.echo(f"Database schema is at {revision}.")


@db_cli.command("downgrade")
@click.argument("revision")
def downgrade_command(revision: str) -> None:
    """Revert migrations to REVISION (e.g. -1 or base).

    Migrations that would drop stored analyses refuse to run while data
    exists unless ALLOW_DESTRUCTIVE_DOWNGRADE=1 is set. Back up first.
    """
    from alembic import command

    command.downgrade(_alembic(), revision)
    click.echo(f"Database schema downgraded to {revision}.")


@db_cli.command("revision")
@click.option("-m", "--message", required=True, help="Short description, e.g. 'add analyses user_id'.")
@click.option("--autogenerate", is_flag=True, help="Diff the models against the database to draft operations.")
def revision_command(message: str, autogenerate: bool) -> None:
    """Create a new migration file in migrations/versions (always review it by hand)."""
    from alembic import command

    script = command.revision(_alembic(), message=message, autogenerate=autogenerate)
    path = getattr(script, "path", None)
    click.echo(f"Created {path or 'migration'} -- review it before committing.")


@db_cli.command("current")
def current_command() -> None:
    """Show the applied revision and the revision this code expects."""
    applied = _database().current_revision()
    click.echo(f"applied:  {applied or '(none)'}")
    click.echo(f"expected: {expected_head() or '(unknown)'}")
    click.echo(f"schema:   {schema_state(applied)}")


@db_cli.command("check")
def check_command() -> None:
    """Exit non-zero if the ORM models and the database schema have drifted."""
    from alembic import command
    from alembic.util.exc import CommandError

    try:
        command.check(_alembic())
    except CommandError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo("No schema drift: models match the migrated database.")


@db_cli.command("status")
def status_command() -> None:
    """Connectivity, schema state, pool counters and table size estimate."""
    database = _database()
    applied = database.current_revision()
    with database.engine.connect() as connection:
        version = connection.execute(text("SHOW server_version")).scalar_one()
        estimate = connection.execute(text(
            "SELECT COALESCE(reltuples, 0)::bigint FROM pg_class WHERE oid = to_regclass('analyses')"
        )).scalar()
    click.echo(f"database:  {database.safe_target} (PostgreSQL {version})")
    click.echo(f"schema:    {schema_state(applied)} (applied {applied or '-'}, expected {expected_head() or '-'})")
    from config import database_transport

    allowed = database_transport(database.redacted_url, current_app.config.get("DB_SSLMODE"),
                                 terminated_locally=bool(current_app.config.get("DB_TLS_TERMINATED_LOCALLY")))
    click.echo(f"transport: {allowed}, negotiated {database.transport_state()} (see docs/ENCRYPTION.md)")
    click.echo(f"row security: {database.row_security_state()} (see docs/ROW_LEVEL_SECURITY.md)")
    click.echo(f"identity trust: {database.identity_trust_state()} (see docs/IDENTITY_TRUST.md)")
    click.echo(f"analyses:  ~{max(int(estimate or 0), 0)} rows (planner estimate)")
    click.echo("pool:      " + ", ".join(f"{key}={value}" for key, value in database.pool_status().items()))


@db_cli.group("identity-key")
def identity_key_cli() -> None:
    """Manage the identity keys stored in the database (schema owner; docs/IDENTITY_TRUST.md)."""


def _configured_signer():
    try:
        return signer_from_config(current_app.config)
    except ValueError as exc:  # IdentityKeyError: malformed key or key ID
        raise click.ClickException(str(exc)) from None


def _with_key_store(action):
    """Run ``action(connection)`` in one owner transaction, with operator-friendly errors."""
    database = Database.from_config(current_app.config, logger=current_app.logger, url=_migration_url())
    try:
        with database.engine.begin() as connection:
            if not connection.execute(text("SELECT to_regnamespace('phishguard_keys') IS NOT NULL")).scalar():
                raise click.ClickException("Migration 0004 is not applied. Run `flask db upgrade` first.")
            return action(connection)
    except identity_keys.KeyStoreError as exc:
        raise click.ClickException(str(exc)) from None
    except ProgrammingError as exc:
        if getattr(exc.orig, "sqlstate", None) == "42501":
            raise click.ClickException(
                "Only the schema owner can manage identity keys. Set MIGRATION_DATABASE_URL."
            ) from None
        raise click.ClickException(f"Key store error ({type(exc.orig).__name__}).") from None
    except SQLAlchemyError as exc:
        raise click.ClickException(f"Cannot reach the database ({type(exc).__name__}).") from None
    finally:
        database.dispose()


@identity_key_cli.command("install")
def identity_key_install_command() -> None:
    """Store the configured DB_IDENTITY_KEY under DB_IDENTITY_KEY_ID. Never overwrites."""
    signer = _configured_signer()
    if signer is None:
        raise click.ClickException(
            "Set DB_IDENTITY_KEY (URL-safe base64 of 32-64 random bytes) and DB_IDENTITY_KEY_ID first."
        )
    _with_key_store(lambda connection: identity_keys.install(connection, signer))
    click.echo(f"Installed identity key '{signer.key_id}'. Restart the application with the same "
               "DB_IDENTITY_KEY / DB_IDENTITY_KEY_ID, then check `flask db status`.")


@identity_key_cli.command("retire")
@click.argument("key_id")
@click.option("--allow-last", is_flag=True, help="Allow retiring the only active key (refuses every signed request).")
def identity_key_retire_command(key_id: str, allow_last: bool) -> None:
    """Stop accepting signatures made with KEY_ID (the ID is never reused)."""
    try:
        _with_key_store(lambda connection: identity_keys.retire(connection, key_id, allow_last=allow_last))
    except ValueError as exc:  # malformed key ID
        raise click.ClickException(str(exc)) from None
    click.echo(f"Retired identity key '{key_id}'.")


@identity_key_cli.command("status")
def identity_key_status_command() -> None:
    """List stored key IDs and whether the configured key matches one. Never prints key material."""
    signer = _configured_signer()
    keys = _with_key_store(lambda connection: identity_keys.stored_keys(connection, signer))
    for key in keys:
        state = "retired " + key.retired_at.isoformat() if key.retired_at else "active"
        configured = "  <- DB_IDENTITY_KEY (matches)" if key.matches_configured else (
            "  <- DB_IDENTITY_KEY_ID, but the key material DIFFERS" if signer and key.key_id == signer.key_id else ""
        )
        click.echo(f"{key.key_id}\t{state}\tcreated {key.created_at.isoformat()}{configured}")
    click.echo(f"{len(keys)} key(s) stored.")
    if signer is None:
        click.echo("DB_IDENTITY_KEY is not configured in this environment.")
    elif not any(key.matches_configured and key.retired_at is None for key in keys):
        raise click.ClickException(f"The configured key '{signer.key_id}' is not installed and active.")


@history_cli.command("purge")
@click.option("--older-than-days", type=click.IntRange(min=1), default=None,
              help="Delete analyses older than this many days (default: HISTORY_RETENTION_DAYS).")
@click.option("--yes", is_flag=True, help="Actually delete. Without it the command is a dry run.")
@click.option("--batch-size", type=click.IntRange(1, 50_000), default=PURGE_BATCH_SIZE, show_default=True)
def purge_command(older_than_days: int | None, yes: bool, batch_size: int) -> None:
    """Apply the retention policy. Never runs automatically.

    Runs as the schema owner (MIGRATION_DATABASE_URL): deleting other users'
    analyses is an operator task, not something the runtime role can do.
    Every confirmed purge is written to the audit trail.
    """
    store = current_app.extensions.get("history_store")
    if not isinstance(store, PostgresHistoryStore):
        raise click.ClickException("History purge requires the PostgreSQL backend (DATABASE_URL).")
    days = older_than_days or current_app.config.get("HISTORY_RETENTION_DAYS", 0)
    if not days:
        raise click.ClickException("Pass --older-than-days N or set HISTORY_RETENTION_DAYS to a positive number.")

    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    database = Database.from_config(current_app.config, logger=current_app.logger, url=_migration_url())
    try:
        retention = HistoryRetention(database)
        if not retention.can_maintain():
            raise click.ClickException(
                "The retention purge must connect as the schema owner. Set MIGRATION_DATABASE_URL: "
                "the runtime role (DATABASE_URL) cannot delete stored analyses."
            )
        matching = retention.count_older_than(cutoff)
        if not yes:
            click.echo(
                f"Dry run: {matching} analyses created before {cutoff.isoformat()} would be deleted. "
                "Re-run with --yes to delete them."
            )
            return
        deleted = retention.purge_older_than(cutoff, batch_size=batch_size)
        _audit_purge(database, deleted=deleted, cutoff=cutoff, days=days)
    except StorageUnavailableError as exc:
        raise click.ClickException(f"{exc.message} ({type(exc.__cause__).__name__})") from exc
    finally:
        database.dispose()

    current_app.logger.info("history_purged", extra={
        "deleted_rows": deleted,
        "cutoff": cutoff.isoformat(),
        "retention_days": days,
    })
    click.echo(f"Deleted {deleted} analyses created before {cutoff.isoformat()}.")


def _audit_purge(database: Database, *, deleted: int, cutoff: datetime, days: int) -> None:
    from sqlalchemy.exc import SQLAlchemyError

    from app.auth import audit

    try:
        with database.maintenance_session() as session:
            audit.record(session, "history.purged", details={
                "deleted": deleted,
                "cutoff": cutoff.isoformat(),
                "retention_days": days,
            })
    except SQLAlchemyError as exc:
        raise StorageUnavailableError() from exc
