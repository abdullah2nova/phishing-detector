"""Operator commands.

    flask db upgrade [REVISION] [--sql]   apply migrations (default: head)
    flask db downgrade REVISION           revert migrations (guarded when data exists)
    flask db revision -m MSG [--autogenerate]  draft a new migration for review
    flask db current                      applied vs. expected revision
    flask db check                        fail if models and database schema differ
    flask db status                       connectivity, schema, pool counters, size estimate
    flask history purge                   retention: delete old analyses (dry run by default)

Migrations connect with MIGRATION_DATABASE_URL when set (schema owner role),
otherwise DATABASE_URL. Nothing here prints a connection string.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import click
from flask import current_app
from flask.cli import AppGroup
from sqlalchemy import text

from app.db.history_repository import PURGE_BATCH_SIZE, PostgresHistoryStore
from app.db.schema import alembic_config, expected_head, schema_state
from app.utils.errors import StorageUnavailableError

db_cli = AppGroup("db", help="Manage the PostgreSQL schema (Alembic migrations).")
history_cli = AppGroup("history", help="Manage stored analysis history.")


def _migration_url() -> str:
    url = current_app.config.get("MIGRATION_DATABASE_URL") or current_app.config.get("DATABASE_URL")
    if not url:
        raise click.ClickException("Set DATABASE_URL (or MIGRATION_DATABASE_URL) to a PostgreSQL URL first.")
    return url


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

    command.upgrade(alembic_config(_migration_url()), revision, sql=sql)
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

    command.downgrade(alembic_config(_migration_url()), revision)
    click.echo(f"Database schema downgraded to {revision}.")


@db_cli.command("revision")
@click.option("-m", "--message", required=True, help="Short description, e.g. 'add analyses user_id'.")
@click.option("--autogenerate", is_flag=True, help="Diff the models against the database to draft operations.")
def revision_command(message: str, autogenerate: bool) -> None:
    """Create a new migration file in migrations/versions (always review it by hand)."""
    from alembic import command

    script = command.revision(alembic_config(_migration_url()), message=message, autogenerate=autogenerate)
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
        command.check(alembic_config(_migration_url()))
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
    click.echo(f"analyses:  ~{max(int(estimate or 0), 0)} rows (planner estimate)")
    click.echo("pool:      " + ", ".join(f"{key}={value}" for key, value in database.pool_status().items()))


@history_cli.command("purge")
@click.option("--older-than-days", type=click.IntRange(min=1), default=None,
              help="Delete analyses older than this many days (default: HISTORY_RETENTION_DAYS).")
@click.option("--yes", is_flag=True, help="Actually delete. Without it the command is a dry run.")
@click.option("--batch-size", type=click.IntRange(1, 50_000), default=PURGE_BATCH_SIZE, show_default=True)
def purge_command(older_than_days: int | None, yes: bool, batch_size: int) -> None:
    """Apply the retention policy. Never runs automatically."""
    store = current_app.extensions.get("history_store")
    if not isinstance(store, PostgresHistoryStore):
        raise click.ClickException("History purge requires the PostgreSQL backend (DATABASE_URL).")
    days = older_than_days or current_app.config.get("HISTORY_RETENTION_DAYS", 0)
    if not days:
        raise click.ClickException("Pass --older-than-days N or set HISTORY_RETENTION_DAYS to a positive number.")

    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    try:
        matching = store.count_older_than(cutoff)
        if not yes:
            click.echo(
                f"Dry run: {matching} analyses created before {cutoff.isoformat()} would be deleted. "
                "Re-run with --yes to delete them."
            )
            return
        deleted = store.purge_older_than(cutoff, batch_size=batch_size)
    except StorageUnavailableError as exc:
        raise click.ClickException(f"{exc.message} ({type(exc.__cause__).__name__})") from exc

    current_app.logger.info("history_purged", extra={
        "deleted_rows": deleted,
        "cutoff": cutoff.isoformat(),
        "retention_days": days,
    })
    click.echo(f"Deleted {deleted} analyses created before {cutoff.isoformat()}.")
