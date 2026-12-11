"""Operator commands for accounts.

    flask users create-admin --email E [--display-name N] [--password-stdin]
    flask users list
    flask users set-role EMAIL ROLE
    flask users suspend EMAIL
    flask users reactivate EMAIL
    flask users revoke-sessions EMAIL
    flask users reset-link EMAIL          one-time link printed to this terminal
    flask auth cleanup [--older-than-days N] [--yes]

There is no default administrator and no password on the command line:
create-admin prompts without echo (or reads stdin for automation), so the
password never lands in shell history or a process list. Every change is
audited with ``via: cli``.

These are operator tools: they connect as the schema owner
(MIGRATION_DATABASE_URL, else DATABASE_URL) and refuse to run otherwise.
The runtime role cannot create administrators, change roles or delete
sessions (migration 0004); the owner can, through the same database
functions the admin API uses, acting as nobody in particular.
"""

from __future__ import annotations

import sys
from contextlib import contextmanager
from datetime import timedelta
from typing import Callable, Iterator, TypeVar

import click
from flask import current_app
from flask.cli import AppGroup
from sqlalchemy import delete, func, or_, select, text
from sqlalchemy.exc import SQLAlchemyError

from app.auth import admin, audit, clock
from app.auth.accounts import issue_account_token, new_user_row, transaction
from app.auth.passwords import password_problem
from app.auth.validation import normalize_email
from app.db.account_models import AccountToken, User, UserSession
from app.db.engine import Database
from app.utils.errors import AppError

users_cli = AppGroup("users", help="Manage accounts (needs sign-in enabled).")
auth_cli = AppGroup("auth", help="Identity housekeeping.")

T = TypeVar("T")


# Whether this connection's login role is (a member of) the owner of the account tables.
_IS_OPERATOR = text(
    "SELECT pg_has_role(session_user, c.relowner, 'MEMBER') FROM pg_class AS c "
    "WHERE c.oid = to_regclass('public.users')"
)


def _require_auth() -> None:
    if "auth" not in current_app.extensions:
        raise click.ClickException(
            "Sign-in is not enabled. Set DATABASE_URL and leave AUTH_ENABLED unset (or true)."
        )


@contextmanager
def _operator_database() -> Iterator[Database]:
    """A connection as the schema owner, for the length of one command."""
    url = current_app.config.get("MIGRATION_DATABASE_URL") or current_app.config.get("DATABASE_URL")
    database = Database.from_config(current_app.config, logger=current_app.logger, url=url)
    try:
        try:
            with database.engine.connect() as connection:
                is_operator = bool(connection.execute(_IS_OPERATOR).scalar())
        except SQLAlchemyError as exc:
            raise click.ClickException(f"Cannot reach the database ({type(exc).__name__}).") from exc
        if not is_operator:
            raise click.ClickException(
                "Account commands must connect as the schema owner. Set MIGRATION_DATABASE_URL: "
                "the runtime role (DATABASE_URL) cannot change accounts directly (docs/ACCOUNT_OPERATIONS.md)."
            )
        yield database
    finally:
        database.dispose()


@contextmanager
def _operator() -> Iterator[Database]:
    """``_require_auth`` plus the owner connection for this command."""
    _require_auth()
    with _operator_database() as database:
        yield database


def _run(action: Callable[[], T]) -> T:
    """Turn application errors into clean CLI errors (no tracebacks, no internals)."""
    try:
        return action()
    except AppError as exc:
        raise click.ClickException(exc.message) from exc


def _user_id(email: str, database: Database):
    address = _run(lambda: normalize_email(email))
    with transaction(read_only=True, database=database) as session:
        user_id = session.scalar(select(User.id).where(User.email == address))
    if user_id is None:
        raise click.ClickException("No account with that email address.")
    return user_id


@users_cli.command("create-admin")
@click.option("--email", required=True, help="Email address of the new administrator.")
@click.option("--display-name", default=None, help="Optional display name.")
@click.option("--password-stdin", is_flag=True, help="Read the password from standard input instead of prompting.")
def create_admin_command(email: str, display_name: str | None, password_stdin: bool) -> None:
    """Create an administrator account. Prompts for the password."""
    with _operator() as database:
        _create_admin(database, email, display_name, password_stdin)


def _create_admin(database: Database, email: str, display_name: str | None, password_stdin: bool) -> None:
    address = _run(lambda: normalize_email(email))
    if password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = click.prompt("Password", hide_input=True, confirmation_prompt=True)
    problem = password_problem(password, min_length=current_app.config["PASSWORD_MIN_LENGTH"], email=address)
    if problem:
        raise click.ClickException(problem)
    password_hash = current_app.extensions["auth"].passwords.hash(password)

    # The owner writes the row directly: no function creates administrators.
    with transaction(database=database) as session:
        if session.scalar(select(User.id).where(User.email == address)) is not None:
            raise click.ClickException(
                "An account with this email already exists. Promote it with `flask users set-role EMAIL admin`."
            )
        user = new_user_row(address, password_hash, display_name)
        user.role = "admin"
        user.email_verified_at = clock.utcnow()  # the operator vouches for this address
        session.add(user)
        session.flush()
        audit.record(session, "user.created", target_id=user.id, details={"role": "admin", "via": "cli"})
    click.echo(f"Created administrator {address}.")


@users_cli.command("list")
def list_command() -> None:
    """List accounts: email, role, status."""
    with _operator() as database, transaction(read_only=True, database=database) as session:
        rows = session.execute(
            select(User.email, User.role, User.status, User.email_verified_at).order_by(User.created_at)
        ).all()
    for email, role, status, verified_at in rows:
        click.echo(f"{email}\t{role}\t{status}\t{'verified' if verified_at else 'unverified'}")
    click.echo(f"{len(rows)} account(s).")


@users_cli.command("set-role")
@click.argument("email")
@click.argument("role", type=click.Choice(["user", "analyst", "admin"]))
def set_role_command(email: str, role: str) -> None:
    """Change an account's role."""
    with _operator() as database:
        user = _run(lambda: admin.change_role(None, _user_id(email, database), role, via="cli", database=database))
    click.echo(f"{user['email']} is now {user['role']}.")


@users_cli.command("suspend")
@click.argument("email")
def suspend_command(email: str) -> None:
    """Suspend an account and end all of its sessions."""
    with _operator() as database:
        user = _run(lambda: admin.suspend_user(None, _user_id(email, database), via="cli", database=database))
    click.echo(f"{user['email']} is suspended.")


@users_cli.command("reactivate")
@click.argument("email")
def reactivate_command(email: str) -> None:
    """Lift a suspension (and any sign-in lockout)."""
    with _operator() as database:
        user = _run(lambda: admin.reactivate_user(None, _user_id(email, database), via="cli", database=database))
    click.echo(f"{user['email']} is active.")


@users_cli.command("revoke-sessions")
@click.argument("email")
def revoke_sessions_command(email: str) -> None:
    """Sign an account out everywhere."""
    with _operator() as database:
        revoked = _run(lambda: admin.revoke_user_sessions(None, _user_id(email, database), via="cli",
                                                          database=database))
    click.echo(f"Revoked {revoked} session(s).")


@users_cli.command("reset-link")
@click.argument("email")
def reset_link_command(email: str) -> None:
    """Print a one-time password reset link for an account.

    For servers without email delivery. The link is shown here once and is
    never logged; hand it to the account owner over a trusted channel.
    """
    minutes = current_app.config["AUTH_RESET_TOKEN_MINUTES"]
    with _operator() as database:
        user_id = _user_id(email, database)
        with transaction(database=database) as session:
            token = _run(lambda: issue_account_token(session, user_id, "password_reset", timedelta(minutes=minutes),
                                                     database=database))
            audit.record(session, "user.reset_link_issued", target_id=user_id, details={"via": "cli"})
    base = current_app.config.get("PUBLIC_BASE_URL") or "<console URL>"
    click.echo(f"{base}/reset-password#token={token}")
    click.echo(f"Valid once, for {minutes} minutes.")


@auth_cli.command("cleanup")
@click.option("--older-than-days", type=click.IntRange(min=1), default=30, show_default=True,
              help="Remove sessions and tokens that expired or were used/revoked this long ago.")
@click.option("--yes", is_flag=True, help="Actually delete. Without it the command is a dry run.")
def cleanup_command(older_than_days: int, yes: bool) -> None:
    """Delete long-dead sessions and one-time tokens. Accounts and audit events are kept."""
    cutoff = clock.utcnow() - timedelta(days=older_than_days)
    dead_sessions = or_(UserSession.expires_at < cutoff, UserSession.revoked_at < cutoff)
    dead_tokens = or_(AccountToken.expires_at < cutoff, AccountToken.consumed_at < cutoff)
    with _operator() as database, transaction(read_only=not yes, database=database) as session:
        if not yes:
            sessions = session.scalar(select(func.count()).select_from(UserSession).where(dead_sessions))
            tokens = session.scalar(select(func.count()).select_from(AccountToken).where(dead_tokens))
            click.echo(f"Dry run: {sessions} session(s) and {tokens} token(s) would be deleted. "
                       "Re-run with --yes to delete them.")
            return
        sessions = session.execute(delete(UserSession).where(dead_sessions)).rowcount
        tokens = session.execute(delete(AccountToken).where(dead_tokens)).rowcount
    click.echo(f"Deleted {sessions} session(s) and {tokens} token(s) older than {older_than_days} days.")
