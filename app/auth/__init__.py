"""Identity and access management for PhishGuard.

Layout:
    permissions.py     roles -> permissions (the authorization model)
    policy.py          endpoint policies, CSRF checks, deny-by-default enforcement
    sessions.py        server-side sessions and the request principal
    passwords.py       Argon2id hashing and the password policy
    tokens.py          random tokens, digests, CSRF tokens
    accounts.py        registration, sign-in, recovery, verification, own account
    admin.py           user management and the audit trail
    access.py          which analyses a request may see (ownership scopes)
    audit.py           audit event writer
    mail.py            email adapters (none / file / smtp)
    system_settings.py runtime settings administrators control
    cli.py             `flask users ...` and `flask auth cleanup`

Sign-in is optional. Without it (no PostgreSQL, or AUTH_ENABLED=false) the
console is a single local workspace, exactly as before accounts existed.
"""

from __future__ import annotations

import secrets
from datetime import timedelta
from pathlib import Path

from flask import Flask


def init_auth(app: Flask) -> None:
    """Resolve the auth mode, then register hooks and services for ``app``."""
    from app.auth.policy import init_policy_hooks
    from config import resolve_auth_enabled, resolve_history_backend

    backend = resolve_history_backend(app.config.get("HISTORY_BACKEND"), app.config.get("DATABASE_URL"))
    enabled = resolve_auth_enabled(app.config.get("AUTH_ENABLED"), backend)
    app.config["AUTH_ENABLED"] = enabled
    init_policy_hooks(app)

    database = app.extensions.get("database")
    if database is not None:
        # Row-level security: tell the database who is asking, in both modes.
        from app.auth.runtime import database_identity_provider

        database.use_identity_provider(database_identity_provider(app))
    if not enabled:
        return

    if database is None:
        raise RuntimeError("AUTH_ENABLED requires the PostgreSQL history backend (DATABASE_URL).")
    app.extensions["auth"] = _build_runtime(app, database)


def _build_runtime(app: Flask, database):
    from app.auth.mail import create_dispatcher
    from app.auth.passwords import PasswordService
    from app.auth.runtime import AuthRuntime
    from app.auth.sessions import SessionStore, cookie_name

    secret_key = app.config.get("SECRET_KEY")
    if not secret_key:
        # Development convenience only (production refuses to start without
        # SECRET_KEY). Sessions survive a restart; CSRF tokens are simply
        # re-issued by the next /api/auth/session call.
        secret_key = secrets.token_hex(32)
        app.config["SECRET_KEY"] = secret_key
        app.logger.warning("auth_secret_key_ephemeral")

    secure = bool(app.config["AUTH_COOKIE_SECURE"])
    return AuthRuntime(
        database=database,
        passwords=PasswordService(
            time_cost=app.config["ARGON2_TIME_COST"],
            memory_cost_kib=app.config["ARGON2_MEMORY_COST_KIB"],
            parallelism=app.config["ARGON2_PARALLELISM"],
        ),
        sessions=SessionStore(
            database,
            lifetime=timedelta(hours=app.config["AUTH_SESSION_LIFETIME_HOURS"]),
            idle_timeout=timedelta(minutes=app.config["AUTH_SESSION_IDLE_MINUTES"]),
        ),
        mail=create_dispatcher(app.config, root=Path(app.root_path).parent, logger=app.logger),
        cookie_name=cookie_name(secure),
        cookie_secure=secure,
        cookie_samesite=app.config["AUTH_COOKIE_SAMESITE"],
        secret_key=secret_key,
    )
