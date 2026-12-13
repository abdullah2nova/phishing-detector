"""Per-application identity services and request-scoped helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from flask import Flask, current_app, g, has_app_context, request
from sqlalchemy.exc import SQLAlchemyError

from app.auth.errors import AuthenticationRequired
from app.auth.mail import MailDispatcher
from app.auth.passwords import PasswordService
from app.auth.sessions import IssuedSession, Principal, SessionStore
from app.db.context import ANONYMOUS, WORKSPACE, DatabaseIdentity
from app.db.engine import Database
from app.utils.errors import StorageUnavailableError


@dataclass
class AuthRuntime:
    database: Database
    passwords: PasswordService
    sessions: SessionStore
    mail: MailDispatcher
    cookie_name: str
    cookie_secure: bool
    cookie_samesite: str
    secret_key: str = field(repr=False)


def auth_enabled() -> bool:
    return bool(current_app.config.get("AUTH_ENABLED")) and "auth" in current_app.extensions


def auth_runtime() -> AuthRuntime:
    return current_app.extensions["auth"]


def session_cookie_value() -> str | None:
    return request.cookies.get(auth_runtime().cookie_name)


def current_principal() -> Principal | None:
    """The signed-in user, resolved lazily and at most once per request.

    Lazy on purpose: public endpoints such as /health never touch the
    database just because the browser happened to send a cookie.
    """
    if not auth_enabled():
        return None
    if not getattr(g, "_principal_resolved", False):
        token = session_cookie_value()
        try:
            principal = auth_runtime().sessions.resolve(token) if token else None
        except SQLAlchemyError as exc:
            raise StorageUnavailableError("Sign-in is temporarily unavailable. Please try again later.") from exc
        if token and principal is None:
            # Expired, revoked or forged: tell the browser to drop it.
            clear_session_cookie()
        g._principal = principal
        g._principal_resolved = True
    return g._principal


def require_principal() -> Principal:
    principal = current_principal()
    if principal is None:
        raise AuthenticationRequired()
    return principal


def issue_session_cookie(issued: IssuedSession) -> None:
    """Queue Set-Cookie for the response (applied in an after_request hook)."""
    g._auth_cookie = issued
    g._principal_resolved = False


def clear_session_cookie() -> None:
    g._auth_cookie = "clear"


def database_identity_provider(app: Flask) -> Callable[[], DatabaseIdentity]:
    """Who the database sees for ``app``'s transactions (row-level security).

    * Sign-in disabled: the local workspace.
    * Otherwise the principal this request has *already* resolved -- the
      access policy resolves it before any protected view runs. Reading it
      never triggers resolution, because resolving a session is itself a
      database transaction.
    * No request, another application's context, or nobody signed in:
      anonymous, which sees no protected rows.

    The identity lives in the request context (``g``), never in a
    process-wide variable, so concurrent requests cannot see each other's.
    """

    def identity() -> DatabaseIdentity:
        if not app.config.get("AUTH_ENABLED"):
            return WORKSPACE
        if not has_app_context() or current_app._get_current_object() is not app:  # type: ignore[attr-defined]
            return ANONYMOUS
        if not g.get("_principal_resolved"):
            return ANONYMOUS
        principal: Principal | None = g.get("_principal")
        if principal is None:
            return ANONYMOUS
        return DatabaseIdentity.signed_in(principal.user_id, principal.session_id)

    return identity
