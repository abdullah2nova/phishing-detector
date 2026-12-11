"""Server-side sessions.

Lifecycle (docs/AUTHENTICATION.md has the long version):

1. Sign-in creates a brand-new session with a fresh random token. Whatever
   session cookie the browser presented is revoked, so a token planted
   before sign-in is worthless afterwards (no session fixation).
2. The cookie carries the token; ``user_sessions`` keeps only its SHA-256
   digest plus expiry bookkeeping.
3. Each request resolves the cookie to a session that is not revoked, not
   past its absolute expiry and not idle for longer than the idle timeout.
   Activity refreshes ``last_seen_at``, at most once a minute.
4. Logout, password changes, resets, suspension and explicit revocation set
   ``revoked_at``. Revoked rows stay until `flask auth cleanup` removes them.

Every write goes through ``phishguard_auth`` (migration 0004,
``app/auth/identity_store.py``): the runtime role can read sessions but not
insert, touch or revoke them directly.

Keep this server-side. The browser doesn't need to know anything about a
session except the opaque token in an HttpOnly cookie.
"""

from __future__ import annotations

import ipaddress
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from flask import Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.auth import clock, identity_store
from app.auth.permissions import Permission, permissions_for
from app.auth.tokens import looks_like_token, new_token, token_digest
from app.db.account_models import MAX_USER_AGENT_LENGTH, User, UserSession
from app.db.engine import Database

SECURE_COOKIE_NAME = "__Host-phishguard_session"
DEV_COOKIE_NAME = "phishguard_session"
TOUCH_INTERVAL = timedelta(seconds=60)


@dataclass(frozen=True)
class Principal:
    """The signed-in user for this request, as the database sees it right now."""

    user_id: uuid.UUID
    email: str
    display_name: str | None
    role: str
    email_verified: bool
    session_id: uuid.UUID
    session_expires_at: datetime
    permissions: frozenset[Permission]
    # Needed to derive the CSRF token; never serialized or logged.
    session_token: str = field(repr=False)

    def can(self, permission: Permission) -> bool:
        return permission in self.permissions


@dataclass(frozen=True)
class IssuedSession:
    token: str = field(repr=False)
    session_id: uuid.UUID
    expires_at: datetime


class SessionStore:
    def __init__(self, database: Database, *, lifetime: timedelta, idle_timeout: timedelta) -> None:
        self._db = database
        self.lifetime = lifetime
        self.idle_timeout = idle_timeout

    def create(self, session: Session, user_id: uuid.UUID, *, request: Request | None) -> IssuedSession:
        """Start a new session inside the caller's transaction (the account must be active)."""
        token, digest = new_token()
        now = clock.utcnow()
        session_id = uuid.uuid4()
        expires_at = now + self.lifetime
        identity_store.call(
            self._db, session, "start_session",
            session_id, user_id, digest, now, expires_at, client_ip(request), _user_agent(request),
        )
        return IssuedSession(token=token, session_id=session_id, expires_at=expires_at)

    def resolve(self, token: str | None) -> Principal | None:
        """Turn a cookie value into a principal, or ``None`` if it no longer counts."""
        if not looks_like_token(token):
            return None
        now = clock.utcnow()
        with self._db.session() as session:
            row = session.execute(
                select(
                    UserSession.id,
                    UserSession.last_seen_at,
                    UserSession.expires_at,
                    User.id,
                    User.email,
                    User.display_name,
                    User.role,
                    User.status,
                    User.email_verified_at,
                )
                .join(User, User.id == UserSession.user_id)
                .where(
                    UserSession.token_hash == token_digest(token),
                    UserSession.revoked_at.is_(None),
                    UserSession.expires_at > now,
                    UserSession.last_seen_at > now - self.idle_timeout,
                )
            ).first()
            if row is None:
                return None
            session_id, last_seen_at, expires_at, user_id, email, display_name, role, status, verified_at = row
            # Role and status are read fresh on every request: a suspension
            # or demotion takes effect immediately, not at the next sign-in.
            if status != "active":
                return None
            if now - last_seen_at >= TOUCH_INTERVAL:
                identity_store.call(self._db, session, "touch_session", session_id, now)
        return Principal(
            user_id=user_id,
            email=email,
            display_name=display_name,
            role=role,
            email_verified=verified_at is not None,
            session_id=session_id,
            session_expires_at=expires_at,
            permissions=permissions_for(role),
            session_token=token,  # type: ignore[arg-type]
        )

    def end(self, session: Session, token: str | None, *, reason: str) -> bool:
        """Revoke the session this cookie value belongs to ("logout" or "rotated").

        Needs no capability: the raw token is the proof, and the database
        stores only its digest.
        """
        if not looks_like_token(token):
            return False
        return bool(identity_store.scalar(self._db, session, "end_session", token, reason, clock.utcnow()))

    def active_sessions(self, session: Session, user_id: uuid.UUID) -> list[UserSession]:
        now = clock.utcnow()
        return list(session.scalars(
            select(UserSession)
            .where(
                UserSession.user_id == user_id,
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > now,
                UserSession.last_seen_at > now - self.idle_timeout,
            )
            .order_by(UserSession.last_seen_at.desc())
        ))

    def count_active(self, session: Session, user_id: uuid.UUID) -> int:
        now = clock.utcnow()
        return session.scalar(
            select(func.count()).select_from(UserSession).where(
                UserSession.user_id == user_id,
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > now,
                UserSession.last_seen_at > now - self.idle_timeout,
            )
        ) or 0


def cookie_name(secure: bool) -> str:
    # __Host- makes the browser insist on Secure, Path=/ and no Domain, so a
    # sibling subdomain cannot set or shadow the session cookie.
    return SECURE_COOKIE_NAME if secure else DEV_COOKIE_NAME


def client_ip(request: Request | None) -> str | None:
    if request is None or not request.remote_addr:
        return None
    try:
        return str(ipaddress.ip_address(request.remote_addr))
    except ValueError:
        return None


def _user_agent(request: Request | None) -> str | None:
    if request is None:
        return None
    agent = (request.user_agent.string or "").strip()
    return agent[:MAX_USER_AGENT_LENGTH] or None
