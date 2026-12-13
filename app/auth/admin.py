"""Administrator operations: user management and the audit trail.

Shared by the admin API and the `flask users ...` CLI. Two guard rails
apply no matter who is asking:

* Administrators cannot change their own role or suspend themselves, so a
  slip of the mouse never locks the person at the keyboard out.
* The last active administrator cannot be demoted or suspended. The check
  locks every active admin row first, so two admins demoting each other at
  the same moment cannot both succeed.

Both are enforced by the database itself (``phishguard_auth.admin_*``,
migration 0004), together with a third: a web request only gets there as a
verified, *currently* active administrator. The checks below run first so
the usual case gets the usual message; the database has the last word.
Operators (the CLI, connected as the schema owner) act as nobody.

Demotion and suspension lock the target row, then every active admin row.
When two administrators act on each other at the same moment, each can hold
its target while waiting for the other's: PostgreSQL breaks that cycle by
aborting one transaction (deadlock_detected). As PostgreSQL recommends, the
aborted operation runs again (``_retry_lock_conflicts``); it then sees the
winner's committed change and gets the ordinary answer (409 for the last
administrator, 403 for an actor who is no longer one) instead of a 503.
"""

from __future__ import annotations

import functools
import logging
import uuid
from typing import Any, Callable, TypeVar

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, aliased

from app.auth import audit, clock, identity_store
from app.auth.accounts import transaction
from app.auth.audit import AUDIT_ACTIONS
from app.auth.errors import Conflict, NotFound
from app.auth.permissions import is_valid_role
from app.auth.runtime import auth_runtime
from app.db.account_models import USER_STATUSES, AuditEvent, User, UserSession
from app.db.engine import Database
from app.db.history_repository import escape_like
from app.utils.errors import StorageUnavailableError, ValidationError

logger = logging.getLogger(__name__)

# deadlock_detected and serialization_failure: the transaction was rolled
# back whole and may simply run again.
RETRYABLE_SQLSTATES = frozenset({"40P01", "40001"})
MAX_ATTEMPTS = 3

_Operation = TypeVar("_Operation", bound=Callable[..., Any])


def _sqlstate(exc: BaseException | None) -> str | None:
    while exc is not None:
        state = getattr(getattr(exc, "orig", None), "sqlstate", None)
        if state:
            return state
        exc = exc.__cause__
    return None


def _retry_lock_conflicts(operation: _Operation) -> _Operation:
    """Run ``operation`` again (up to MAX_ATTEMPTS in all) when PostgreSQL aborted it as a lock-cycle victim."""

    @functools.wraps(operation)
    def run(*args: Any, **kwargs: Any) -> Any:
        for attempt in range(1, MAX_ATTEMPTS + 1):
            try:
                return operation(*args, **kwargs)
            except StorageUnavailableError as exc:
                state = _sqlstate(exc)
                if state not in RETRYABLE_SQLSTATES or attempt == MAX_ATTEMPTS:
                    raise
                logger.warning("transaction_retried", extra={"sqlstate": state, "reason": operation.__name__})
        raise AssertionError("unreachable")

    return run  # type: ignore[return-value]


def _user_view(user: User, *, active_sessions: int) -> dict[str, Any]:
    now = clock.utcnow()
    return {
        "id": str(user.id),
        "email": user.email,
        "display_name": user.display_name,
        "role": user.role,
        "status": user.status,
        "email_verified": user.email_verified_at is not None,
        "locked": user.locked_until is not None and user.locked_until > now,
        "created_at": user.created_at.isoformat(),
        "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
        "active_sessions": active_sessions,
    }


def _active_session_count():
    now = clock.utcnow()
    idle = auth_runtime().sessions.idle_timeout
    return (
        select(func.count())
        .where(
            UserSession.user_id == User.id,
            UserSession.revoked_at.is_(None),
            UserSession.expires_at > now,
            UserSession.last_seen_at > now - idle,
        )
        .correlate(User)
        .scalar_subquery()
    )


def list_users(
    *, search: str | None, role: str | None, status: str | None, limit: int, offset: int
) -> tuple[list[dict[str, Any]], int]:
    conditions = []
    if search:
        pattern = f"%{escape_like(search)}%"
        conditions.append(or_(User.email.ilike(pattern, escape="\\"), User.display_name.ilike(pattern, escape="\\")))
    if role:
        conditions.append(User.role == role)
    if status:
        conditions.append(User.status == status)
    with transaction(read_only=True) as session:
        total = session.scalar(select(func.count()).select_from(User).where(*conditions)) or 0
        rows = session.execute(
            select(User, _active_session_count())
            .where(*conditions)
            .order_by(User.created_at.desc(), User.id)
            .limit(limit)
            .offset(offset)
        ).all()
        return [_user_view(user, active_sessions=count) for user, count in rows], total


def get_user(user_id: uuid.UUID) -> dict[str, Any]:
    with transaction(read_only=True) as session:
        row = session.execute(select(User, _active_session_count()).where(User.id == user_id)).first()
        if row is None:
            raise NotFound("User not found.")
        return _user_view(row[0], active_sessions=row[1])


_SELF_ROLE = "You can't change your own role. Ask another administrator."
_SELF_SUSPEND = "You can't suspend your own account."
_SELF_SESSIONS = "Manage your own sessions from your account page."


def _target(session: Session, user_id: uuid.UUID) -> User:
    """The account as the function just left it (read after the change, same transaction)."""
    user = session.execute(select(User).where(User.id == user_id).execution_options(populate_existing=True)).scalar()
    if user is None:
        raise NotFound("User not found.")
    return user


def _call(database: Database | None, session: Session, name: str, *args: Any, self_message: str) -> Any:
    return identity_store.call(
        database or auth_runtime().database, session, name, *args,
        errors={"IA001": NotFound("User not found."), "IA002": Conflict(self_message)},
    )


def _count_active(session: Session, user_id: uuid.UUID) -> int:
    return auth_runtime().sessions.count_active(session, user_id)


@_retry_lock_conflicts
def change_role(
    actor_id: uuid.UUID | None, user_id: uuid.UUID, role: object, *, via: str = "api",
    database: Database | None = None,
) -> dict[str, Any]:
    if not is_valid_role(role):
        raise ValidationError("Role must be one of: user, analyst, admin.")
    if actor_id == user_id:
        raise Conflict(_SELF_ROLE)
    with transaction(database=database) as session:
        previous = _call(database, session, "admin_set_role", user_id, role, clock.utcnow(),
                         self_message=_SELF_ROLE).scalar_one()
        if previous != role:
            audit.record(session, "user.role_changed", actor_id=actor_id, target_id=user_id,
                         details={"from": previous, "to": role, "via": via})
        return _user_view(_target(session, user_id), active_sessions=_count_active(session, user_id))


@_retry_lock_conflicts
def suspend_user(
    actor_id: uuid.UUID | None, user_id: uuid.UUID, *, via: str = "api", database: Database | None = None,
) -> dict[str, Any]:
    if actor_id == user_id:
        raise Conflict(_SELF_SUSPEND)
    with transaction(database=database) as session:
        # Suspension is immediate: the same call ends every open session.
        # NULL means the account was already suspended (nothing changed).
        revoked = _call(database, session, "admin_suspend", user_id, clock.utcnow(),
                        self_message=_SELF_SUSPEND).scalar_one()
        if revoked is not None:
            audit.record(session, "user.suspended", actor_id=actor_id, target_id=user_id,
                         details={"sessions_revoked": revoked, "via": via})
        return _user_view(_target(session, user_id), active_sessions=0)


def reactivate_user(
    actor_id: uuid.UUID | None, user_id: uuid.UUID, *, via: str = "api", database: Database | None = None,
) -> dict[str, Any]:
    """Lift a suspension and any sign-in lockout. A no-op for an account that has neither."""
    with transaction(database=database) as session:
        was_suspended, was_locked = _call(database, session, "admin_reactivate", user_id, clock.utcnow(),
                                          self_message=_SELF_SUSPEND).one()
        if was_suspended or was_locked:
            audit.record(session, "user.reactivated", actor_id=actor_id, target_id=user_id,
                         details={"suspension_lifted": was_suspended, "lockout_lifted": was_locked, "via": via})
        # A lockout leaves existing sessions alone, so count rather than assume zero.
        return _user_view(_target(session, user_id), active_sessions=_count_active(session, user_id))


def revoke_user_sessions(
    actor_id: uuid.UUID | None, user_id: uuid.UUID, *, via: str = "api", database: Database | None = None,
) -> int:
    if actor_id == user_id:
        raise Conflict(_SELF_SESSIONS)
    with transaction(database=database) as session:
        revoked = int(_call(database, session, "admin_revoke_sessions", user_id, clock.utcnow(),
                            self_message=_SELF_SESSIONS).scalar_one())
        audit.record(session, "user.sessions_revoked", actor_id=actor_id, target_id=user_id,
                     details={"count": revoked, "via": via})
    return revoked


def list_audit_events(
    *, action: str | None, user_id: uuid.UUID | None, limit: int, offset: int
) -> tuple[list[dict[str, Any]], int]:
    if action is not None and action not in AUDIT_ACTIONS:
        raise ValidationError("Unknown audit action.")
    conditions = []
    if action:
        conditions.append(AuditEvent.action == action)
    if user_id:
        conditions.append(or_(AuditEvent.actor_user_id == user_id, AuditEvent.target_user_id == user_id))
    actor = aliased(User)
    target = aliased(User)
    with transaction(read_only=True) as session:
        total = session.scalar(select(func.count()).select_from(AuditEvent).where(*conditions)) or 0
        rows = session.execute(
            select(AuditEvent, actor.email, target.email)
            .outerjoin(actor, actor.id == AuditEvent.actor_user_id)
            .outerjoin(target, target.id == AuditEvent.target_user_id)
            .where(*conditions)
            .order_by(AuditEvent.occurred_at.desc(), AuditEvent.id.desc())
            .limit(limit)
            .offset(offset)
        ).all()
    return [_event_view(event, actor_email, target_email) for event, actor_email, target_email in rows], total


def _event_view(event: AuditEvent, actor_email: str | None, target_email: str | None) -> dict[str, Any]:
    return {
        "id": event.id,
        "occurred_at": event.occurred_at.isoformat(),
        "action": event.action,
        "actor": {"id": str(event.actor_user_id), "email": actor_email} if event.actor_user_id else None,
        "target": {"id": str(event.target_user_id), "email": target_email} if event.target_user_id else None,
        "request_id": event.request_id,
        "ip_address": str(event.ip_address) if event.ip_address is not None else None,
        "details": event.details,
    }


def parse_status(value: str | None) -> str | None:
    if not value:
        return None
    if value not in USER_STATUSES:
        raise ValidationError("Status must be one of: active, suspended.")
    return value
