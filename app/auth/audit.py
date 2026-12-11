"""Audit trail for security-relevant account events.

Events are written in the same transaction as the change they describe, so
the trail cannot disagree with the data: if a role change rolls back, so
does its audit row. Details hold identifiers and outcomes only -- never
passwords, tokens or analyzed content.
"""

from __future__ import annotations

import uuid
from typing import Any

from flask import g, has_request_context, request
from sqlalchemy.orm import Session

from app.auth import clock
from app.auth.sessions import client_ip
from app.db.account_models import AuditEvent

# Every action the application writes. Admin filters use this list, and a
# test keeps it in sync with the CHECK constraint's format.
AUDIT_ACTIONS = (
    "auth.registered",
    "auth.registration_duplicate",
    "auth.login",
    "auth.login_failed",
    "auth.login_blocked",
    "auth.account_locked",
    "auth.logout",
    "auth.password_reset_requested",
    "auth.password_reset_completed",
    "auth.email_verified",
    "account.password_changed",
    "account.profile_updated",
    "account.session_revoked",
    "account.sessions_revoked",
    "history.read_all",
    "history.purged",
    "user.created",
    "user.role_changed",
    "user.suspended",
    "user.reactivated",
    "user.sessions_revoked",
    "user.reset_link_issued",
    "settings.updated",
)


def record(
    session: Session,
    action: str,
    *,
    actor_id: uuid.UUID | None = None,
    target_id: uuid.UUID | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    if action not in AUDIT_ACTIONS:
        raise ValueError(f"Unknown audit action: {action}")
    in_request = has_request_context()
    session.add(AuditEvent(
        occurred_at=clock.utcnow(),
        action=action,
        actor_user_id=actor_id,
        target_user_id=target_id,
        request_id=getattr(g, "request_id", None) if in_request else None,
        ip_address=client_ip(request) if in_request else None,
        details=details or {},
    ))
