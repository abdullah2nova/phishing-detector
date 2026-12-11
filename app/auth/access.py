"""Which analyses a request may see.

History and statistics are user-scoped by default. Wider views are
explicit, permission-checked, and (for content) audited:

  scope=mine     the caller's own records (default)
  scope=all      every record                -- history: history:read_all (audited)
                                               -- stats:   stats:read_global (counts only)
  scope=legacy   records with no owner       -- history: history:read_all (audited)

In the local workspace (sign-in disabled) there are no accounts, so the
console sees only unowned records. Records created by signed-in users stay
invisible even if someone later switches sign-in off.
"""

from __future__ import annotations

import uuid

from app.auth import audit
from app.auth.errors import PermissionDenied
from app.auth.permissions import Permission
from app.auth.runtime import auth_enabled, current_principal, require_principal
from app.services.history_service import EVERYONE, UNOWNED, OwnerScope
from app.utils.errors import ValidationError

HISTORY_SCOPES = ("mine", "all", "legacy")
STATS_SCOPES = ("mine", "all")


def analysis_owner_id() -> uuid.UUID | None:
    """Who owns a new analysis: the signed-in user, or nobody (local workspace).

    With accounts on, a missing principal is an error, never "unowned": an
    unowned record would silently land in the administrators' legacy view.
    """
    if not auth_enabled():
        return None
    return require_principal().user_id


def own_scope() -> OwnerScope:
    if not auth_enabled():
        return UNOWNED
    return OwnerScope.owned_by(require_principal().user_id)


def history_scope(requested: str | None) -> OwnerScope:
    scope = _parse(requested, HISTORY_SCOPES)
    if scope == "mine" or not auth_enabled():
        _local_mode_allows(scope)
        return own_scope()
    principal = require_principal()
    if not principal.can(Permission.HISTORY_READ_ALL):
        raise PermissionDenied("Only administrators can view other users' history.")
    log_cross_user_access(principal.user_id, {"scope": scope})
    return EVERYONE if scope == "all" else UNOWNED


def cross_user_record_scope() -> OwnerScope | None:
    """The wider scope for opening one record by ID, or ``None`` if the caller has none.

    Only administrators (``history:read_all``) get one. Callers must audit a
    record found through it (``log_cross_user_access``).
    """
    if not auth_enabled():
        return None
    principal = current_principal()
    if principal is None or not principal.can(Permission.HISTORY_READ_ALL):
        return None
    return EVERYONE


def stats_scope(requested: str | None) -> OwnerScope:
    scope = _parse(requested, STATS_SCOPES)
    if scope == "mine" or not auth_enabled():
        _local_mode_allows(scope)
        return own_scope()
    if not require_principal().can(Permission.STATS_READ_GLOBAL):
        raise PermissionDenied("Organization-wide statistics need the analyst role.")
    return EVERYONE


def log_cross_user_access(actor_id: uuid.UUID, details: dict[str, str]) -> None:
    """Audit an administrator reading analyses that are not their own."""
    from app.auth.accounts import transaction

    with transaction() as session:
        audit.record(session, "history.read_all", actor_id=actor_id, details=details)


def _parse(requested: str | None, allowed: tuple[str, ...]) -> str:
    scope = (requested or "mine").strip().casefold() or "mine"
    if scope not in allowed:
        raise ValidationError(f"Parameter 'scope' must be one of: {', '.join(allowed)}.")
    return scope


def _local_mode_allows(scope: str) -> None:
    if scope != "mine" and not auth_enabled():
        raise ValidationError("Parameter 'scope' needs sign-in to be enabled on this server.")
