"""Roles and permissions: the authorization model, as code.

Routes never ask "is this an admin?". They declare the permission they need
(see ``policy.py``) and this table decides which roles hold it. Adding a
role, or moving a capability between roles, is a one-line change here --
and the tests in ``tests/test_authorization.py`` pin the whole matrix, so a
change is always deliberate.

Anything not granted below is denied.
"""

from __future__ import annotations

from enum import Enum

from app.db.account_models import ROLES


class Role(str, Enum):
    USER = "user"
    ANALYST = "analyst"
    ADMIN = "admin"


class Permission(str, Enum):
    # Own account
    ACCOUNT_READ_OWN = "account:read_own"
    ACCOUNT_UPDATE_OWN = "account:update_own"
    SESSIONS_MANAGE_OWN = "sessions:manage_own"
    # Analysis and the analyst's own records
    ANALYSIS_CREATE = "analysis:create"
    HISTORY_READ_OWN = "history:read_own"
    STATS_READ_OWN = "stats:read_own"
    INCIDENT_CREATE = "incident:create"
    INCIDENT_READ = "incident:read"
    INCIDENT_TRIAGE = "incident:triage"
    # Analyst level: aggregate trends across all users -- counts, never content
    STATS_READ_GLOBAL = "stats:read_global"
    # Administration
    HISTORY_READ_ALL = "history:read_all"
    USERS_READ = "users:read"
    USERS_MANAGE = "users:manage"
    SESSIONS_REVOKE_ANY = "sessions:revoke_any"
    AUDIT_READ = "audit:read"
    SETTINGS_MANAGE = "settings:manage"


_USER = frozenset({
    Permission.ACCOUNT_READ_OWN,
    Permission.ACCOUNT_UPDATE_OWN,
    Permission.SESSIONS_MANAGE_OWN,
    Permission.ANALYSIS_CREATE,
    Permission.HISTORY_READ_OWN,
    Permission.STATS_READ_OWN,
    Permission.INCIDENT_CREATE,
    Permission.INCIDENT_READ,
})

_ANALYST = _USER | {Permission.STATS_READ_GLOBAL, Permission.INCIDENT_TRIAGE}

_ADMIN = _ANALYST | {
    Permission.HISTORY_READ_ALL,
    Permission.USERS_READ,
    Permission.USERS_MANAGE,
    Permission.SESSIONS_REVOKE_ANY,
    Permission.AUDIT_READ,
    Permission.SETTINGS_MANAGE,
}

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.USER: _USER,
    Role.ANALYST: frozenset(_ANALYST),
    Role.ADMIN: frozenset(_ADMIN),
}

# The database CHECK constraint and this module must agree on the role list.
assert {role.value for role in Role} == set(ROLES), "Role enum and users.role CHECK disagree"


def permissions_for(role: str) -> frozenset[Permission]:
    """Permissions held by ``role``; an unknown role holds none."""
    try:
        return ROLE_PERMISSIONS[Role(role)]
    except ValueError:
        return frozenset()


def is_valid_role(value: object) -> bool:
    return isinstance(value, str) and value in ROLES
