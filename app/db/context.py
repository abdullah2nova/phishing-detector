"""The database identity context that PostgreSQL row-level security reads.

Every transaction the application opens through ``Database.session()``
starts with one statement that binds three transaction-local settings:

    phishguard.user_id     the signed-in user ('' when there is none)
    phishguard.session_id  the server-side session that authenticated them ('' when none)
    phishguard.access      what this transaction is for (see ACCESS_MODES)
    phishguard.assertion   HMAC signature over the three above *and* this
                           transaction (app/db/assertions.py, migration 0004)

``set_config(name, value, true)`` is the parameterized form of ``SET LOCAL``:
the values vanish at COMMIT or ROLLBACK, so a pooled connection never carries
one request's identity into the next. Nothing in the application sets these
at session level, and every transaction overwrites all three, so a value
someone planted with a plain ``SET`` cannot reach an application transaction.

The policies in migration 0003 decide what each context may see. They do not
take the identity on trust: a user context only counts while its session is
live (not revoked, not expired) and its account is active, and the wider
modes also check the account's *current* role in the database.

From migration 0004 the database also refuses any user, workspace or
elevated context whose assertion does not verify, so setting these values by
hand -- the only thing the runtime role can do with them -- yields no access.
Only the schema owner's ``maintenance`` mode and an anonymous ``standard``
context (which sees nothing) are bound unsigned.

Trust boundary (docs/SECURITY.md, "Row-level security"): these are ordinary
custom settings. Code running SQL as the runtime role can set them to anything,
so the context protects against mistakes in the application's own queries --
a missing filter, a wrong scope, a stale principal -- not against an attacker
who can already execute arbitrary SQL as that role.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import text

SETTING_USER = "phishguard.user_id"
SETTING_SESSION = "phishguard.session_id"
SETTING_ACCESS = "phishguard.access"

# Modes an application transaction may run in. The policies grant:
#   standard        a verified user's own records (the default for every transaction)
#   workspace       sign-in disabled: unowned records, anonymous context only
#   history_all     every record -- only for a verified, active admin (audited by the caller)
#   history_legacy  unowned (legacy) records -- only for a verified, active admin (audited)
#   maintenance     operator retention purge; the policies grant it to the schema owner only
ACCESS_STANDARD = "standard"
ACCESS_WORKSPACE = "workspace"
ACCESS_HISTORY_ALL = "history_all"
ACCESS_HISTORY_LEGACY = "history_legacy"
ACCESS_MAINTENANCE = "maintenance"
ACCESS_MODES = (ACCESS_STANDARD, ACCESS_WORKSPACE, ACCESS_HISTORY_ALL, ACCESS_HISTORY_LEGACY, ACCESS_MAINTENANCE)

# Wider reads a repository may ask for, named after the OwnerScope kinds.
# The database still decides whether the identity is entitled to them.
ELEVATIONS = (None, "all", "unowned")

SETTING_ASSERTION = "phishguard.assertion"

# Values are bound parameters, never formatted in. All four are always set, so
# nothing from an earlier transaction or a planted session-level value survives.
BIND_CONTEXT = text(
    "SELECT set_config('phishguard.user_id', :user_id, true), "
    "set_config('phishguard.session_id', :session_id, true), "
    "set_config('phishguard.access', :access, true), "
    "set_config('phishguard.assertion', :assertion, true)"
)

_NIL = uuid.UUID(int=0)


@dataclass(frozen=True)
class DatabaseIdentity:
    """Who the database should consider the current caller.

    Exactly one of three shapes:
    * signed in: ``user_id`` and ``session_id`` of a resolved principal;
    * workspace: sign-in is disabled for this application (no accounts);
    * anonymous: neither -- protected rows are invisible.
    """

    user_id: uuid.UUID | None = None
    session_id: uuid.UUID | None = None
    workspace: bool = False

    def __post_init__(self) -> None:
        for name in ("user_id", "session_id"):
            value = getattr(self, name)
            if value is not None and (not isinstance(value, uuid.UUID) or value == _NIL):
                raise ValueError(f"DatabaseIdentity.{name} must be a non-nil UUID or None.")
        if (self.user_id is None) != (self.session_id is None):
            raise ValueError("A signed-in database identity needs both the user and the session.")
        if self.workspace and self.user_id is not None:
            raise ValueError("The local workspace has no signed-in user.")

    @classmethod
    def signed_in(cls, user_id: uuid.UUID, session_id: uuid.UUID) -> "DatabaseIdentity":
        return cls(user_id=user_id, session_id=session_id)

    @property
    def is_signed_in(self) -> bool:
        return self.user_id is not None


ANONYMOUS = DatabaseIdentity()
WORKSPACE = DatabaseIdentity(workspace=True)


def access_mode(identity: DatabaseIdentity, elevation: str | None) -> str:
    """The access mode for a transaction: who is asking, and for what.

    The local workspace always runs as ``workspace``. An anonymous caller
    always runs as ``standard`` and therefore sees no protected rows,
    whatever it asks for.
    """
    if elevation not in ELEVATIONS:
        raise ValueError(f"Unknown elevation: {elevation!r}.")
    if identity.workspace:
        return ACCESS_WORKSPACE
    if not identity.is_signed_in or elevation is None:
        return ACCESS_STANDARD
    return ACCESS_HISTORY_ALL if elevation == "all" else ACCESS_HISTORY_LEGACY


def needs_assertion(identity: DatabaseIdentity, access: str) -> bool:
    """Whether the database will only honour this context with a signature.

    Unsigned are only the owner's maintenance mode (its policies name the
    schema owner) and the anonymous standard context, which grants nothing.
    """
    if access == ACCESS_MAINTENANCE:
        return False
    return identity.is_signed_in or identity.workspace or access != ACCESS_STANDARD


def context_parameters(identity: DatabaseIdentity, access: str, assertion: str = "") -> dict[str, str]:
    """Bound parameters for ``BIND_CONTEXT``. Empty strings mean "not set"."""
    if not isinstance(identity, DatabaseIdentity):
        raise TypeError(f"Expected a DatabaseIdentity, not {type(identity).__name__}.")
    if access not in ACCESS_MODES:
        raise ValueError(f"Unknown access mode: {access!r}.")
    if not isinstance(assertion, str):
        raise TypeError("The assertion must be a string.")
    return {
        "user_id": str(identity.user_id) if identity.user_id else "",
        "session_id": str(identity.session_id) if identity.session_id else "",
        "access": access,
        "assertion": assertion,
    }
