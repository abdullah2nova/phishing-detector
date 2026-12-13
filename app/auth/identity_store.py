"""The only way the application changes accounts, sessions and one-time tokens.

From migration 0004 on, the runtime database role may *read* users (never
their password hashes), sessions, one-time tokens and settings, but may not
write any of them. Every change goes through a SECURITY DEFINER function in
the ``phishguard_auth`` schema, and every such call carries a capability: an
HMAC over the function's name, each argument and the current transaction,
made with ``DB_IDENTITY_KEY`` (see ``app/db/assertions.py`` and
docs/IDENTITY_TRUST.md). Without the key, SQL run as the runtime role cannot
call these functions usefully -- not even with arguments it chose itself.

This module keeps three things in one place:

* ``FUNCTIONS``: each function's argument types, in order. The SQL casts and
  the signed values come from the same list, so they cannot drift apart.
* ``call()``: builds the bound, explicitly cast statement and the capability.
* Error translation: the functions raise documented SQLSTATEs (IA001..IA007,
  42501); they become the same application errors the routes already use.
"""

from __future__ import annotations

import logging
from typing import Any, Mapping, Sequence

from sqlalchemy import text
from sqlalchemy.engine import Result
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.orm import Session

from app.auth.errors import AccountSuspended, Conflict, InvalidToken, NotFound, PermissionDenied
from app.db.engine import Database
from app.utils.errors import AppError, StorageUnavailableError, ValidationError

SCHEMA = "phishguard_auth"
logger = logging.getLogger(__name__)

# name -> (argument types in order, whether a capability is the last argument)
FUNCTIONS: dict[str, tuple[tuple[str, ...], bool]] = {
    "register_user": (("uuid", "text", "text", "text", "timestamptz"), True),
    "login_credentials": (("text",), True),
    "complete_sign_in": (("uuid", "text", "timestamptz"), True),
    "record_failed_sign_in": (("uuid", "integer", "timestamptz"), True),
    "start_session": (("uuid", "uuid", "bytea", "timestamptz", "timestamptz", "text", "text"), True),
    "touch_session": (("uuid", "timestamptz"), True),
    "end_session": (("text", "text", "timestamptz"), False),
    "issue_account_token": (("uuid", "text", "uuid", "bytea", "timestamptz", "timestamptz"), True),
    "consume_password_reset": (("text", "text", "timestamptz"), True),
    "verify_email": (("text", "timestamptz"), True),
    "current_password_hash": ((), True),
    "change_password": (("text", "timestamptz"), True),
    "update_display_name": (("text", "timestamptz"), True),
    "revoke_own_session": (("uuid", "timestamptz"), True),
    "revoke_other_sessions": (("timestamptz",), True),
    "admin_set_role": (("uuid", "text", "timestamptz"), True),
    "admin_suspend": (("uuid", "timestamptz"), True),
    "admin_reactivate": (("uuid", "timestamptz"), True),
    "admin_revoke_sessions": (("uuid", "timestamptz"), True),
    "set_registration_open": (("boolean", "timestamptz"), True),
}

INSUFFICIENT_PRIVILEGE = "42501"
UNIQUE_VIOLATION = "23505"


class IdentityTrustUnavailable(StorageUnavailableError):
    """The database refused a capability or assertion (key missing, not installed or mismatched)."""


def _statement(name: str) -> str:
    types, needs_capability = FUNCTIONS[name]
    params = [f"CAST(:a{index} AS {sql_type})" for index, sql_type in enumerate(types)]
    if needs_capability:
        params.append("CAST(:capability AS text)")
    return f"SELECT * FROM {SCHEMA}.{name}({', '.join(params)})"


_STATEMENTS = {name: text(_statement(name)) for name in FUNCTIONS}


def call(
    database: Database,
    session: Session,
    name: str,
    *args: Any,
    errors: Mapping[str, AppError] | None = None,
) -> Result[Any]:
    """Run ``phishguard_auth.<name>(*args)`` in ``session``'s transaction.

    ``errors`` overrides the default translation for specific SQLSTATEs
    (e.g. a friendlier NotFound message).
    """
    types, needs_capability = FUNCTIONS[name]
    if len(args) != len(types):
        raise TypeError(f"{name} takes {len(types)} argument(s), got {len(args)}.")
    params: dict[str, Any] = {f"a{index}": value for index, value in enumerate(args)}
    if needs_capability:
        # Without a key nothing is signed and the database decides: operator
        # connections (schema owner, the CLI) may proceed where the function
        # allows it, everyone else is refused (42501, translated below).
        params["capability"] = database.capability(session, name, *args) if database.signer else None
    try:
        return session.execute(_STATEMENTS[name], params)
    except IntegrityError:
        raise  # e.g. a duplicate email; the caller decides
    except DBAPIError as exc:
        raise _translate(name, exc, errors or {}) from exc


def scalar(database: Database, session: Session, name: str, *args: Any, **kwargs: Any) -> Any:
    return call(database, session, name, *args, **kwargs).scalar_one()


def _translate(name: str, exc: DBAPIError, overrides: Mapping[str, AppError]) -> Exception:
    sqlstate = getattr(exc.orig, "sqlstate", None)
    if sqlstate in overrides:
        return overrides[sqlstate]
    if sqlstate == "IA001":
        return NotFound("User not found.")
    if sqlstate == "IA002":
        return Conflict("Administrators can't do this to their own account.")
    if sqlstate == "IA003":
        return Conflict("At least one active administrator must remain.")
    if sqlstate == "IA004":
        return InvalidToken()
    if sqlstate == "IA005":
        return AccountSuspended()
    if sqlstate == "IA006":
        return ValidationError("The request was rejected by the account service.")
    if sqlstate == "IA007":
        return PermissionDenied()
    if sqlstate == INSUFFICIENT_PRIVILEGE:
        # Never expected from correct code: the key is wrong, retired, not
        # installed, or the context was not signed. Fail closed and say why
        # in the log (no arguments, no signature, no key material).
        logger.error("identity_call_refused", extra={"function": name, "sqlstate": sqlstate})
        return IdentityTrustUnavailable("Account storage refused the request. Please try again later.")
    return exc


def signatures() -> Sequence[str]:
    """``name(type, ...)`` for every callable function (tests compare this with the migration)."""
    result = []
    for name, (types, needs_capability) in FUNCTIONS.items():
        result.append(f"{name}({', '.join(types + (('text',) if needs_capability else ()))})")
    return result
