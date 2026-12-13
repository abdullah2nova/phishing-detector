"""Account flows: registration, sign-in and out, password change and
recovery, email verification, profile and the user's own sessions.

Conventions in this module:

* Password hashing happens outside database transactions where possible,
  so a slow Argon2 computation never pins a pooled connection.
* Every state change is written together with its audit event.
* Every change to an account, session or one-time token is a call into
  ``phishguard_auth`` (``app/auth/identity_store.py``, migration 0004): the
  runtime role has no direct write access to those tables, and cannot read
  password hashes except through ``login_credentials``.
* Responses that could reveal whether an email address has an account are
  identical either way (sign-in failures, password resets, and registration
  when email delivery is available).
"""

from __future__ import annotations

import hashlib
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import timedelta
from typing import Any, Iterator

from flask import current_app, g, request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.auth import audit, clock, identity_store
from app.auth.errors import (
    AccountSuspended,
    EmailNotConfigured,
    EmailNotVerified,
    EmailUnavailable,
    InvalidCredentials,
    InvalidToken,
    NotFound,
    RegistrationClosed,
)
from app.auth.mail import account_exists_email, password_reset_email, verification_email
from app.auth.passwords import MAX_PASSWORD_LENGTH, password_problem
from app.auth.permissions import Role, permissions_for
from app.auth.runtime import (
    auth_runtime,
    clear_session_cookie,
    issue_session_cookie,
    session_cookie_value,
)
from app.auth.sessions import IssuedSession, Principal
from app.auth.system_settings import registration_open
from app.auth.tokens import looks_like_token, new_token, token_digest
from app.db.account_models import AccountToken, User, UserSession
from app.db.engine import Database
from app.limits import client_network
from app.utils.errors import AppError, StorageUnavailableError, ValidationError

UNIQUE_VIOLATION = "23505"
# Inputs longer than any acceptable password are rejected before hashing,
# so nobody can make the server Argon2 a megabyte of text.
MAX_PASSWORD_INPUT = MAX_PASSWORD_LENGTH * 4
MAIL_ALLOWANCE = (3, 15 * 60)  # at most 3 emails per address per 15 minutes
PASSWORD_CHANGE_ALLOWANCE = (5, 15 * 60)


class IncorrectPassword(AppError):
    """The current password did not match (a 400, not a 401: the session is fine)."""

    status_code = 400
    error_code = "INVALID_CURRENT_PASSWORD"

    def __init__(self) -> None:
        super().__init__("Your current password is incorrect.")


@dataclass(frozen=True)
class Registration:
    signed_in: bool
    issued: IssuedSession | None = None
    profile: dict[str, Any] | None = None


@dataclass(frozen=True)
class SignIn:
    issued: IssuedSession
    profile: dict[str, Any]


# -- helpers -----------------------------------------------------------------------------


@contextmanager
def transaction(*, read_only: bool = False, database: Database | None = None) -> Iterator[Session]:
    """A database unit of work whose infrastructure errors become a clean 503.

    ``database`` defaults to the application's (runtime role); the operator
    CLI passes its own schema-owner connection.
    """
    try:
        with (database or auth_runtime().database).session(read_only=read_only) as session:
            yield session
    except IntegrityError:
        raise
    except SQLAlchemyError as exc:
        raise StorageUnavailableError("Account storage is temporarily unavailable. Please try again later.") from exc


def throttle(scope: str, config_key: str) -> None:
    """Per-client-IP limit for one family of endpoints (429 when exceeded)."""
    limit = current_app.config.get(config_key, 0)
    key = f"auth:{scope}:{client_network(request.remote_addr)}"
    current_app.extensions["rate_limiter"].check(key, limit, request_id=getattr(g, "request_id", None))


def _mail_allowed(purpose: str, email: str) -> bool:
    """Quietly cap emails per address. The response stays the same either way."""
    limit, window = MAIL_ALLOWANCE
    digest = hashlib.sha256(email.encode("utf-8")).hexdigest()
    return current_app.extensions["rate_limiter"].allow(f"mail:{purpose}:{digest}", limit, window_seconds=window)


def user_profile(user: User) -> dict[str, Any]:
    return {
        "id": str(user.id),
        "email": user.email,
        "display_name": user.display_name,
        "role": user.role,
        "email_verified": user.email_verified_at is not None,
        "created_at": user.created_at.isoformat() if user.created_at else None,
        "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
        "permissions": sorted(permission.value for permission in permissions_for(user.role)),
    }


def principal_profile(principal: Principal) -> dict[str, Any]:
    with transaction(read_only=True) as session:
        user = session.get(User, principal.user_id)
        if user is None:
            raise NotFound()
        return user_profile(user)


def _link(path: str, token: str) -> str:
    # The token rides in the fragment: browsers never send fragments to a
    # server, so it stays out of access logs and Referer headers.
    return f"{current_app.config['PUBLIC_BASE_URL']}{path}#token={token}"


def _db() -> Database:
    return auth_runtime().database


def issue_account_token(
    session: Session, user_id: uuid.UUID, purpose: str, ttl: timedelta, *, database: Database | None = None
) -> str:
    """A new one-time link; the database retires the previous live one for this purpose."""
    now = clock.utcnow()
    token, digest = new_token()
    identity_store.call(database or _db(), session, "issue_account_token",
                        user_id, purpose, uuid.uuid4(), digest, now, now + ttl)
    return token


def new_user_row(email: str, password_hash: str, display_name: str | None) -> User:
    """An account row for the operator CLI, which connects as the schema owner."""
    now = clock.utcnow()
    return User(
        id=uuid.uuid4(),
        email=email,
        display_name=display_name,
        password_hash=password_hash,
        # Never taken from the request. Promotion is an administrator's call.
        role=Role.USER.value,
        status="active",
        failed_login_count=0,
        password_changed_at=now,
        created_at=now,
        updated_at=now,
    )


def _is_unique_violation(exc: IntegrityError) -> bool:
    return getattr(exc.orig, "sqlstate", None) == UNIQUE_VIOLATION


# -- registration ---------------------------------------------------------------------


def register(*, email: str, password: str, display_name: str | None) -> Registration:
    runtime = auth_runtime()
    with transaction(read_only=True) as session:
        if not registration_open(session):
            raise RegistrationClosed()
    problem = password_problem(password, min_length=current_app.config["PASSWORD_MIN_LENGTH"], email=email)
    if problem:
        raise ValidationError(problem)
    if runtime.mail.configured:
        _register_with_email(email, password, display_name)
        return Registration(signed_in=False)
    return _register_and_sign_in(email, password, display_name)


def _register_and_sign_in(email: str, password: str, display_name: str | None) -> Registration:
    """No email provider: create the account and start a session right away.

    Without a mailbox to notify, a duplicate address can only be reported
    directly. That reveals that the address is registered -- a documented
    trade-off that disappears once EMAIL_PROVIDER is configured.
    """
    runtime = auth_runtime()
    password_hash = runtime.passwords.hash(password)
    user_id = uuid.uuid4()
    try:
        with transaction() as session:
            # The role is not an argument: the database creates every account as 'user'.
            identity_store.call(runtime.database, session, "register_user",
                                user_id, email, display_name, password_hash, clock.utcnow())
            runtime.sessions.end(session, session_cookie_value(), reason="rotated")
            issued = runtime.sessions.create(session, user_id, request=request)
            audit.record(session, "auth.registered", actor_id=user_id, target_id=user_id,
                         details={"verification": "unavailable"})
            profile = user_profile(session.get(User, user_id))
    except IntegrityError as exc:
        if _is_unique_violation(exc):
            raise EmailUnavailable() from exc
        raise
    issue_session_cookie(issued)
    return Registration(signed_in=True, issued=issued, profile=profile)


def _register_with_email(email: str, password: str, display_name: str | None) -> None:
    """Email available: answer identically whether or not the address is taken."""
    runtime = auth_runtime()
    with transaction(read_only=True) as session:
        existing_id = session.scalar(select(User.id).where(User.email == email))
    if existing_id is not None:
        runtime.passwords.burn(password)  # same work as hashing a new account
        _notify_existing_account(email, existing_id)
        return

    password_hash = runtime.passwords.hash(password)
    user_id = uuid.uuid4()
    try:
        with transaction() as session:
            identity_store.call(runtime.database, session, "register_user",
                                user_id, email, display_name, password_hash, clock.utcnow())
            token = issue_account_token(
                session, user_id, "email_verification",
                timedelta(hours=current_app.config["AUTH_VERIFY_TOKEN_HOURS"]),
            )
            audit.record(session, "auth.registered", actor_id=user_id, target_id=user_id,
                         details={"verification": "sent"})
    except IntegrityError as exc:
        if not _is_unique_violation(exc):
            raise
        return  # lost a race with an identical registration; stay quiet
    runtime.mail.dispatch(verification_email(
        email, _link("/verify-email", token), hours=current_app.config["AUTH_VERIFY_TOKEN_HOURS"],
    ))


def _notify_existing_account(email: str, user_id: uuid.UUID) -> None:
    with transaction() as session:
        audit.record(session, "auth.registration_duplicate", target_id=user_id)
    if _mail_allowed("exists", email):
        base = current_app.config["PUBLIC_BASE_URL"]
        auth_runtime().mail.dispatch(account_exists_email(email, f"{base}/login", f"{base}/forgot-password"))


# -- sign-in and sign-out -------------------------------------------------------------


def sign_in(*, email: str, password: object) -> SignIn:
    runtime = auth_runtime()
    if not isinstance(password, str) or not password or len(password) > MAX_PASSWORD_INPUT:
        raise InvalidCredentials()
    now = clock.utcnow()
    with transaction(read_only=True) as session:
        # The runtime role cannot read password hashes; this signed call can.
        account = identity_store.call(runtime.database, session, "login_credentials", email).first()

    if account is None:
        runtime.passwords.burn(password)
        current_app.logger.info("login_failed", extra={"request_id": getattr(g, "request_id", None),
                                                       "reason": "unknown_account"})
        raise InvalidCredentials()

    user_id, password_hash, status, locked_until, verified_at = account
    if locked_until is not None and locked_until > now:
        # Locked: don't even check the password, so guesses made during the
        # lockout teach an attacker nothing.
        runtime.passwords.burn(password)
        with transaction() as session:
            audit.record(session, "auth.login_blocked", target_id=user_id)
        raise InvalidCredentials()

    if not runtime.passwords.verify(password_hash, password):
        _record_failed_sign_in(user_id)
        raise InvalidCredentials()

    # Past this point the caller has proven they know the password, so it is
    # safe (and kinder) to say exactly why they still cannot get in.
    if status != "active":
        raise AccountSuspended()
    if current_app.config["REQUIRE_EMAIL_VERIFICATION"] and verified_at is None:
        raise EmailNotVerified()

    upgraded_hash = runtime.passwords.hash(password) if runtime.passwords.needs_rehash(password_hash) else None
    with transaction() as session:
        # Re-checks, in the same transaction, that the account is still active.
        identity_store.call(runtime.database, session, "complete_sign_in", user_id, upgraded_hash, now)
        runtime.sessions.end(session, session_cookie_value(), reason="rotated")
        issued = runtime.sessions.create(session, user_id, request=request)
        audit.record(session, "auth.login", actor_id=user_id, target_id=user_id,
                     details={"hash_upgraded": upgraded_hash is not None})
        profile = user_profile(session.get(User, user_id))
    issue_session_cookie(issued)
    return SignIn(issued=issued, profile=profile)


def _record_failed_sign_in(user_id: uuid.UUID) -> None:
    """Count the failure atomically; the Nth consecutive one locks the account."""
    threshold = current_app.config["AUTH_LOCKOUT_THRESHOLD"]
    minutes = current_app.config["AUTH_LOCKOUT_MINUTES"]
    with transaction() as session:
        locked = bool(identity_store.scalar(
            _db(), session, "record_failed_sign_in",
            user_id, threshold, clock.utcnow() + timedelta(minutes=minutes),
        ))
        audit.record(session, "auth.login_failed", target_id=user_id, details={"locked": locked})
        if locked:
            audit.record(session, "auth.account_locked", target_id=user_id, details={"minutes": minutes})


def sign_out(principal: Principal | None) -> None:
    token = session_cookie_value()
    if token:
        with transaction() as session:
            auth_runtime().sessions.end(session, token, reason="logout")
            if principal is not None:
                audit.record(session, "auth.logout", actor_id=principal.user_id, target_id=principal.user_id)
    clear_session_cookie()


# -- password recovery and email verification -----------------------------------------


def request_password_reset(email: str) -> None:
    runtime = auth_runtime()
    if not runtime.mail.configured:
        raise EmailNotConfigured()
    if not _mail_allowed("reset", email):
        return
    minutes = current_app.config["AUTH_RESET_TOKEN_MINUTES"]
    with transaction() as session:
        account = session.execute(select(User.id, User.status).where(User.email == email)).first()
        if account is None or account.status != "active":
            return
        token = issue_account_token(session, account.id, "password_reset", timedelta(minutes=minutes))
        audit.record(session, "auth.password_reset_requested", target_id=account.id)
    runtime.mail.dispatch(password_reset_email(email, _link("/reset-password", token), minutes=minutes))


def reset_password(token: object, new_password: object) -> None:
    """Consume a reset token and set a new password. All other sessions end."""
    if not looks_like_token(token):
        raise InvalidToken()
    if not isinstance(new_password, str):
        raise ValidationError("Field 'password' must be a string.")
    runtime = auth_runtime()
    now = clock.utcnow()
    with transaction(read_only=True) as session:
        # A read to learn whose link this is (the password policy needs the
        # email). Nothing is decided here: the consuming call re-checks it.
        email = session.scalar(
            select(User.email)
            .join(AccountToken, AccountToken.user_id == User.id)
            .where(
                AccountToken.token_hash == token_digest(token),  # type: ignore[arg-type]
                AccountToken.purpose == "password_reset",
                AccountToken.consumed_at.is_(None),
                AccountToken.expires_at > now,
            )
        )
    if email is None:
        raise InvalidToken()
    problem = password_problem(new_password, min_length=current_app.config["PASSWORD_MIN_LENGTH"], email=email)
    if problem:
        raise ValidationError(problem)  # nothing was written: the link stays usable
    new_hash = runtime.passwords.hash(new_password)

    with transaction() as session:
        # Single use, atomically: the function locks the token row, so a second
        # request with the same link waits, then finds it consumed (InvalidToken).
        # It also ends every session and marks the email verified (the link
        # just proved inbox ownership).
        row = identity_store.call(runtime.database, session, "consume_password_reset",
                                  token, new_hash, now).one()
        audit.record(session, "auth.password_reset_completed", target_id=row.user_id,
                     details={"token": str(row.token_id), "sessions_revoked": row.sessions_revoked})


def verify_email(token: object) -> None:
    if not looks_like_token(token):
        raise InvalidToken()
    now = clock.utcnow()
    with transaction() as session:
        user_id = identity_store.scalar(_db(), session, "verify_email", token, now)  # InvalidToken if unusable
        audit.record(session, "auth.email_verified", target_id=user_id)


def resend_verification(email: str) -> None:
    runtime = auth_runtime()
    if not runtime.mail.configured:
        raise EmailNotConfigured()
    if not _mail_allowed("verify", email):
        return
    hours = current_app.config["AUTH_VERIFY_TOKEN_HOURS"]
    with transaction() as session:
        account = session.execute(
            select(User.id, User.status, User.email_verified_at).where(User.email == email)
        ).first()
        if account is None or account.status != "active" or account.email_verified_at is not None:
            return
        token = issue_account_token(session, account.id, "email_verification", timedelta(hours=hours))
    runtime.mail.dispatch(verification_email(email, _link("/verify-email", token), hours=hours))


# -- the signed-in user's own account ------------------------------------------------------


def update_profile(principal: Principal, display_name: str | None) -> dict[str, Any]:
    with transaction() as session:
        # Changes the verified user of this transaction -- never an ID the caller names.
        changed = identity_store.scalar(_db(), session, "update_display_name", display_name, clock.utcnow())
        if changed:
            audit.record(session, "account.profile_updated", actor_id=principal.user_id,
                         target_id=principal.user_id, details={"fields": ["display_name"]})
        user = session.get(User, principal.user_id)
        if user is None:
            raise NotFound()
        return user_profile(user)


def change_password(principal: Principal, current_password: object, new_password: object) -> IssuedSession:
    """Verify the current password, set the new one, end every other session.

    This browser keeps working but with a rotated session token.
    """
    limit, window = PASSWORD_CHANGE_ALLOWANCE
    limiter = current_app.extensions["rate_limiter"]
    limiter.check(f"auth:password-change:{principal.user_id}", limit, window_seconds=window)
    if not isinstance(current_password, str) or len(current_password) > MAX_PASSWORD_INPUT:
        raise IncorrectPassword()
    if not isinstance(new_password, str):
        raise ValidationError("Field 'new_password' must be a string.")

    runtime = auth_runtime()
    with transaction(read_only=True) as session:
        stored_hash = identity_store.scalar(runtime.database, session, "current_password_hash")
    if stored_hash is None or not runtime.passwords.verify(stored_hash, current_password):
        raise IncorrectPassword()
    problem = password_problem(new_password, min_length=current_app.config["PASSWORD_MIN_LENGTH"],
                               email=principal.email)
    if problem:
        raise ValidationError(problem)
    if runtime.passwords.verify(stored_hash, new_password):
        raise ValidationError("Choose a password different from your current one.")
    new_hash = runtime.passwords.hash(new_password)

    now = clock.utcnow()
    with transaction() as session:
        # Ends every other session ("password_changed") and this one ("rotated").
        revoked = identity_store.scalar(runtime.database, session, "change_password", new_hash, now)
        issued = runtime.sessions.create(session, principal.user_id, request=request)
        audit.record(session, "account.password_changed", actor_id=principal.user_id,
                     target_id=principal.user_id, details={"other_sessions_revoked": revoked})
    issue_session_cookie(issued)
    return issued


def list_own_sessions(principal: Principal) -> list[dict[str, Any]]:
    with transaction(read_only=True) as session:
        rows = auth_runtime().sessions.active_sessions(session, principal.user_id)
        return [session_summary(row, current_id=principal.session_id) for row in rows]


def session_summary(row: UserSession, *, current_id: uuid.UUID | None = None) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "created_at": row.created_at.isoformat(),
        "last_seen_at": row.last_seen_at.isoformat(),
        "expires_at": row.expires_at.isoformat(),
        "ip_address": str(row.ip_address) if row.ip_address is not None else None,
        "user_agent": row.user_agent,
        "current": row.id == current_id,
    }


def revoke_own_session(principal: Principal, session_id: uuid.UUID) -> None:
    with transaction() as session:
        # One session, one owner: the database matches the session against the
        # verified user of this transaction, so someone else's ID matches nothing.
        revoked = identity_store.scalar(_db(), session, "revoke_own_session", session_id, clock.utcnow())
        if not revoked:
            raise NotFound("Session not found.")
        audit.record(session, "account.session_revoked", actor_id=principal.user_id,
                     target_id=principal.user_id, details={"session": str(session_id)})
    if session_id == principal.session_id:
        clear_session_cookie()


def revoke_other_sessions(principal: Principal) -> int:
    with transaction() as session:
        revoked = int(identity_store.scalar(_db(), session, "revoke_other_sessions", clock.utcnow()))
        audit.record(session, "account.sessions_revoked", actor_id=principal.user_id,
                     target_id=principal.user_id, details={"count": revoked})
    return revoked
