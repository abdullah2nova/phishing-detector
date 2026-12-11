"""Identity tables: accounts, sessions, one-time tokens, audit trail, settings.

Ground rules baked into the schema (see docs/AUTHENTICATION.md):

* Nothing secret is stored in a recoverable form. Passwords are Argon2id
  hashes; session and account tokens are stored as SHA-256 digests of
  high-entropy random values, so a database dump cannot be replayed as a
  login.
* Accounts are never hard-deleted by the application (the runtime role has
  no DELETE on ``users``). Suspension is the off switch, which keeps every
  analysis attributable.
* ``audit_events`` is append-only for the runtime role.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import INET, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models import Base, _one_of

ROLES = ("user", "analyst", "admin")
USER_STATUSES = ("active", "suspended")
TOKEN_PURPOSES = ("password_reset", "email_verification")
SESSION_REVOKE_REASONS = (
    "logout",
    "rotated",
    "password_changed",
    "password_reset",
    "suspended",
    "user_revoked",
    "admin_revoked",
)

MAX_EMAIL_LENGTH = 254
MAX_DISPLAY_NAME_LENGTH = 80
MAX_USER_AGENT_LENGTH = 256
TOKEN_DIGEST_BYTES = 32  # SHA-256


class User(Base):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    # Stored normalized (trimmed, lower-case) so uniqueness is case-insensitive
    # with a plain unique constraint.
    email: Mapped[str] = mapped_column(String(MAX_EMAIL_LENGTH))
    display_name: Mapped[str | None] = mapped_column(String(MAX_DISPLAY_NAME_LENGTH))
    # Deferred: never loaded with the account. The runtime role cannot read
    # this column at all (migration 0004); sign-in gets it from
    # phishguard_auth.login_credentials().
    password_hash: Mapped[str] = mapped_column(Text, deferred=True, deferred_raiseload=True)
    # The column default is the least privileged role, so even a raw INSERT
    # that forgets the role cannot mint an administrator.
    role: Mapped[str] = mapped_column(String(16), server_default=text("'user'"))
    status: Mapped[str] = mapped_column(String(16), server_default=text("'active'"))
    email_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    failed_login_count: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    password_changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        UniqueConstraint("email"),
        CheckConstraint("email = lower(email)", name="email_lowercase"),
        CheckConstraint(
            f"length(email) BETWEEN 3 AND {MAX_EMAIL_LENGTH} AND position('@' in email) > 1",
            name="email_shape",
        ),
        CheckConstraint(
            f"display_name IS NULL OR length(display_name) BETWEEN 1 AND {MAX_DISPLAY_NAME_LENGTH}",
            name="display_name_length",
        ),
        # Belt and braces: a plaintext password can never land in this column.
        CheckConstraint("password_hash LIKE '$argon2id$%'", name="password_hash_argon2id"),
        CheckConstraint(_one_of("role", ROLES), name="role_valid"),
        CheckConstraint(_one_of("status", USER_STATUSES), name="status_valid"),
        CheckConstraint("failed_login_count >= 0", name="failed_login_count_non_negative"),
    )


class UserSession(Base):
    """One signed-in browser. The cookie holds the token; we keep its digest."""

    __tablename__ = "user_sessions"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"))
    token_hash: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_reason: Mapped[str | None] = mapped_column(String(32))
    ip_address: Mapped[Any | None] = mapped_column(INET)
    user_agent: Mapped[str | None] = mapped_column(String(MAX_USER_AGENT_LENGTH))

    __table_args__ = (
        UniqueConstraint("token_hash"),
        CheckConstraint(f"octet_length(token_hash) = {TOKEN_DIGEST_BYTES}", name="token_hash_length"),
        CheckConstraint("expires_at > created_at", name="expires_after_creation"),
        CheckConstraint("(revoked_at IS NULL) = (revoked_reason IS NULL)", name="revocation_complete"),
        CheckConstraint(
            f"revoked_reason IS NULL OR {_one_of('revoked_reason', SESSION_REVOKE_REASONS)}",
            name="revoked_reason_valid",
        ),
    )


class AccountToken(Base):
    """Single-use, short-lived token for password resets and email verification."""

    __tablename__ = "account_tokens"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    user_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"))
    purpose: Mapped[str] = mapped_column(String(32))
    token_hash: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (
        UniqueConstraint("token_hash"),
        CheckConstraint(_one_of("purpose", TOKEN_PURPOSES), name="purpose_valid"),
        CheckConstraint(f"octet_length(token_hash) = {TOKEN_DIGEST_BYTES}", name="token_hash_length"),
        CheckConstraint("expires_at > created_at", name="expires_after_creation"),
    )


class AuditEvent(Base):
    """Who did what to whom. Written by the app, never edited by it."""

    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # SET NULL keeps the trail if an operator ever removes an account by hand.
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    action: Mapped[str] = mapped_column(String(64))
    target_user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )
    request_id: Mapped[str | None] = mapped_column(String(64))
    ip_address: Mapped[Any | None] = mapped_column(INET)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, server_default=text("'{}'::jsonb"))

    __table_args__ = (
        CheckConstraint(r"action ~ '^[a-z][a-z_]*\.[a-z][a-z_]*$'", name="action_format"),
        CheckConstraint("jsonb_typeof(details) = 'object'", name="details_is_object"),
    )


class SystemSetting(Base):
    """Runtime switches administrators may change (an allow-listed set of keys)."""

    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[Any] = mapped_column(JSONB)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_by: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL")
    )

    __table_args__ = (
        CheckConstraint("key ~ '^[a-z][a-z0-9_]*$'", name="key_format"),
    )


# Indexes -----------------------------------------------------------------
# A user's sessions (account page, revoke-all) and expiry cleanup.
Index("ix_user_sessions_user_id_created_at", UserSession.user_id, UserSession.created_at.desc())
Index("ix_user_sessions_expires_at", UserSession.expires_at)
# Invalidating a user's outstanding tokens of one purpose, and cleanup.
Index("ix_account_tokens_user_id_purpose", AccountToken.user_id, AccountToken.purpose)
Index("ix_account_tokens_expires_at", AccountToken.expires_at)
# Audit log pages (newest first), optionally narrowed to one account.
Index("ix_audit_events_occurred_at_id", AuditEvent.occurred_at.desc(), AuditEvent.id.desc())
Index("ix_audit_events_target_user_id_occurred_at", AuditEvent.target_user_id, AuditEvent.occurred_at.desc())
Index("ix_audit_events_actor_user_id_occurred_at", AuditEvent.actor_user_id, AuditEvent.occurred_at.desc())
# Admin user list: filter by role/status.
Index("ix_users_role_status", User.role, User.status)
