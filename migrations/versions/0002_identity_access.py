"""Identity and access: users, sessions, account tokens, audit events, settings.

Revision ID: 0002_identity_access
Revises: 0001_analysis_history
Create Date: 2026-12-11

What this migration does to existing data: nothing destructive.

* ``analyses`` gains a nullable ``user_id``. Every existing analysis keeps
  ``user_id = NULL`` -- it predates accounts and is not handed to whichever
  user happens to register first. NULL rows are "legacy": visible only to
  administrators (``history:read_all``), never to ordinary users.
* No rows are updated or deleted.

Privileges. The runtime role (``DB_RUNTIME_ROLE``, default
``phishguard_app``) receives exactly what the application needs on the new
tables, column by column where it updates rows. It gets no DELETE on
``users``, ``audit_events`` or ``system_settings``: accounts are suspended
rather than deleted, and the audit trail is append-only. Grants on the
existing history tables are untouched. When the role does not exist (a
single-role development setup) the grants are skipped.

Large tables. Adding ``user_id`` is a catalog-only change, but the new
foreign key and ``ix_analyses_user_id_created_at_id`` each read the whole
``analyses`` table. The migration is one transaction, so the ALTER TABLE
lock is held until it commits: history reads and new analyses wait for
the scans. On a large table, run it in a quiet period.

Downgrade drops the identity tables and ``analyses.user_id``, which would
erase accounts and record ownership. It refuses while accounts, owned
analyses or audit events exist unless
ALLOW_DESTRUCTIVE_DOWNGRADE=1 is set after taking a backup.
"""

from __future__ import annotations

import os
import re
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_identity_access"
down_revision: Union[str, Sequence[str], None] = "0001_analysis_history"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

ROLE_NAME_PATTERN = re.compile(r"[a-z_][a-z0-9_]{0,62}")

# Columns the application updates in place. Everything else is write-once.
RUNTIME_GRANTS = (
    "GRANT SELECT, INSERT ON users TO {role}",
    "GRANT UPDATE (display_name, password_hash, role, status, email_verified_at, failed_login_count, "
    "locked_until, password_changed_at, updated_at, last_login_at) ON users TO {role}",
    "REVOKE DELETE, TRUNCATE ON users FROM {role}",
    "GRANT SELECT, INSERT, DELETE ON user_sessions TO {role}",
    "GRANT UPDATE (last_seen_at, revoked_at, revoked_reason) ON user_sessions TO {role}",
    "GRANT SELECT, INSERT, DELETE ON account_tokens TO {role}",
    "GRANT UPDATE (consumed_at) ON account_tokens TO {role}",
    "GRANT SELECT, INSERT ON audit_events TO {role}",
    "REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM {role}",
    "GRANT SELECT, INSERT ON system_settings TO {role}",
    "GRANT UPDATE (value, updated_at, updated_by) ON system_settings TO {role}",
    "REVOKE DELETE, TRUNCATE ON system_settings FROM {role}",
)


def _one_of(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(value) for value in values)})"


def _timestamps(*names: str, nullable: bool = False) -> list[sa.Column]:
    return [
        sa.Column(name, sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=nullable)
        for name in names
    ]


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("email", sa.String(length=254), nullable=False),
        sa.Column("display_name", sa.String(length=80), nullable=True),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("role", sa.String(length=16), server_default=sa.text("'user'"), nullable=False),
        sa.Column("status", sa.String(length=16), server_default=sa.text("'active'"), nullable=False),
        sa.Column("email_verified_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("failed_login_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("locked_until", sa.DateTime(timezone=True), nullable=True),
        *_timestamps("password_changed_at", "created_at", "updated_at"),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
        sa.UniqueConstraint("email", name=op.f("uq_users_email")),
        sa.CheckConstraint("email = lower(email)", name=op.f("ck_users_email_lowercase")),
        sa.CheckConstraint(
            "length(email) BETWEEN 3 AND 254 AND position('@' in email) > 1",
            name=op.f("ck_users_email_shape"),
        ),
        sa.CheckConstraint(
            "display_name IS NULL OR length(display_name) BETWEEN 1 AND 80",
            name=op.f("ck_users_display_name_length"),
        ),
        sa.CheckConstraint("password_hash LIKE '$argon2id$%'", name=op.f("ck_users_password_hash_argon2id")),
        sa.CheckConstraint(_one_of("role", ("user", "analyst", "admin")), name=op.f("ck_users_role_valid")),
        sa.CheckConstraint(_one_of("status", ("active", "suspended")), name=op.f("ck_users_status_valid")),
        sa.CheckConstraint("failed_login_count >= 0", name=op.f("ck_users_failed_login_count_non_negative")),
    )
    op.create_index(op.f("ix_users_role_status"), "users", ["role", "status"])

    op.create_table(
        "user_sessions",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("token_hash", sa.LargeBinary(), nullable=False),
        *_timestamps("created_at", "last_seen_at"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_reason", sa.String(length=32), nullable=True),
        sa.Column("ip_address", postgresql.INET(), nullable=True),
        sa.Column("user_agent", sa.String(length=256), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_user_sessions")),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name=op.f("fk_user_sessions_user_id_users"), ondelete="CASCADE"
        ),
        sa.UniqueConstraint("token_hash", name=op.f("uq_user_sessions_token_hash")),
        sa.CheckConstraint("octet_length(token_hash) = 32", name=op.f("ck_user_sessions_token_hash_length")),
        sa.CheckConstraint("expires_at > created_at", name=op.f("ck_user_sessions_expires_after_creation")),
        sa.CheckConstraint(
            "(revoked_at IS NULL) = (revoked_reason IS NULL)", name=op.f("ck_user_sessions_revocation_complete")
        ),
        sa.CheckConstraint(
            "revoked_reason IS NULL OR "
            + _one_of("revoked_reason", (
                "logout", "rotated", "password_changed", "password_reset",
                "suspended", "user_revoked", "admin_revoked",
            )),
            name=op.f("ck_user_sessions_revoked_reason_valid"),
        ),
    )
    op.create_index(
        op.f("ix_user_sessions_user_id_created_at"), "user_sessions", ["user_id", sa.text("created_at DESC")]
    )
    op.create_index(op.f("ix_user_sessions_expires_at"), "user_sessions", ["expires_at"])

    op.create_table(
        "account_tokens",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("purpose", sa.String(length=32), nullable=False),
        sa.Column("token_hash", sa.LargeBinary(), nullable=False),
        *_timestamps("created_at"),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_account_tokens")),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name=op.f("fk_account_tokens_user_id_users"), ondelete="CASCADE"
        ),
        sa.UniqueConstraint("token_hash", name=op.f("uq_account_tokens_token_hash")),
        sa.CheckConstraint(
            _one_of("purpose", ("password_reset", "email_verification")), name=op.f("ck_account_tokens_purpose_valid")
        ),
        sa.CheckConstraint("octet_length(token_hash) = 32", name=op.f("ck_account_tokens_token_hash_length")),
        sa.CheckConstraint("expires_at > created_at", name=op.f("ck_account_tokens_expires_after_creation")),
    )
    op.create_index(op.f("ix_account_tokens_user_id_purpose"), "account_tokens", ["user_id", "purpose"])
    op.create_index(op.f("ix_account_tokens_expires_at"), "account_tokens", ["expires_at"])

    op.create_table(
        "audit_events",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        *_timestamps("occurred_at"),
        sa.Column("actor_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("target_user_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("request_id", sa.String(length=64), nullable=True),
        sa.Column("ip_address", postgresql.INET(), nullable=True),
        sa.Column(
            "details", postgresql.JSONB(astext_type=sa.Text()), server_default=sa.text("'{}'::jsonb"), nullable=False
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_events")),
        sa.ForeignKeyConstraint(
            ["actor_user_id"], ["users.id"], name=op.f("fk_audit_events_actor_user_id_users"), ondelete="SET NULL"
        ),
        sa.ForeignKeyConstraint(
            ["target_user_id"], ["users.id"], name=op.f("fk_audit_events_target_user_id_users"), ondelete="SET NULL"
        ),
        sa.CheckConstraint(r"action ~ '^[a-z][a-z_]*\.[a-z][a-z_]*$'", name=op.f("ck_audit_events_action_format")),
        sa.CheckConstraint("jsonb_typeof(details) = 'object'", name=op.f("ck_audit_events_details_is_object")),
    )
    op.create_index(
        op.f("ix_audit_events_occurred_at_id"), "audit_events", [sa.text("occurred_at DESC"), sa.text("id DESC")]
    )
    op.create_index(
        op.f("ix_audit_events_target_user_id_occurred_at"),
        "audit_events",
        ["target_user_id", sa.text("occurred_at DESC")],
    )
    op.create_index(
        op.f("ix_audit_events_actor_user_id_occurred_at"),
        "audit_events",
        ["actor_user_id", sa.text("occurred_at DESC")],
    )

    op.create_table(
        "system_settings",
        sa.Column("key", sa.String(length=64), nullable=False),
        sa.Column("value", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        *_timestamps("updated_at"),
        sa.Column("updated_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.PrimaryKeyConstraint("key", name=op.f("pk_system_settings")),
        sa.ForeignKeyConstraint(
            ["updated_by"], ["users.id"], name=op.f("fk_system_settings_updated_by_users"), ondelete="SET NULL"
        ),
        sa.CheckConstraint("key ~ '^[a-z][a-z0-9_]*$'", name=op.f("ck_system_settings_key_format")),
    )

    # Ownership for analysis history. Nullable with no default: adding it is a
    # catalog-only change, and existing rows stay unowned (legacy).
    op.add_column("analyses", sa.Column("user_id", postgresql.UUID(as_uuid=True), nullable=True))
    op.create_foreign_key(
        op.f("fk_analyses_user_id_users"), "analyses", "users", ["user_id"], ["id"], ondelete="RESTRICT"
    )
    op.create_index(
        op.f("ix_analyses_user_id_created_at_id"),
        "analyses",
        ["user_id", sa.text("created_at DESC"), sa.text("id DESC")],
    )

    _grant_runtime_privileges()


def runtime_role() -> str:
    """The role to grant to. An empty DB_RUNTIME_ROLE (as copied from .env.example) means unset."""
    role = os.environ.get("DB_RUNTIME_ROLE", "").strip() or "phishguard_app"
    if not ROLE_NAME_PATTERN.fullmatch(role):
        raise RuntimeError("DB_RUNTIME_ROLE must be a plain lower-case PostgreSQL role name.")
    return role


def _grant_runtime_privileges() -> None:
    role = runtime_role()
    statements = "\n".join(f"    {sql.format(role=role)};" for sql in RUNTIME_GRANTS)
    # A DO block keeps the role check inside the database, so `flask db
    # upgrade --sql` emits the same conditional for a DBA to review.
    op.execute(
        "DO $grants$\nBEGIN\n"
        f"  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '{role}') THEN\n"
        f"{statements}\n"
        "  END IF;\nEND\n$grants$;"
    )


def downgrade() -> None:
    if not context_is_offline():
        bind = op.get_bind()
        has_accounts = bind.execute(sa.text("SELECT EXISTS (SELECT 1 FROM users)")).scalar_one()
        has_owned_history = bind.execute(
            sa.text("SELECT EXISTS (SELECT 1 FROM analyses WHERE user_id IS NOT NULL)")
        ).scalar_one()
        has_audit_trail = bind.execute(sa.text("SELECT EXISTS (SELECT 1 FROM audit_events)")).scalar_one()
        if (has_accounts or has_owned_history or has_audit_trail) and os.environ.get(
            "ALLOW_DESTRUCTIVE_DOWNGRADE"
        ) != "1":
            raise RuntimeError(
                "Refusing to drop accounts, sessions, the audit trail and analysis ownership: "
                "identity data exists. Take a backup (see docs/DATABASE_OPERATIONS.md), then re-run "
                "with ALLOW_DESTRUCTIVE_DOWNGRADE=1 if the data really should be deleted."
            )

    op.drop_index(op.f("ix_analyses_user_id_created_at_id"), table_name="analyses")
    op.drop_constraint(op.f("fk_analyses_user_id_users"), "analyses", type_="foreignkey")
    op.drop_column("analyses", "user_id")
    op.drop_table("system_settings")
    op.drop_table("audit_events")
    op.drop_table("account_tokens")
    op.drop_table("user_sessions")
    op.drop_table("users")


def context_is_offline() -> bool:
    from alembic import context

    return context.is_offline_mode()
