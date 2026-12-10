"""Create analysis history tables (analyses, url_findings, detection_indicators).

Revision ID: 0001_analysis_history
Revises:
Create Date: 2026-12-10

Upgrade is non-destructive and idempotent at the extension level
(CREATE EXTENSION IF NOT EXISTS). Downgrade drops the history tables and is
therefore refused while any analysis is stored, unless the operator sets
ALLOW_DESTRUCTIVE_DOWNGRADE=1 after taking a backup. The pg_trgm extension
is left installed on downgrade because other objects may depend on it.
"""

from __future__ import annotations

import os
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_analysis_history"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _one_of(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(value) for value in values)})"


RISK_LEVELS = ("LOW", "MEDIUM", "HIGH")
URL_CLASSIFICATIONS = ("PHISHING", "SUSPICIOUS", "UNKNOWN")
CONFIDENCE_LEVELS = ("unknown", "low", "medium", "high")


def upgrade() -> None:
    bind = op.get_bind()
    if not context_is_offline():
        encoding = bind.execute(sa.text("SHOW server_encoding")).scalar_one()
        if encoding.upper() not in ("UTF8", "UTF-8"):
            raise RuntimeError(
                f"PhishGuard requires a UTF8 database (found {encoding}). "
                "Create the database with ENCODING 'UTF8' TEMPLATE template0."
            )

    # Trigram indexes power case-insensitive substring search. pg_trgm is a
    # trusted extension (PostgreSQL 13+): the database owner may create it.
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")

    op.create_table(
        "analyses",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("analysis_type", sa.String(length=16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.text("now()"), nullable=False),
        sa.Column("input_text", sa.Text(), nullable=False),
        sa.Column("search_extra", sa.Text(), nullable=True),
        sa.Column("score", sa.SmallInteger(), nullable=False),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column("classification", sa.String(length=16), nullable=True),
        sa.Column("confidence", sa.String(length=16), nullable=True),
        sa.Column("summary", sa.Text(), nullable=True),
        sa.Column("ai_status", sa.String(length=16), nullable=True),
        sa.Column("ai_score", sa.SmallInteger(), nullable=True),
        sa.Column("engine_version", sa.String(length=64), nullable=False),
        sa.Column("processing_time_ms", sa.Integer(), nullable=True),
        sa.Column("result", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_analyses")),
        sa.CheckConstraint("analysis_type IN ('message', 'url')", name=op.f("ck_analyses_analysis_type_valid")),
        sa.CheckConstraint("score BETWEEN 0 AND 100", name=op.f("ck_analyses_score_range")),
        sa.CheckConstraint(_one_of("risk_level", RISK_LEVELS), name=op.f("ck_analyses_risk_level_valid")),
        sa.CheckConstraint(
            f"classification IS NULL OR {_one_of('classification', URL_CLASSIFICATIONS)}",
            name=op.f("ck_analyses_classification_valid"),
        ),
        sa.CheckConstraint(
            "(analysis_type = 'url') = (classification IS NOT NULL)",
            name=op.f("ck_analyses_classification_only_for_url"),
        ),
        sa.CheckConstraint(
            f"confidence IS NULL OR {_one_of('confidence', CONFIDENCE_LEVELS)}",
            name=op.f("ck_analyses_confidence_valid"),
        ),
        sa.CheckConstraint(
            "ai_status IS NULL OR ai_status IN ('not_configured', 'completed', 'failed')",
            name=op.f("ck_analyses_ai_status_valid"),
        ),
        sa.CheckConstraint(
            "(analysis_type = 'message') = (ai_status IS NOT NULL)",
            name=op.f("ck_analyses_ai_status_only_for_message"),
        ),
        sa.CheckConstraint("ai_score IS NULL OR ai_score BETWEEN 0 AND 100", name=op.f("ck_analyses_ai_score_range")),
        sa.CheckConstraint(
            "processing_time_ms IS NULL OR processing_time_ms >= 0",
            name=op.f("ck_analyses_processing_time_non_negative"),
        ),
        sa.CheckConstraint("length(input_text) > 0", name=op.f("ck_analyses_input_text_not_empty")),
        sa.CheckConstraint("jsonb_typeof(result) = 'object'", name=op.f("ck_analyses_result_is_object")),
    )
    op.create_index(
        op.f("ix_analyses_created_at_id"),
        "analyses",
        [sa.text("created_at DESC"), sa.text("id DESC")],
    )
    op.create_index(
        op.f("ix_analyses_analysis_type_created_at"),
        "analyses",
        ["analysis_type", sa.text("created_at DESC")],
    )
    op.create_index(
        op.f("ix_analyses_risk_level_created_at"),
        "analyses",
        ["risk_level", sa.text("created_at DESC")],
    )
    op.create_index(
        op.f("ix_analyses_input_text_trgm"),
        "analyses",
        ["input_text"],
        postgresql_using="gin",
        postgresql_ops={"input_text": "gin_trgm_ops"},
    )
    op.create_index(
        op.f("ix_analyses_search_extra_trgm"),
        "analyses",
        ["search_extra"],
        postgresql_using="gin",
        postgresql_ops={"search_extra": "gin_trgm_ops"},
        postgresql_where=sa.text("search_extra IS NOT NULL"),
    )

    op.create_table(
        "url_findings",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("analysis_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("position", sa.SmallInteger(), nullable=False),
        sa.Column("url", sa.Text(), nullable=False),
        sa.Column("normalized_url", sa.Text(), nullable=True),
        sa.Column("hostname", sa.Text(), nullable=False),
        sa.Column("score", sa.SmallInteger(), nullable=False),
        sa.Column("risk_level", sa.String(length=16), nullable=False),
        sa.Column("classification", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.String(length=16), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_url_findings")),
        sa.ForeignKeyConstraint(
            ["analysis_id"],
            ["analyses.id"],
            name=op.f("fk_url_findings_analysis_id_analyses"),
            ondelete="CASCADE",
        ),
        sa.UniqueConstraint("analysis_id", "position", name=op.f("uq_url_findings_analysis_id_position")),
        sa.CheckConstraint("position >= 0", name=op.f("ck_url_findings_position_non_negative")),
        sa.CheckConstraint("score BETWEEN 0 AND 100", name=op.f("ck_url_findings_score_range")),
        sa.CheckConstraint(_one_of("risk_level", RISK_LEVELS), name=op.f("ck_url_findings_risk_level_valid")),
        sa.CheckConstraint(
            _one_of("classification", URL_CLASSIFICATIONS),
            name=op.f("ck_url_findings_classification_valid"),
        ),
        sa.CheckConstraint(_one_of("confidence", CONFIDENCE_LEVELS), name=op.f("ck_url_findings_confidence_valid")),
    )

    op.create_table(
        "detection_indicators",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("analysis_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("url_finding_id", sa.BigInteger(), nullable=True),
        sa.Column("category", sa.String(length=32), nullable=False),
        sa.Column("code", sa.String(length=200), nullable=False),
        sa.Column("title", sa.Text(), nullable=True),
        sa.Column("severity", sa.String(length=16), nullable=True),
        sa.Column("weight", sa.SmallInteger(), nullable=True),
        sa.Column("evidence", sa.Text(), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_detection_indicators")),
        sa.ForeignKeyConstraint(
            ["analysis_id"],
            ["analyses.id"],
            name=op.f("fk_detection_indicators_analysis_id_analyses"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["url_finding_id"],
            ["url_findings.id"],
            name=op.f("fk_detection_indicators_url_finding_id_url_findings"),
            ondelete="CASCADE",
        ),
        sa.CheckConstraint(
            "category IN ('keyword', 'social_engineering', 'url_signal')",
            name=op.f("ck_detection_indicators_category_valid"),
        ),
        sa.CheckConstraint(
            "(category = 'url_signal') = (url_finding_id IS NOT NULL)",
            name=op.f("ck_detection_indicators_url_signal_has_finding"),
        ),
    )
    op.create_index(op.f("ix_detection_indicators_analysis_id"), "detection_indicators", ["analysis_id"])
    op.create_index(op.f("ix_detection_indicators_category_code"), "detection_indicators", ["category", "code"])
    op.create_index(
        op.f("uq_detection_indicators_message_code"),
        "detection_indicators",
        ["analysis_id", "category", "code"],
        unique=True,
        postgresql_where=sa.text("url_finding_id IS NULL"),
    )
    op.create_index(
        op.f("uq_detection_indicators_finding_code"),
        "detection_indicators",
        ["url_finding_id", "code"],
        unique=True,
        postgresql_where=sa.text("url_finding_id IS NOT NULL"),
    )


def downgrade() -> None:
    if not context_is_offline():
        stored = op.get_bind().execute(sa.text("SELECT EXISTS (SELECT 1 FROM analyses)")).scalar_one()
        if stored and os.environ.get("ALLOW_DESTRUCTIVE_DOWNGRADE") != "1":
            raise RuntimeError(
                "Refusing to drop analysis history: the analyses table contains data. "
                "Take a backup (see docs/DATABASE_OPERATIONS.md), then re-run with "
                "ALLOW_DESTRUCTIVE_DOWNGRADE=1 if the data really should be deleted."
            )

    op.drop_table("detection_indicators")
    op.drop_table("url_findings")
    op.drop_table("analyses")
    # pg_trgm is intentionally left installed (shared, harmless, may be used elsewhere).


def context_is_offline() -> bool:
    from alembic import context

    return context.is_offline_mode()
