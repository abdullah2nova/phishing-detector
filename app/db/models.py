"""SQLAlchemy ORM models for persisted analysis history.

Schema overview (see docs/DATABASE.md for the ER diagram and rationale):

``analyses``
    One row per analysis -- a message (/api/analyze) or a standalone URL
    scan (/api/url-check). Filterable/sortable facts are typed columns with
    CHECK constraints; the complete, immutable API response is kept in
    ``result`` (JSONB) so history returns exactly what the client originally
    received, even after the analysis engine evolves.

``url_findings``
    Every URL evaluated: the single URL of a scan, or each link extracted
    from a message. Feeds URL classification statistics.

``detection_indicators``
    Normalized evidence used for aggregate statistics: keyword matches and
    social-engineering categories (per message) and URL signals (per URL
    finding).

Rows are written once and never updated. Deleting an analysis cascades to
its findings and indicators (ON DELETE CASCADE).

``analyses.user_id`` records who ran the analysis. NULL marks a legacy or
local-workspace record: those were created before accounts existed and
belong to nobody, so only administrators with ``history:read_all`` see them
once sign-in is enabled. Identity tables live in ``account_models.py`` and
share this metadata.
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
    MetaData,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

# Deterministic constraint names keep migrations reviewable and reversible.
NAMING_CONVENTION = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

ANALYSIS_TYPES = ("message", "url")
RISK_LEVELS = ("LOW", "MEDIUM", "HIGH")
URL_CLASSIFICATIONS = ("PHISHING", "SUSPICIOUS", "UNKNOWN")
CONFIDENCE_LEVELS = ("unknown", "low", "medium", "high")
AI_STATUSES = ("not_configured", "completed", "failed")
INDICATOR_CATEGORIES = ("keyword", "social_engineering", "url_signal")

MAX_CODE_LENGTH = 200


def _one_of(column: str, values: tuple[str, ...]) -> str:
    allowed = ", ".join(f"'{value}'" for value in values)
    return f"{column} IN ({allowed})"


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class Analysis(Base):
    __tablename__ = "analyses"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    analysis_type: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    # RESTRICT, not CASCADE: removing an account must never quietly take its
    # analysis history with it. Accounts are suspended, not deleted.
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT")
    )
    # The analyzed input: full message text, or the URL exactly as submitted.
    # Personal data -- stored only when STORE_ANALYSIS_HISTORY is enabled and
    # removable with `flask history purge`.
    input_text: Mapped[str] = mapped_column(Text)
    # Extra searchable text for URL scans (normalized URL, hostname).
    search_extra: Mapped[str | None] = mapped_column(Text)
    score: Mapped[int] = mapped_column(SmallInteger)
    risk_level: Mapped[str] = mapped_column(String(16))
    # Verdict for URL scans (PHISHING / SUSPICIOUS / UNKNOWN); NULL for messages.
    classification: Mapped[str | None] = mapped_column(String(16))
    confidence: Mapped[str | None] = mapped_column(String(16))
    summary: Mapped[str | None] = mapped_column(Text)
    ai_status: Mapped[str | None] = mapped_column(String(16))
    ai_score: Mapped[int | None] = mapped_column(SmallInteger)
    engine_version: Mapped[str] = mapped_column(String(64))
    processing_time_ms: Mapped[int | None] = mapped_column(Integer)
    result: Mapped[dict[str, Any]] = mapped_column(JSONB)

    url_findings: Mapped[list["UrlFindingRecord"]] = relationship(
        back_populates="analysis",
        cascade="all, delete-orphan",
        passive_deletes=True,
        order_by="UrlFindingRecord.position",
    )
    indicators: Mapped[list["DetectionIndicator"]] = relationship(
        back_populates="analysis",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    __table_args__ = (
        CheckConstraint(_one_of("analysis_type", ANALYSIS_TYPES), name="analysis_type_valid"),
        CheckConstraint("score BETWEEN 0 AND 100", name="score_range"),
        CheckConstraint(_one_of("risk_level", RISK_LEVELS), name="risk_level_valid"),
        CheckConstraint(
            f"classification IS NULL OR {_one_of('classification', URL_CLASSIFICATIONS)}",
            name="classification_valid",
        ),
        CheckConstraint(
            "(analysis_type = 'url') = (classification IS NOT NULL)",
            name="classification_only_for_url",
        ),
        CheckConstraint(
            f"confidence IS NULL OR {_one_of('confidence', CONFIDENCE_LEVELS)}",
            name="confidence_valid",
        ),
        CheckConstraint(f"ai_status IS NULL OR {_one_of('ai_status', AI_STATUSES)}", name="ai_status_valid"),
        CheckConstraint(
            "(analysis_type = 'message') = (ai_status IS NOT NULL)",
            name="ai_status_only_for_message",
        ),
        CheckConstraint("ai_score IS NULL OR ai_score BETWEEN 0 AND 100", name="ai_score_range"),
        CheckConstraint(
            "processing_time_ms IS NULL OR processing_time_ms >= 0",
            name="processing_time_non_negative",
        ),
        CheckConstraint("length(input_text) > 0", name="input_text_not_empty"),
        CheckConstraint("jsonb_typeof(result) = 'object'", name="result_is_object"),
    )


class UrlFindingRecord(Base):
    __tablename__ = "url_findings"

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    analysis_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("analyses.id", ondelete="CASCADE")
    )
    position: Mapped[int] = mapped_column(SmallInteger)
    url: Mapped[str] = mapped_column(Text)
    normalized_url: Mapped[str | None] = mapped_column(Text)
    hostname: Mapped[str] = mapped_column(Text)
    score: Mapped[int] = mapped_column(SmallInteger)
    risk_level: Mapped[str] = mapped_column(String(16))
    classification: Mapped[str] = mapped_column(String(16))
    confidence: Mapped[str] = mapped_column(String(16))

    analysis: Mapped[Analysis] = relationship(back_populates="url_findings")
    indicators: Mapped[list["DetectionIndicator"]] = relationship(
        back_populates="url_finding",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    __table_args__ = (
        # Also serves as the index for the analysis_id foreign key.
        UniqueConstraint("analysis_id", "position"),
        CheckConstraint("position >= 0", name="position_non_negative"),
        CheckConstraint("score BETWEEN 0 AND 100", name="score_range"),
        CheckConstraint(_one_of("risk_level", RISK_LEVELS), name="risk_level_valid"),
        CheckConstraint(_one_of("classification", URL_CLASSIFICATIONS), name="classification_valid"),
        CheckConstraint(_one_of("confidence", CONFIDENCE_LEVELS), name="confidence_valid"),
    )


class DetectionIndicator(Base):
    __tablename__ = "detection_indicators"

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    analysis_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("analyses.id", ondelete="CASCADE")
    )
    url_finding_id: Mapped[int | None] = mapped_column(
        BigInteger, ForeignKey("url_findings.id", ondelete="CASCADE")
    )
    category: Mapped[str] = mapped_column(String(32))
    # Keyword text, social-engineering category name, or URL signal type.
    code: Mapped[str] = mapped_column(String(MAX_CODE_LENGTH))
    title: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[str | None] = mapped_column(String(16))
    weight: Mapped[int | None] = mapped_column(SmallInteger)
    evidence: Mapped[str | None] = mapped_column(Text)

    analysis: Mapped[Analysis] = relationship(back_populates="indicators")
    url_finding: Mapped[UrlFindingRecord | None] = relationship(back_populates="indicators")

    __table_args__ = (
        CheckConstraint(_one_of("category", INDICATOR_CATEGORIES), name="category_valid"),
        CheckConstraint(
            "(category = 'url_signal') = (url_finding_id IS NOT NULL)",
            name="url_signal_has_finding",
        ),
    )


# Indexes -----------------------------------------------------------------
# Newest-first history pages and the stats timeline range scan.
Index("ix_analyses_created_at_id", Analysis.created_at.desc(), Analysis.id.desc())
# Per-owner history pages ("mine"), and the legacy view (user_id IS NULL).
Index(
    "ix_analyses_user_id_created_at_id",
    Analysis.user_id,
    Analysis.created_at.desc(),
    Analysis.id.desc(),
)
# Type / level filters combined with newest-first ordering.
Index("ix_analyses_analysis_type_created_at", Analysis.analysis_type, Analysis.created_at.desc())
Index("ix_analyses_risk_level_created_at", Analysis.risk_level, Analysis.created_at.desc())
# Case-insensitive substring search (ILIKE '%term%') via pg_trgm.
Index(
    "ix_analyses_input_text_trgm",
    Analysis.input_text,
    postgresql_using="gin",
    postgresql_ops={"input_text": "gin_trgm_ops"},
)
Index(
    "ix_analyses_search_extra_trgm",
    Analysis.search_extra,
    postgresql_using="gin",
    postgresql_ops={"search_extra": "gin_trgm_ops"},
    postgresql_where=text("search_extra IS NOT NULL"),
)
# Foreign-key lookups (cascading deletes) and aggregate statistics.
Index("ix_detection_indicators_analysis_id", DetectionIndicator.analysis_id)
Index("ix_detection_indicators_category_code", DetectionIndicator.category, DetectionIndicator.code)
# One row per (message, category, code) and per (URL finding, signal type).
Index(
    "uq_detection_indicators_message_code",
    DetectionIndicator.analysis_id,
    DetectionIndicator.category,
    DetectionIndicator.code,
    unique=True,
    postgresql_where=text("url_finding_id IS NULL"),
)
Index(
    "uq_detection_indicators_finding_code",
    DetectionIndicator.url_finding_id,
    DetectionIndicator.code,
    unique=True,
    postgresql_where=text("url_finding_id IS NOT NULL"),
)

# Identity tables share Base.metadata. Importing them here keeps Alembic,
# the drift checks and every `Base.metadata` consumer complete (analyses has
# a foreign key to users, so the metadata is unusable without them).
from app.db import account_models as _account_models  # noqa: E402,F401
from app.db import incident_models as _incident_models  # noqa: E402,F401
