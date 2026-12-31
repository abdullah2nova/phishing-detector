"""SOC metadata only: never copy the original message, URL or model output."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Index, Integer, SmallInteger, String, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models import Base


class SocIncident(Base):
    __tablename__ = "soc_incidents"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    owner_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"))
    analysis_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("analyses.id", ondelete="CASCADE"))
    analysis_type: Mapped[str] = mapped_column(String(16))
    risk_level: Mapped[str] = mapped_column(String(16))
    score: Mapped[int] = mapped_column(SmallInteger)
    status: Mapped[str] = mapped_column(String(16), server_default="open")
    assignee_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"))
    resolution: Mapped[str | None] = mapped_column(String(16))
    version: Mapped[int] = mapped_column(Integer, server_default="1")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    __table_args__ = (
        UniqueConstraint("analysis_id"),
        CheckConstraint("analysis_type IN ('message', 'url')", name="analysis_type_valid"),
        CheckConstraint("risk_level IN ('LOW', 'MEDIUM', 'HIGH')", name="risk_level_valid"),
        CheckConstraint("score BETWEEN 0 AND 100", name="score_range"),
        CheckConstraint("version >= 1", name="version_valid"),
        CheckConstraint(
            "(status = 'open' AND assignee_id IS NULL AND resolution IS NULL) OR "
            "(status = 'in_review' AND assignee_id IS NOT NULL AND resolution IS NULL) OR "
            "(status = 'closed' AND assignee_id IS NOT NULL AND resolution IS NOT NULL "
            "AND resolution IN ('phishing', 'benign', 'inconclusive'))",
            name="state_valid",
        ),
        Index("ix_soc_incidents_owner_updated", "owner_id", "updated_at", "id"),
        Index("ix_soc_incidents_status_updated", "status", "updated_at", "id"),
        Index("ix_soc_incidents_assignee_updated", "assignee_id", "updated_at", "id"),
    )


class SocIncidentEvent(Base):
    __tablename__ = "soc_incident_events"
    incident_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("soc_incidents.id", ondelete="CASCADE"), primary_key=True)
    version: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="RESTRICT"))
    action: Mapped[str] = mapped_column(String(16))
    resolution: Mapped[str | None] = mapped_column(String(16))
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    __table_args__ = (
        CheckConstraint("version >= 1", name="version_valid"),
        CheckConstraint(
            "(action IN ('created', 'claimed', 'released') AND resolution IS NULL) OR "
            "(action = 'closed' AND resolution IS NOT NULL AND resolution IN ('phishing', 'benign', 'inconclusive'))",
            name="action_valid",
        ),
    )
