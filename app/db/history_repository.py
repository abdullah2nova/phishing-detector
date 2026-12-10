"""PostgreSQL-backed analysis history.

``PostgresHistoryStore`` implements the same interface as
``InMemoryHistoryStore`` (``add``, ``recent``, ``query``, ``stats``) so routes
are unaware of the backend. Responses are contract-identical: each stored
record returns the exact JSON the client received when it was analyzed.

Design notes
------------
* Writes are a single transaction (analysis + URL findings + indicators).
* Reads select plain columns, never lazy-loaded relationships, so a history
  page costs exactly two queries (count + page) regardless of page size.
* Filtering, search, pagination and aggregation run in PostgreSQL.
* Search is a literal, case-insensitive substring match: LIKE wildcards in
  user input are escaped, so ``%``, ``_`` and ``\\`` match themselves.
* Driver errors are wrapped in ``StorageUnavailableError`` (HTTP 503) with
  a generic message; the cause is logged by type only.
"""

from __future__ import annotations

import uuid
from collections import Counter
from dataclasses import dataclass
from datetime import date, datetime, time, timedelta, timezone
from typing import Any, Iterable, Union

from sqlalchemy import Date, cast, delete, func, or_, select
from sqlalchemy.exc import SQLAlchemyError

from app.db.engine import Database
from app.db.models import (
    MAX_CODE_LENGTH,
    Analysis,
    DetectionIndicator,
    UrlFindingRecord,
)
from app.models.analysis_result import AnalysisResult, UrlFinding, UrlScanResult
from app.utils.errors import StorageUnavailableError

HistoryRecord = Union[AnalysisResult, UrlScanResult]

RECORD_TYPES = ("message", "url")
RISK_LEVELS = ("LOW", "MEDIUM", "HIGH")
URL_CLASSIFICATIONS = ("PHISHING", "SUSPICIOUS", "UNKNOWN")
DEFAULT_TIMELINE_DAYS = 14
PURGE_BATCH_SIZE = 1_000
MAX_EVIDENCE_LENGTH = 2_000

# Keys held in dedicated columns rather than duplicated inside ``result``.
_COLUMN_KEYS = ("type", "id", "created_at")
_NUL = "\x00"
_REPLACEMENT = "�"


@dataclass(frozen=True)
class StoredAnalysis:
    """Read model returned by the repository; serializes like the original record."""

    id: str
    created_at: str
    record_type: str
    overall_score: int
    overall_level: str
    input_text: str
    payload: dict[str, Any]

    def searchable_text(self) -> str:
        return self.input_text

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"type": self.record_type, "id": self.id, "created_at": self.created_at}
        if self.record_type == "message":
            data["message"] = self.input_text
        data.update(self.payload)
        return data


class PostgresHistoryStore:
    """Analysis history persisted in PostgreSQL."""

    backend_name = "postgresql"

    def __init__(self, database: Database, *, retention_days: int = 0) -> None:
        self._db = database
        self._retention_days = retention_days

    @property
    def database(self) -> Database:
        return self._db

    # -- writes -----------------------------------------------------------------

    def add(self, result: HistoryRecord, *, processing_time_ms: int | None = None) -> None:
        row = build_analysis_row(result, processing_time_ms=processing_time_ms)
        try:
            with self._db.session() as session:
                session.add(row)
        except SQLAlchemyError as exc:
            raise StorageUnavailableError() from exc

    # -- reads ------------------------------------------------------------------

    def recent(self, limit: int = 50) -> list[StoredAnalysis]:
        items, _ = self.query(limit=limit)
        return items

    def query(
        self,
        *,
        record_type: str | None = None,
        levels: Iterable[str] | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[StoredAnalysis], int]:
        """Newest-first page of matching records plus the total match count."""
        conditions = []
        if record_type is not None:
            conditions.append(Analysis.analysis_type == record_type)
        if levels:
            conditions.append(Analysis.risk_level.in_(sorted(set(levels))))
        if search:
            pattern = f"%{escape_like(search)}%"
            conditions.append(or_(
                Analysis.input_text.ilike(pattern, escape="\\"),
                Analysis.search_extra.ilike(pattern, escape="\\"),
            ))

        try:
            with self._db.session(read_only=True) as session:
                total = session.scalar(select(func.count()).select_from(Analysis).where(*conditions)) or 0
                if total == 0 or offset >= total:
                    return [], total
                rows = session.execute(
                    select(
                        Analysis.id,
                        Analysis.analysis_type,
                        Analysis.created_at,
                        Analysis.input_text,
                        Analysis.score,
                        Analysis.risk_level,
                        Analysis.result,
                    )
                    .where(*conditions)
                    .order_by(Analysis.created_at.desc(), Analysis.id.desc())
                    .limit(limit)
                    .offset(offset)
                ).all()
        except SQLAlchemyError as exc:
            raise StorageUnavailableError() from exc

        return [_to_stored(row) for row in rows], total

    def stats(self, *, days: int = DEFAULT_TIMELINE_DAYS, today: date | None = None) -> dict[str, object]:
        """Aggregate statistics computed in five grouped queries on one snapshot."""
        end = today or datetime.now(timezone.utc).date()
        start = end - timedelta(days=days - 1)
        window_start = datetime.combine(start, time.min, tzinfo=timezone.utc)
        window_end = datetime.combine(end + timedelta(days=1), time.min, tzinfo=timezone.utc)
        utc_day = cast(func.timezone("UTC", Analysis.created_at), Date)

        try:
            with self._db.session(read_only=True) as session:
                level_rows = session.execute(
                    select(
                        Analysis.analysis_type,
                        Analysis.risk_level,
                        func.count(),
                        func.coalesce(func.sum(Analysis.score), 0),
                    ).group_by(Analysis.analysis_type, Analysis.risk_level)
                ).all()
                timeline_rows = session.execute(
                    select(utc_day, Analysis.analysis_type, Analysis.risk_level, func.count())
                    .where(Analysis.created_at >= window_start, Analysis.created_at < window_end)
                    .group_by(utc_day, Analysis.analysis_type, Analysis.risk_level)
                ).all()
                pattern_rows = session.execute(
                    select(DetectionIndicator.code, func.count().label("hits"))
                    .where(DetectionIndicator.category == "social_engineering")
                    .group_by(DetectionIndicator.code)
                    .order_by(func.count().desc(), DetectionIndicator.code)
                ).all()
                signal_rows = session.execute(
                    select(DetectionIndicator.code, func.max(DetectionIndicator.title), func.count())
                    .where(DetectionIndicator.category == "url_signal", DetectionIndicator.weight > 0)
                    .group_by(DetectionIndicator.code)
                    .order_by(func.count().desc(), DetectionIndicator.code)
                ).all()
                classification_rows = session.execute(
                    select(UrlFindingRecord.classification, func.count())
                    .group_by(UrlFindingRecord.classification)
                ).all()
        except SQLAlchemyError as exc:
            raise StorageUnavailableError() from exc

        totals: Counter = Counter()
        score_sums: Counter = Counter()
        for record_type, level, count, score_sum in level_rows:
            totals[(record_type, level)] += count
            score_sums[record_type] += int(score_sum)

        total = sum(totals.values())
        level_counts = {
            level: sum(totals[(record_type, level)] for record_type in RECORD_TYPES)
            for level in RISK_LEVELS
        }
        by_type: dict[str, dict[str, object]] = {}
        for record_type in RECORD_TYPES:
            type_total = sum(totals[(record_type, level)] for level in RISK_LEVELS)
            by_type[record_type] = {
                "total": type_total,
                "by_level": {level: totals[(record_type, level)] for level in RISK_LEVELS},
                "average_score": _average(score_sums[record_type], type_total),
            }

        classification_counts = {classification: count for classification, count in classification_rows}

        return {
            # Original contract: unchanged keys and shapes.
            "total_analyzed": total,
            "by_level": {level: count for level, count in level_counts.items() if count},
            "average_score": _average(sum(score_sums.values()), total),
            # Additive breakdowns.
            "by_type": by_type,
            "timeline": _timeline(timeline_rows, start=start, days=days),
            "message_patterns": [{"category": code, "count": count} for code, count in pattern_rows],
            "url_signals": [
                {"type": code, "title": title, "count": count} for code, title, count in signal_rows
            ],
            "url_classifications": {
                classification: classification_counts.get(classification, 0)
                for classification in URL_CLASSIFICATIONS
            },
            "urls_analyzed": sum(classification_counts.values()),
            "storage": {
                "backend": self.backend_name,
                "persistent": True,
                # No item cap: growth is bounded by the retention policy instead.
                "max_items": None,
                "retention_days": self._retention_days or None,
            },
        }

    # -- retention -------------------------------------------------------------------

    def count_older_than(self, cutoff: datetime) -> int:
        try:
            with self._db.session(read_only=True) as session:
                return session.scalar(
                    select(func.count()).select_from(Analysis).where(Analysis.created_at < cutoff)
                ) or 0
        except SQLAlchemyError as exc:
            raise StorageUnavailableError() from exc

    def purge_older_than(self, cutoff: datetime, *, batch_size: int = PURGE_BATCH_SIZE) -> int:
        """Delete analyses created before ``cutoff`` in short batches.

        Each batch is its own transaction, so a long purge never holds locks
        for long and an interruption leaves already-purged batches committed.
        Findings and indicators are removed by ON DELETE CASCADE.
        """
        deleted = 0
        try:
            while True:
                with self._db.session() as session:
                    oldest = (
                        select(Analysis.id)
                        .where(Analysis.created_at < cutoff)
                        .order_by(Analysis.created_at)
                        .limit(batch_size)
                        .scalar_subquery()
                    )
                    batch = session.execute(
                        delete(Analysis).where(Analysis.id.in_(oldest)),
                        execution_options={"synchronize_session": False},
                    ).rowcount
                deleted += batch
                if batch < batch_size:
                    return deleted
        except SQLAlchemyError as exc:
            raise StorageUnavailableError() from exc


# -- mapping ---------------------------------------------------------------------


def escape_like(value: str) -> str:
    """Escape LIKE metacharacters so user input always matches literally."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def build_analysis_row(record: HistoryRecord, *, processing_time_ms: int | None = None) -> Analysis:
    """Map a domain record onto ORM rows (analysis + findings + indicators)."""
    payload = record.to_dict()
    for key in _COLUMN_KEYS:
        payload.pop(key, None)

    common: dict[str, Any] = {
        "id": uuid.UUID(record.id),
        "created_at": _parse_timestamp(record.created_at),
        "processing_time_ms": processing_time_ms,
    }

    if isinstance(record, UrlScanResult):
        finding = record.finding
        row = Analysis(
            **common,
            analysis_type="url",
            input_text=_scrub(finding.url),
            search_extra=_scrub(" ".join(part for part in (finding.normalized_url, finding.hostname) if part)) or None,
            score=finding.score,
            risk_level=finding.level,
            classification=finding.classification,
            confidence=finding.confidence,
            summary=_scrub(finding.explanation) or None,
            ai_status=None,
            ai_score=None,
            engine_version=finding.analysis_version,
            result=_scrub(payload),
        )
        row.url_findings.append(_finding_row(row, finding, position=0))
        return row

    if isinstance(record, AnalysisResult):
        payload.pop("message", None)  # stored once, in input_text
        ai = record.ai_finding
        if ai is None:
            ai_status, ai_score = "not_configured", None
        elif ai.error:
            ai_status, ai_score = "failed", None
        else:
            ai_status, ai_score = "completed", ai.score

        row = Analysis(
            **common,
            analysis_type="message",
            input_text=_scrub(record.message),
            search_extra=None,
            score=record.overall_score,
            risk_level=record.overall_level,
            classification=None,
            confidence=None,
            summary=_scrub(record.pattern_explanation) or None,
            ai_status=ai_status,
            ai_score=ai_score,
            engine_version=record.analysis_version,
            result=_scrub(payload),
        )
        for keyword in dict.fromkeys(record.keyword_matches):
            row.indicators.append(DetectionIndicator(
                category="keyword",
                code=_code(keyword),
            ))
        for category, terms in record.pattern_signals.items():
            if terms:
                row.indicators.append(DetectionIndicator(
                    category="social_engineering",
                    code=_code(category),
                    evidence=_evidence("; ".join(terms)),
                ))
        for position, finding in enumerate(record.url_findings):
            row.url_findings.append(_finding_row(row, finding, position=position))
        return row

    raise TypeError(f"Unsupported history record type: {type(record).__name__}")


def _finding_row(analysis: Analysis, finding: UrlFinding, *, position: int) -> UrlFindingRecord:
    finding_row = UrlFindingRecord(
        position=position,
        url=_scrub(finding.url),
        normalized_url=_scrub(finding.normalized_url),
        hostname=_scrub(finding.hostname or ""),
        score=finding.score,
        risk_level=finding.level,
        classification=finding.classification,
        confidence=finding.confidence,
    )
    # One row per signal type per finding, keeping the strongest occurrence --
    # the same "distinct per finding" rule the statistics use.
    strongest: dict[str, Any] = {}
    for signal in finding.signals:
        current = strongest.get(signal.type)
        if current is None or signal.weight > current.weight:
            strongest[signal.type] = signal
    for signal in strongest.values():
        indicator = DetectionIndicator(
            category="url_signal",
            code=_code(signal.type),
            title=_scrub(signal.title),
            severity=signal.severity[:16],
            weight=signal.weight,
            evidence=_evidence(signal.evidence),
        )
        indicator.analysis = analysis
        finding_row.indicators.append(indicator)
    return finding_row


def _to_stored(row: Any) -> StoredAnalysis:
    analysis_id, record_type, created_at, input_text, score, level, result = row
    return StoredAnalysis(
        id=analysis_id.hex,
        created_at=created_at.astimezone(timezone.utc).isoformat(),
        record_type=record_type,
        overall_score=score,
        overall_level=level,
        input_text=input_text,
        payload=result,
    )


def _parse_timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _scrub(value: Any) -> Any:
    """Replace NUL characters, which PostgreSQL text and JSONB cannot store.

    Only the stored copy changes; the API response for the request that
    produced the record is unaffected.
    """
    if isinstance(value, str):
        return value.replace(_NUL, _REPLACEMENT) if _NUL in value else value
    if isinstance(value, dict):
        return {_scrub(key): _scrub(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub(item) for item in value]
    return value


def _code(value: str) -> str:
    return _scrub(value)[:MAX_CODE_LENGTH]


def _evidence(value: str | None) -> str | None:
    if not value:
        return None
    return _scrub(value)[:MAX_EVIDENCE_LENGTH]


def _average(score_sum: int, count: int) -> float:
    return round(score_sum / count, 1) if count else 0.0


def _timeline(rows: list[Any], *, start: date, days: int) -> dict[str, object]:
    """Zero-filled daily UTC series, identical in shape to the in-memory store."""
    buckets: dict[date, Counter] = {start + timedelta(days=offset): Counter() for offset in range(days)}
    for day, record_type, level, count in rows:
        if day in buckets:
            buckets[day][level] += count
            buckets[day][f"type:{record_type}"] += count

    series = []
    for day, counts in buckets.items():
        series.append({
            "date": day.isoformat(),
            "total": sum(counts.get(level, 0) for level in RISK_LEVELS),
            "by_level": {level: counts.get(level, 0) for level in RISK_LEVELS},
            "by_type": {record_type: counts.get(f"type:{record_type}", 0) for record_type in RECORD_TYPES},
        })
    return {"days": days, "timezone": "UTC", "series": series}
