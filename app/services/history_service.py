"""Analysis history store.

This is an in-memory repository deliberately isolated behind a small
interface (`add`, `recent`, `query`, `stats`) so it can be swapped for a real
database later (e.g. SQLAlchemy models backed by Postgres/SQLite) without
touching routes or other services. Each Flask application receives its own
store through the extension registry.

The store holds two record kinds, distinguished by ``record_type``:
message analyses (``AnalysisResult``) and standalone URL scans
(``UrlScanResult``). Both expose ``id``, ``created_at``, ``overall_score``,
``overall_level``, ``searchable_text()`` and ``to_dict()``.

Records live only in process memory: they are lost on restart and are not
shared between worker processes. ``stats()`` reports this explicitly so a
client never presents the data as durable.

To add a database: implement a second class (e.g. `SqlHistoryStore`) with
the same methods and register it in the application factory instead.
"""

from __future__ import annotations

import threading
from collections import Counter
from datetime import date, datetime, timedelta, timezone
from typing import Iterable, Union

from flask import current_app

from app.models.analysis_result import AnalysisResult, UrlFinding, UrlScanResult

HistoryRecord = Union[AnalysisResult, UrlScanResult]

RECORD_TYPES = ("message", "url")
RISK_LEVELS = ("LOW", "MEDIUM", "HIGH")
URL_CLASSIFICATIONS = ("PHISHING", "SUSPICIOUS", "UNKNOWN")
DEFAULT_TIMELINE_DAYS = 14
MAX_TIMELINE_DAYS = 90


class InMemoryHistoryStore:
    def __init__(self, max_items: int = 1000) -> None:
        self._items: list[HistoryRecord] = []
        self._max_items = max_items
        self._lock = threading.Lock()

    @property
    def max_items(self) -> int:
        return self._max_items

    def add(self, result: HistoryRecord) -> None:
        with self._lock:
            self._items.append(result)
            if len(self._items) > self._max_items:
                self._items.pop(0)

    def recent(self, limit: int = 50) -> list[HistoryRecord]:
        with self._lock:
            return list(reversed(self._items[-limit:]))

    def query(
        self,
        *,
        record_type: str | None = None,
        levels: Iterable[str] | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[HistoryRecord], int]:
        """Return newest-first records matching every supplied filter.

        Returns ``(page, total_matching)`` so clients can paginate. Search is
        a case-insensitive substring match over the message text or URL; it
        is never interpreted as a pattern.
        """
        level_set = set(levels) if levels else None
        needle = search.casefold() if search else None
        with self._lock:
            snapshot = list(reversed(self._items))

        matches = [
            item for item in snapshot
            if (record_type is None or item.record_type == record_type)
            and (level_set is None or item.overall_level in level_set)
            and (needle is None or needle in item.searchable_text().casefold())
        ]
        return matches[offset:offset + limit], len(matches)

    def stats(self, *, days: int = DEFAULT_TIMELINE_DAYS, today: date | None = None) -> dict[str, object]:
        with self._lock:
            snapshot = list(self._items)

        total = len(snapshot)
        level_counts = Counter(item.overall_level for item in snapshot)
        average_score = _average(item.overall_score for item in snapshot)

        by_type: dict[str, dict[str, object]] = {}
        for record_type in RECORD_TYPES:
            items = [item for item in snapshot if item.record_type == record_type]
            counts = Counter(item.overall_level for item in items)
            by_type[record_type] = {
                "total": len(items),
                "by_level": {level: counts.get(level, 0) for level in RISK_LEVELS},
                "average_score": _average(item.overall_score for item in items),
            }

        url_findings = list(_iter_url_findings(snapshot))
        classification_counts = Counter(finding.classification for finding in url_findings)

        return {
            # Original contract: unchanged keys and shapes.
            "total_analyzed": total,
            "by_level": dict(level_counts),
            "average_score": average_score,
            # Additive breakdowns derived only from stored records.
            "by_type": by_type,
            "timeline": _timeline(snapshot, days=days, today=today),
            "message_patterns": _message_pattern_counts(snapshot),
            "url_signals": _url_signal_counts(url_findings),
            "url_classifications": {
                classification: classification_counts.get(classification, 0)
                for classification in URL_CLASSIFICATIONS
            },
            "urls_analyzed": len(url_findings),
            "storage": {
                "backend": "memory",
                "persistent": False,
                "max_items": self._max_items,
            },
        }


def _average(scores: Iterable[int]) -> float:
    values = list(scores)
    return round(sum(values) / len(values), 1) if values else 0.0


def _record_date(item: HistoryRecord) -> date | None:
    try:
        return datetime.fromisoformat(item.created_at).astimezone(timezone.utc).date()
    except (TypeError, ValueError):
        return None


def _timeline(snapshot: list[HistoryRecord], *, days: int, today: date | None) -> dict[str, object]:
    """Daily UTC analysis counts per risk level, zero-filled for every day."""
    end = today or datetime.now(timezone.utc).date()
    start = end - timedelta(days=days - 1)
    buckets: dict[date, Counter] = {start + timedelta(days=offset): Counter() for offset in range(days)}
    for item in snapshot:
        item_date = _record_date(item)
        if item_date is not None and item_date in buckets:
            buckets[item_date][item.overall_level] += 1
            buckets[item_date][f"type:{item.record_type}"] += 1

    series = []
    for day, counts in buckets.items():
        series.append({
            "date": day.isoformat(),
            "total": sum(counts.get(level, 0) for level in RISK_LEVELS),
            "by_level": {level: counts.get(level, 0) for level in RISK_LEVELS},
            "by_type": {record_type: counts.get(f"type:{record_type}", 0) for record_type in RECORD_TYPES},
        })
    return {"days": days, "timezone": "UTC", "series": series}


def _message_pattern_counts(snapshot: list[HistoryRecord]) -> list[dict[str, object]]:
    """How many analyzed messages triggered each social-engineering category."""
    counts: Counter = Counter()
    for item in snapshot:
        if isinstance(item, AnalysisResult):
            counts.update(category for category, terms in item.pattern_signals.items() if terms)
    return [{"category": category, "count": count} for category, count in counts.most_common()]


def _iter_url_findings(snapshot: list[HistoryRecord]) -> Iterable[UrlFinding]:
    """Every URL finding: standalone scans plus links extracted from messages."""
    for item in snapshot:
        if isinstance(item, UrlScanResult):
            yield item.finding
        elif isinstance(item, AnalysisResult):
            yield from item.url_findings


def _url_signal_counts(findings: list[UrlFinding]) -> list[dict[str, object]]:
    """How many URL findings raised each weighted (score-contributing) signal."""
    counts: Counter = Counter()
    titles: dict[str, str] = {}
    for finding in findings:
        seen: set[str] = set()
        for signal in finding.signals:
            if signal.weight > 0 and signal.type not in seen:
                seen.add(signal.type)
                counts[signal.type] += 1
                titles.setdefault(signal.type, signal.title)
    return [
        {"type": signal_type, "title": titles[signal_type], "count": count}
        for signal_type, count in counts.most_common()
    ]


def clamp_timeline_days(value: int | None) -> int:
    if value is None:
        return DEFAULT_TIMELINE_DAYS
    return max(1, min(value, MAX_TIMELINE_DAYS))


def init_history_store(max_items: int) -> InMemoryHistoryStore:
    """Create the store registered on a single Flask application instance."""
    return InMemoryHistoryStore(max_items=max_items)


def get_history_store() -> InMemoryHistoryStore:
    """Return the history store for the active Flask application."""
    return current_app.extensions["history_store"]
