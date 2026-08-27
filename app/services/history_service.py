"""Analysis history store.

This is an in-memory repository deliberately isolated behind a small
interface (`add`, `recent`, `stats`) so it can be swapped for a real
database later (e.g. SQLAlchemy models backed by Postgres/SQLite) without
touching routes or other services. Each Flask application receives its own
store through the extension registry.

To add a database: implement a second class (e.g. `SqlHistoryStore`) with
the same three methods and register it in the application factory instead.
"""

from __future__ import annotations

import threading
from collections import Counter

from flask import current_app

from app.models.analysis_result import AnalysisResult


class InMemoryHistoryStore:
    def __init__(self, max_items: int = 1000) -> None:
        self._items: list[AnalysisResult] = []
        self._max_items = max_items
        self._lock = threading.Lock()

    def add(self, result: AnalysisResult) -> None:
        with self._lock:
            self._items.append(result)
            if len(self._items) > self._max_items:
                self._items.pop(0)

    def recent(self, limit: int = 50) -> list[AnalysisResult]:
        with self._lock:
            return list(reversed(self._items[-limit:]))

    def stats(self) -> dict[str, object]:
        with self._lock:
            total = len(self._items)
            level_counts = Counter(item.overall_level for item in self._items)
            average_score = round(sum(item.overall_score for item in self._items) / total, 1) if total else 0.0
        return {
            "total_analyzed": total,
            "by_level": dict(level_counts),
            "average_score": average_score,
        }


def init_history_store(max_items: int) -> InMemoryHistoryStore:
    """Create the store registered on a single Flask application instance."""
    return InMemoryHistoryStore(max_items=max_items)


def get_history_store() -> InMemoryHistoryStore:
    """Return the current app's history store from Flask's extension registry."""
    return current_app.extensions["history_store"]
