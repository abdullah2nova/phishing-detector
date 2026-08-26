"""Data models for analysis results.

These are plain dataclasses -- no ORM, no database dependency today. Each
has a `to_dict()` for clean, stable JSON serialization.

Database integration note: when a real database is introduced, these can
either (a) become the API-facing shape while separate ORM models handle
persistence and map onto them, or (b) be adapted directly into ORM models.
Either way, routes and services only import names from this module, so
that swap doesn't ripple outward.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional


def new_id() -> str:
    return uuid.uuid4().hex


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class UrlFinding:
    url: str
    hostname: str
    score: int
    level: str
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "hostname": self.hostname,
            "score": self.score,
            "level": self.level,
            "reasons": self.reasons,
        }


@dataclass
class AIFinding:
    score: int
    level: str
    confidence: str
    summary: str
    red_flags: list[str] = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "level": self.level,
            "confidence": self.confidence,
            "summary": self.summary,
            "red_flags": self.red_flags,
            "error": self.error,
        }


@dataclass
class AnalysisResult:
    id: str
    created_at: str
    message: str
    overall_score: int
    overall_level: str
    keyword_score: int
    keyword_matches: list[str]
    url_findings: list[UrlFinding]
    pattern_score: int
    pattern_signals: dict[str, list[str]]
    pattern_explanation: str
    ai_finding: Optional[AIFinding]
    recommendations: list[str]

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "created_at": self.created_at,
            "message": self.message,
            "overall_score": self.overall_score,
            "overall_level": self.overall_level,
            "keyword": {
                "score": self.keyword_score,
                "matches": self.keyword_matches,
            },
            "urls": [finding.to_dict() for finding in self.url_findings],
            "patterns": {
                "score": self.pattern_score,
                "signals": self.pattern_signals,
                "explanation": self.pattern_explanation,
            },
            "ai": self.ai_finding.to_dict() if self.ai_finding is not None else None,
            "recommendations": self.recommendations,
        }
