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
class ThreatSignal:
    """One deterministic, explainable indicator used by the URL risk engine."""

    type: str
    severity: str
    weight: int
    confidence: str
    title: str
    description: str
    evidence: str
    source: str = "local_heuristic"

    def to_dict(self) -> dict:
        return {
            "type": self.type,
            "severity": self.severity,
            "weight": self.weight,
            "confidence": self.confidence,
            "title": self.title,
            "description": self.description,
            "evidence": self.evidence,
            "source": self.source,
        }


@dataclass
class UrlFinding:
    url: str
    hostname: str
    score: int
    level: str
    reasons: list[str] = field(default_factory=list)
    normalized_url: str | None = None
    classification: str = "UNKNOWN"
    confidence: str = "unknown"
    signals: list[ThreatSignal] = field(default_factory=list)
    features: dict[str, object] = field(default_factory=dict)
    explanation: str = ""
    recommendation: str = ""
    analysis_version: str = "url-rules-v2"

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "original_url": self.url,
            "normalized_url": self.normalized_url,
            "hostname": self.hostname,
            "score": self.score,
            "level": self.level,
            "reasons": self.reasons,
            "classification": self.classification,
            "confidence": self.confidence,
            "signals": [signal.to_dict() for signal in self.signals],
            "features": self.features,
            "explanation": self.explanation,
            "recommendation": self.recommendation,
            "analysis_version": self.analysis_version,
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
    analysis_version: str = "message-rules-v2"

    # Discriminator shared with UrlScanResult so history can hold both kinds.
    # Deliberately unannotated: it is a class constant, not a dataclass field.
    record_type = "message"

    def searchable_text(self) -> str:
        return self.message

    def to_dict(self) -> dict:
        return {
            "type": self.record_type,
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
            "analysis": {
                "version": self.analysis_version,
                "engine": "rule-based heuristic risk analysis",
            },
        }


@dataclass
class UrlScanResult:
    """A standalone /api/url-check scan, recorded alongside message analyses.

    The finding itself is unchanged; this wrapper only adds the identity and
    timestamp needed for history, plus ``overall_*`` accessors so history and
    statistics can treat both record kinds uniformly.
    """

    id: str
    created_at: str
    finding: UrlFinding

    record_type = "url"

    @property
    def overall_score(self) -> int:
        return self.finding.score

    @property
    def overall_level(self) -> str:
        return self.finding.level

    def searchable_text(self) -> str:
        return " ".join(
            part for part in (self.finding.url, self.finding.normalized_url, self.finding.hostname) if part
        )

    def to_dict(self) -> dict:
        return {
            "type": self.record_type,
            "id": self.id,
            "created_at": self.created_at,
            **self.finding.to_dict(),
        }
