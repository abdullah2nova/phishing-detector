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


NO_CONFIRMATION_SOURCE = (
    "PhishGuard has no threat-intelligence source that can confirm a message or link is malicious."
)


def evidence_assessment(has_indicators: bool, *, ai_confidence: str | None = None) -> dict:
    """Say what a verdict rests on, so indicators are never read as proof.

    Every detection here is an indicator from local rules (or the optional
    AI model); none is confirmed evidence, so ``confirmed_malicious`` is
    always False. A result without indicators is not a statement of safety.
    ``confidence`` is reported only when the AI model supplied one: the rule
    layers produce no calibrated confidence.
    """
    if has_indicators:
        statement_code = "indicators_not_proof"
        statement = "These findings are risk indicators, not confirmation that it is malicious. " + NO_CONFIRMATION_SOURCE
    else:
        statement_code = "no_indicators_not_proof_of_safety"
        statement = "No risk indicators were found. This does not establish that it is safe."
    return {
        "basis": "indicators" if has_indicators else "no_indicators",
        "confirmed_malicious": False,
        "statement_code": statement_code,
        "statement": statement,
        "confidence": ai_confidence,
        "confidence_source": "ai_model" if ai_confidence is not None else None,
    }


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
    analysis_version: str = "url-rules-v4"
    # Parts of the address by the Public Suffix List (hostname, registrable
    # domain, subdomains, scheme, host type), how the destination relates to a
    # listed organisation, and addresses carried inside this one (open redirects).
    domain: dict[str, object] = field(default_factory=dict)
    brand_relation: dict[str, object] = field(default_factory=dict)
    embedded_urls: list[str] = field(default_factory=list)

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
            # Confidence here summarises how many independent deterministic
            # findings there are and how strong and reliable they are
            # (app/engine/evidence.confidence); it is not a probability from a
            # trained model.
            "confidence_basis": "deterministic_signals",
            "domain": self.domain,
            "brand_relation": self.brand_relation,
            "embedded_urls": self.embedded_urls,
        }

    def has_indicators(self) -> bool:
        return any(signal.weight > 0 for signal in self.signals) or bool(self.reasons)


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
    analysis_version: str = "message-intel-v4"
    language: str = "unknown"
    pattern_categories: list[dict] = field(default_factory=list)
    recommendation_codes: list[str] = field(default_factory=list)
    # The deterministic engine's full assessment (app/engine/assessment.py):
    # 4-level risk, confidence, state, what the message wants, evidence with
    # its exact text and contribution, per-link inspection, recommendations.
    intelligence: Optional[dict] = None

    # Discriminator shared with UrlScanResult so history can hold both kinds.
    # Deliberately unannotated: it is a class constant, not a dataclass field.
    record_type = "message"

    def searchable_text(self) -> str:
        return self.message

    def assessment(self) -> dict:
        ai = self.ai_finding
        ai_ok = ai is not None and not ai.error
        if self.intelligence is not None:
            # Indicators are what the combined evidence supports (score 20 and
            # above), not any single word a keyword list matched.
            has_indicators = bool(self.intelligence.get("score", 0) >= 20 or (ai_ok and ai.score > 0))  # type: ignore[union-attr]
        else:
            has_indicators = bool(
                self.keyword_matches
                or self.pattern_signals
                or any(finding.has_indicators() for finding in self.url_findings)
                or (ai_ok and ai.score > 0)  # type: ignore[union-attr]
            )
        return evidence_assessment(has_indicators, ai_confidence=ai.confidence if ai_ok else None)  # type: ignore[union-attr]

    def to_dict(self) -> dict:
        return {
            "type": self.record_type,
            "id": self.id,
            "created_at": self.created_at,
            "message": self.message,
            "language": self.language,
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
                "categories": self.pattern_categories,
            },
            "ai": self.ai_finding.to_dict() if self.ai_finding is not None else None,
            "recommendations": self.recommendations,
            "recommendation_codes": self.recommendation_codes,
            "assessment": self.assessment(),
            "analysis": {
                "version": self.analysis_version,
                "engine": "rule-based heuristic risk analysis",
            },
            "intelligence": self.intelligence,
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
            "assessment": evidence_assessment(self.finding.has_indicators()),
        }
