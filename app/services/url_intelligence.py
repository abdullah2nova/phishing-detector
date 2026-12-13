"""Deterministic, offline URL phishing risk analysis.

The inspection itself lives in ``app.engine.urls`` (static checks on the
address, the Public Suffix List and the brand dataset); this module turns
an inspection into the ``UrlFinding`` the API returns and stores.

The engine intentionally makes no DNS, HTTP, certificate, or reputation
requests. Its output is therefore a local, explainable risk assessment—not a
claim that a URL is safe or malicious in the real world.
"""

from __future__ import annotations

from app.engine import catalog as text_catalog
from app.engine.evidence import Evidence, Scored, confidence, legacy_band, risk_level_4
from app.engine.urls import (  # re-exported: earlier callers import them from here
    SUSPICIOUS_URL_TERMS,
    URL_SHORTENER_DOMAINS,
    NormalizedUrl,
    UrlFeatures,
    UrlInspection,
    extract_features,
    inspect_url,
    normalize_url,
)
from app.models.analysis_result import ThreatSignal, UrlFinding

__all__ = [
    "ANALYSIS_VERSION",
    "SUSPICIOUS_URL_TERMS",
    "URL_SHORTENER_DOMAINS",
    "NormalizedUrl",
    "UrlAnalysisEngine",
    "UrlFeatures",
    "extract_features",
    "finding_from_inspection",
    "normalize_url",
]

ANALYSIS_VERSION = "url-rules-v4"

# Signal types kept from url-rules-v3 where the check has the same meaning,
# so stored history and the statistics keep grouping them together.
LEGACY_TYPES: dict[str, str] = {
    "tls_not_proof": "transport_scheme",
    "no_tls": "transport_scheme",
    "ip_host": "direct_ip",
    "brand_in_domain": "brand_impersonation",
    "lookalike_domain": "typosquatting",
    "url_shortener": "shortened_url",
    "sensitive_terms_in_url": "credential_or_payment_terms",
}
SIGNAL_SEVERITY = {"info": "INFO", "low": "LOW", "medium": "MEDIUM", "high": "HIGH", "critical": "HIGH"}


class UrlAnalysisEngine:
    """Analyze URLs through normalization, inspection, evidence scoring, and explanation."""

    def inspect(self, url: str) -> UrlInspection:
        return inspect_url(url)

    def analyze(self, url: str) -> UrlFinding:
        return finding_from_inspection(inspect_url(url))


def signal_of(item: Evidence, scored: Scored, index: int) -> ThreatSignal:
    """The API form of one evidence item. Weight is its strength in points; 0 for
    context, mitigating findings, and repeats of a signal already counted."""
    counts = index in scored.counted and item.polarity == "risk"
    return ThreatSignal(
        type=LEGACY_TYPES.get(item.code, item.code),
        severity=SIGNAL_SEVERITY[item.severity],
        weight=int(round(item.effective * 100)) if counts else 0,
        confidence=item.reliability,
        title=text_catalog.title(item.code),
        description=text_catalog.description(item.code),
        evidence=item.evidence,
    )


def finding_from_inspection(inspection: UrlInspection) -> UrlFinding:
    items = list(inspection.evidence)
    scored = inspection.scored
    signals = [signal_of(item, scored, index) for index, item in enumerate(items)]
    classification = _classify(scored, items)
    counted_risk = [index for index in scored.counted if items[index].polarity == "risk"]
    level = "unknown"
    if counted_risk:
        level = confidence(items, scored, message_context=False, has_urls=True).level
    ranked = sorted(counted_risk, key=lambda index: -scored.contributions.get(index, 0))
    titles = [text_catalog.title(items[index].code) for index in ranked]
    return UrlFinding(
        url=inspection.url,
        hostname=inspection.normalized.hostname or "unknown host",
        score=scored.score,
        level=legacy_band(risk_level_4(scored.score)),
        reasons=titles,
        normalized_url=inspection.normalized.normalized_url,
        classification=classification,
        confidence=level,
        signals=signals,
        features=inspection.features.to_dict(),
        explanation=_build_explanation(classification, titles),
        recommendation=_build_recommendation(classification),
        analysis_version=ANALYSIS_VERSION,
        domain=inspection.domain_dict(),
        brand_relation=inspection.brand.to_dict(),
        embedded_urls=[nested.url for nested in inspection.embedded],
    )


def _classify(scored: Scored, items: list[Evidence]) -> str:
    """Avoid a phishing verdict from a single weak structural signal."""
    risk = [items[index] for index in scored.counted if items[index].polarity == "risk"]
    if not risk or scored.score < 20:
        return "UNKNOWN"
    if scored.score < 50:
        return "SUSPICIOUS"
    if len(risk) >= 2 or any(item.severity == "critical" for item in risk):
        return "PHISHING"
    return "SUSPICIOUS"


def _build_explanation(classification: str, titles: list[str]) -> str:
    if not titles:
        return (
            "No significant local phishing indicators were detected. This offline "
            "rule-based assessment cannot establish that a URL is safe."
        )
    reasons = ", ".join(title.casefold() for title in titles[:3])
    if classification == "PHISHING":
        return f"Multiple phishing indicators were detected: {reasons}."
    if classification == "SUSPICIOUS":
        return f"The URL contains indicators that warrant caution: {reasons}."
    return f"Limited indicators were detected: {reasons}. More evidence is needed for a stronger classification."


def _build_recommendation(classification: str) -> str:
    recommendations = {
        "PHISHING": "Do not open the link or enter credentials. Verify the organization through a trusted channel.",
        "SUSPICIOUS": "Proceed cautiously and verify the registrable domain independently before interacting with the site.",
        "UNKNOWN": "No strong local verdict is available. Treat unexpected links cautiously and verify the destination independently.",
    }
    return recommendations[classification]
