"""Bounded, read-only explanations of stored assessments and human-review guidance.

No live inference, raw text, external requests, training consent or decision
mutation. Only the incident owner can receive the projected source evidence.
"""
from __future__ import annotations

from app.engine.catalog import TEXT, TEXT_AR, localized

MAX_SHOWN = 8
# The URL result uses compatibility aliases for several local-rule types.
URL_ALIASES = {
    "direct_ip": "ip_host",
    "brand_impersonation": "brand_in_domain",
    "typosquatting": "lookalike_domain",
    "shortened_url": "url_shortener",
    "credential_or_payment_terms": "sensitive_terms_in_url",
}
CONFIDENCE_LEVELS = frozenset({"low", "medium", "high"})


def _points(value, *, signed=False):
    return value if type(value) is int and (-100 if signed else 0) <= value <= 100 else None


def _confidence(value):
    return value if isinstance(value, str) and value in CONFIDENCE_LEVELS else None


def _known(code):
    return isinstance(code, str) and code in TEXT and code in TEXT_AR


def _safe_signals(rows, *, message):
    if not isinstance(rows, list):
        return []
    # The original message evidence list is bounded to 40, URL inspection
    # output is bounded by the analyzer. Extra entries are never copied.
    strongest = {}
    for item in rows[:64]:
        if not isinstance(item, dict):
            continue
        code = item.get("code" if message else "type")
        if not isinstance(code, str):
            continue
        if not message:
            code = URL_ALIASES.get(code, code)
        if not _known(code):
            continue
        if message:
            points = _points(item.get("contribution"), signed=True)
            polarity = item.get("polarity")
            if (item.get("counted") is not True or points is None or points == 0
                    or polarity not in ("risk", "mitigating")
                    or (polarity == "risk" and points < 0)
                    or (polarity == "mitigating" and points > 0)):
                continue
        else:
            points = _points(item.get("weight"))
            if points is None or points == 0:
                continue
        if code not in strongest or abs(points) > abs(strongest[code]):
            strongest[code] = points
    ordered = sorted(strongest.items(), key=lambda pair: (-abs(pair[1]), pair[0]))[:MAX_SHOWN]
    return [{"code": code, "points": points, **localized(code)} for code, points in ordered]


def comparison(risk_level, resolution):
    """A triage contrast, not statistical accuracy or a ground-truth label."""
    if resolution is None:
        return "pending_review"
    if resolution == "inconclusive":
        return "inconclusive_review"
    if risk_level == "MEDIUM":
        return "medium_review"
    if (risk_level == "HIGH" and resolution == "benign") or (risk_level == "LOW" and resolution == "phishing"):
        return "contrast_review"
    return "aligned_review"


def investigate(*, analysis_type, risk_level, score, status, resolution, owner, source=None):
    basis = "metadata_only" if not owner else "source_unavailable"
    rules_score = None
    confidence = None
    signals = []
    engine = None
    # Source is provided only after a separate owner-scoped database read.
    # Discard it even if a caller accidentally passes it for a non-owner.
    if owner and isinstance(source, dict):
        if (analysis_type == "message" and source.get("engine") == "intel-v1"
                and source.get("method") == "deterministic_local_rules"
                and _points(source.get("score")) is not None
                and isinstance(source.get("rows"), list)):
            basis, engine = "message_contribution", "intel-v1"
            rules_score = source["score"]
            if source.get("confidence_basis") == "deterministic_evidence":
                confidence = _confidence(source.get("confidence"))
            signals = _safe_signals(source["rows"], message=True)
        elif (analysis_type == "url" and source.get("engine") == "url-rules-v4"
                and isinstance(source.get("rows"), list)):
            basis, engine = "url_strength", "url-rules-v4"
            rules_score = score
            confidence = _confidence(source.get("confidence"))
            signals = _safe_signals(source["rows"], message=False)
    steps = ["avoid_interaction", "verify_sender" if analysis_type == "message" else "verify_destination"]
    if risk_level == "HIGH":
        steps.append("prioritise_review")
    if risk_level == "LOW":
        steps.append("low_not_safe")
    steps.append("preserve_review" if status == "closed" else "record_inconclusive_if_uncertain")
    return {
        "schema": "soc_investigation_v1",
        "basis": basis,
        "engine": engine,
        "rules_score": rules_score,
        "confidence": confidence,
        "additional_score_layer": rules_score is not None and rules_score != score,
        "signals": signals,
        "steps": steps,
        "comparison": comparison(risk_level, resolution),
        "feedback_state": ("pending" if status != "closed" else
                           "conclusive_review" if resolution in ("phishing", "benign") else "inconclusive"),
    }
