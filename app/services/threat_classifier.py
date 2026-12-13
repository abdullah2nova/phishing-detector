"""Integrates all analysis layers into one explainable verdict.

This module orchestrates the complete analysis pipeline:
  1. The deterministic intelligence engine (app/engine): input analysis,
     the bilingual linguistic and social-engineering reading, static
     inspection of every link and the correlation between them, scored as
     combined evidence. It runs locally, with no network access or model.
  2. The earlier keyword and behaviour-pattern layers (phishing_analyzer),
     kept as additional, explainable views of the text.
  3. Optional AI semantic analysis (via Anthropic Claude API, if configured).

The overall score is the engine's evidence score; when the optional AI layer
is configured and answers, the higher of the two is used. The keyword and
pattern scores are shown as layers but no longer decide the verdict on their
own: single words raised warnings on genuine messages (a one-time code notice
that says "do not share it"), which the combined evidence does not.

AI Integration:
  The AI layer uses Claude Haiku 4.5 for fast, cheap semantic analysis. This is
  deliberately optional and degrades gracefully when no API key is configured.

  To use: set ANTHROPIC_API_KEY environment variable before running. Without it,
  the `ai_finding` in results is simply `None` and all other layers still work.

  To change models: only modify `_ai_analysis()` and `AI_MODEL` constant below.
  Routes and other services are unaffected.

Design:
  - All analysis is read-only and stateless
  - Pure functions with no side effects during analysis
  - History recording is separate (see services/history_service.py)
  - Easy to test each layer independently or in combination
"""

from __future__ import annotations

import json
import logging
import os
import time
from typing import Optional

from app.engine.assessment import assess
from app.models.analysis_result import AIFinding, AnalysisResult, UrlFinding, new_id, now_iso
from app.services.phishing_analyzer import (
    RECOMMENDATIONS,
    analyze_behavior_patterns,
    analyze_message,
    recommendation_codes,
)
from app.services.url_intelligence import UrlAnalysisEngine, finding_from_inspection
from app.utils.scoring import risk_level

try:
    import anthropic
except ImportError:  # the "anthropic" package isn't installed
    anthropic = None


# Haiku is deliberately used here rather than Sonnet/Opus: this is a short,
# single-turn classification call that may run on every incoming message,
# not a multi-step reasoning task. Haiku 4.5 is Anthropic's fastest,
# cheapest current model (~$1 / $5 per million input/output tokens) and
# fits this kind of routing/classification work well. Swap AI_MODEL to
# "claude-sonnet-5" for deeper reasoning on ambiguous cases if the added
# cost and latency are worth it.
AI_MODEL = "claude-haiku-4-5-20251001"
URL_ENGINE = UrlAnalysisEngine()

AI_SYSTEM_PROMPT = """You are a cybersecurity analyst who screens messages for phishing \
and social-engineering risk. Read the message the way a trained analyst would: \
consider tone, context, plausibility, and what action it pushes the reader \
toward, not just keyword matches.

Respond with ONLY a single JSON object, no other text, in exactly this shape:
{"score": <integer 0-100, higher = more suspicious>, "confidence": "<low|medium|high>", "summary": "<1-2 sentence plain-English explanation>", "red_flags": ["<short flag>", "..."]}"""


def ai_is_configured() -> bool:
    """Check if AI analysis is available (package installed + API key set).

    Returns:
        True if both the anthropic package is installed and ANTHROPIC_API_KEY
        environment variable is set to a non-empty string. False otherwise.

    Note:
        Even if this returns False, all other analysis layers still work.
        The AI layer is entirely optional.
    """
    return anthropic is not None and bool(os.environ.get("ANTHROPIC_API_KEY"))


AI_BUDGET_EXHAUSTED = "AI analysis was skipped: the service's AI usage limit has been reached."
AI_BUDGET_UNAVAILABLE = "AI analysis was skipped: the AI usage limit could not be checked."
AI_UNAVAILABLE = "AI analysis is temporarily unavailable."

# Provider failures, by the SDK's exception class names (checked along the
# class hierarchy, most specific first). Everything else is "unexpected".
_AI_ERROR_CATEGORIES = (
    ("APITimeoutError", "timeout"),
    ("RateLimitError", "rate_limited"),
    ("APIConnectionError", "connection"),
    ("AuthenticationError", "auth"),
    ("PermissionDeniedError", "auth"),
    ("InternalServerError", "provider_error"),
    ("APIStatusError", "provider_error"),
)

# Receives (outcome, duration_seconds, input_tokens, output_tokens) for every
# attempted AI call; app/observability.py installs the metrics sink.
_ai_event_sink = None


def set_ai_event_sink(sink) -> None:
    global _ai_event_sink
    _ai_event_sink = sink


def ai_error_category(exc: BaseException) -> str:
    names = {cls.__name__ for cls in type(exc).__mro__}
    for name, category in _AI_ERROR_CATEGORIES:
        if name in names:
            return category
    return "unexpected"


def _logger() -> logging.Logger:
    from flask import current_app, has_app_context

    return current_app.logger if has_app_context() else logging.getLogger(__name__)


def _record_ai_call(outcome: str, started: float, response=None) -> None:
    duration = time.perf_counter() - started
    usage = getattr(response, "usage", None)
    input_tokens = getattr(usage, "input_tokens", 0) if usage is not None else 0
    output_tokens = getattr(usage, "output_tokens", 0) if usage is not None else 0
    input_tokens = input_tokens if isinstance(input_tokens, int) else 0
    output_tokens = output_tokens if isinstance(output_tokens, int) else 0
    log = _logger().info if outcome == "ok" else _logger().warning
    log("ai_call_completed" if outcome == "ok" else "ai_call_failed", extra={
        "reason": outcome,
        "duration_ms": round(duration * 1000, 1),
    })
    if _ai_event_sink is not None:
        _ai_event_sink(outcome, duration, input_tokens, output_tokens)


def _ai_analysis(message: str, request_timeout: float | None = None, *, allowed: bool = True,
                 max_input_chars: int | None = None, skip_reason: str | None = None) -> Optional[AIFinding]:
    """Perform optional semantic analysis via Claude Haiku 4.5 API.

    Returns None immediately if not configured (no package or API key).
    Otherwise, sends the message to Claude for human-like threat assessment.

    Args:
        message: The text to analyze.

    Returns:
        An AIFinding object with score, confidence, summary, and red_flags.
        Returns None if not configured (graceful degradation).
        Returns AIFinding with error field if API call fails.

    Model Selection:
        Uses Claude Haiku 4.5 deliberately (not Sonnet/Opus):
        - Optimized for single-turn classification tasks
        - Fast response time (50-100ms typical)
        - Cheap cost (~$1 per million input tokens)
        - Perfect for per-message screening

        For deeper reasoning on ambiguous cases, swap AI_MODEL to
        "claude-sonnet-5" (larger model, higher cost and latency).

    Prompt Design:
        The system prompt instructs Claude to:
        - Think like a trained cybersecurity analyst
        - Consider tone, context, and plausibility
        - Evaluate what action the message pushes toward
        - NOT rely only on keyword matches

    Response Format:
        Claude returns JSON with:
        {
            "score": <0-100>,
            "confidence": "<low|medium|high>",
            "summary": "<1-2 sentence explanation>",
            "red_flags": ["<short flag>", ...]
        }

    Error Handling:
        API failures (network, timeout, auth) are caught and returned as
        AIFinding with an error message. The rest of the analysis pipeline
        continues normally—only AI scoring is skipped.

    Note:
        - All conversation is discarded after scoring (no history)
        - Cost scales with message length; long emails cost more
        - Rate limits and quotas apply per Anthropic account
        - ``allowed=False`` (the service's AI budget is used up, see
          app.security.ai_budget_allows) skips the call; the result says so
        - Only the first ``max_input_chars`` characters are sent, which caps
          the cost of one call
    """
    if not ai_is_configured():
        return None
    if not allowed:
        error = AI_BUDGET_UNAVAILABLE if skip_reason == "unavailable" else AI_BUDGET_EXHAUSTED
        return AIFinding(score=0, level="LOW", confidence="low", summary="", error=error)
    if max_input_chars is not None:
        message = message[:max_input_chars]

    started = time.perf_counter()
    try:
        # max_retries=0: one reserved budget unit is exactly one billed call,
        # and the request can never outlast REQUEST_TIMEOUT through SDK
        # retries (the SDK default is 2 retries with backoff).
        client = anthropic.Anthropic(timeout=request_timeout, max_retries=0)
        response = client.messages.create(
            model=AI_MODEL,
            max_tokens=600,
            system=AI_SYSTEM_PROMPT,
            messages=[{
                "role": "user",
                "content": f"Analyze this message:\n\n---\n{message}\n---",
            }],
        )
    except Exception as exc:  # Preserve service continuity without exposing provider details.
        _record_ai_call(ai_error_category(exc), started)
        return AIFinding(score=0, level="LOW", confidence="low", summary="", error=AI_UNAVAILABLE)

    raw_text = "".join(
        block.text for block in (getattr(response, "content", None) or []) if getattr(block, "type", None) == "text"
    )
    finding = _parse_ai_response(raw_text)
    _record_ai_call("parse_error" if finding.error else "ok", started, response)
    return finding


def _parse_ai_response(raw_text: str) -> AIFinding:
    """Parse Claude's JSON response into an AIFinding object.

    Handles malformed or unexpected responses gracefully by extracting
    the JSON object from potentially surrounding text and validating fields.

    Args:
        raw_text: The raw response text from Claude's API.

    Returns:
        An AIFinding object with parsed values, or an AIFinding with
        error set if parsing fails.

    Parsing Strategy:
        1. Finds the first '{' and last '}' in the response
        2. Extracts and parses the JSON between them
        3. Validates each field type
        4. Applies safe defaults for missing/invalid fields

    Validation:
        - score: Integer 0-100 (clamped)
        - confidence: String "low", "medium", or "high"
        - summary: String (up to 500 chars, default "")
        - red_flags: List of strings (max 8 flags, defaults to [])

    Error Handling:
        If JSON parsing fails or critical fields are malformed,
        returns AIFinding with error message instead of raising.
        This keeps the response pipeline clean.
    """
    try:
        start, end = raw_text.index("{"), raw_text.rindex("}") + 1
        parsed = json.loads(raw_text[start:end])
    except (ValueError, json.JSONDecodeError):
        return AIFinding(score=0, level="LOW", confidence="low", summary="", error="Could not parse the AI response.")


    # Validate score: accept integers only, excluding booleans.
    raw_score = parsed.get("score", 0)

    if type(raw_score) is int:
        score = max(0, min(100, raw_score))
    else:
        score = 0

    # Validate confidence against supported values.
    confidence = parsed.get("confidence", "low")

    if confidence not in ("low", "medium", "high"):
        confidence = "low"

    # Validate and limit summary length.
    summary = parsed.get("summary", "")

    if not isinstance(summary, str):
        summary = ""

    summary = summary[:500]

    # Validate red flags.
    red_flags = parsed.get("red_flags", [])

    if not isinstance(red_flags, list):
        red_flags = []

    return AIFinding(
        score=score,
        level=risk_level(score),
        confidence=confidence,
        summary=summary,
        red_flags=[str(flag) for flag in red_flags][:8],
    )

def classify_message(message: str, request_timeout: float | None = None, *, ai_allowed: bool = True,
                     ai_max_input_chars: int | None = None, ai_skip_reason: str | None = None) -> AnalysisResult:
    """Run every analysis layer on a message and return one combined verdict.

    Orchestrates the complete phishing detection pipeline:
    1. Keyword analysis: Detects dangerous terms with weighted scores
    2. URL analysis: Extracts and scores any URLs found
    3. Pattern recognition: Categorizes social-engineering tactics
    4. Optional AI analysis: Semantic analysis via Claude (if configured)

    The overall score is the MAXIMUM of all layers: any single suspicious
    signal is enough to surface a warning, which is the correct default for
    security screening tools.

    Args:
        message: The text message to analyze for phishing/social engineering risk.

    Returns:
        An AnalysisResult object containing:
          - overall_score: 0-100, max of all layers
          - overall_level: LOW/MEDIUM/HIGH based on overall_score
          - keyword_score: Score from keyword detection (0-100+)
          - keyword_matches: Detected dangerous keywords
          - url_findings: List of UrlFinding objects for extracted URLs
          - pattern_score: Score from behavior pattern analysis
          - pattern_signals: Detected social-engineering patterns by category
          - pattern_explanation: Human-readable summary of patterns
          - ai_finding: AIFinding from Claude API, or None if not configured
          - recommendations: Actionable guidance for the user

    Example:
        >>> result = classify_message("URGENT: Verify your password at verify.tk")
        >>> assert result.overall_level == "HIGH"
        >>> assert len(result.recommendations) > 0
        >>> assert result.url_findings  # Should extract verify.tk

    Scoring Logic:
        The overall score is: max(keyword_score, url_score, pattern_score, ai_score)

        This "worst-case" approach ensures:
        - A message with no keyword matches but a phishing URL is still flagged
        - A URL with no red flags but heavy urgency language is still flagged
        - Any single layer can trigger a verdict

    AI Integration:
        If ANTHROPIC_API_KEY environment variable is set and the anthropic
        package is installed, Claude Haiku 4.5 provides semantic analysis.
        Without configuration, ai_finding is None and other layers still work.
        AI errors are caught and included in ai_finding.error, not raised.

    Note:
        - All analysis is stateless and has no side effects
        - History recording happens separately (see history_service)
        - URLs are extracted before scoring to enable targeted analysis
    """
    keyword_score, keyword_matches = analyze_message(message)

    intelligence = assess(message)
    url_findings = [finding_from_inspection(inspection) for inspection in intelligence.inspections]

    pattern_analysis = analyze_behavior_patterns(message)
    pattern_score = int(pattern_analysis["score"])

    ai_finding = _ai_analysis(message, request_timeout=request_timeout, allowed=ai_allowed,
                              max_input_chars=ai_max_input_chars, skip_reason=ai_skip_reason)
    ai_score = ai_finding.score if (ai_finding is not None and not ai_finding.error) else 0

    overall_score = min(100, max(intelligence.score, ai_score))

    codes = recommendation_codes(
        keyword_matches,
        [finding.to_dict() for finding in url_findings],
        pattern_analysis,
    )

    return AnalysisResult(
        id=new_id(),
        created_at=now_iso(),
        message=message,
        overall_score=overall_score,
        overall_level=risk_level(overall_score),
        keyword_score=keyword_score,
        keyword_matches=keyword_matches,
        url_findings=url_findings,
        pattern_score=pattern_score,
        pattern_signals=pattern_analysis["signals"],
        pattern_explanation=str(pattern_analysis["explanation"]),
        ai_finding=ai_finding,
        recommendations=[RECOMMENDATIONS[code] for code in codes],
        language=str(pattern_analysis["language"]),
        pattern_categories=list(pattern_analysis["categories"]),  # type: ignore[call-overload]
        recommendation_codes=codes,
        intelligence=intelligence.to_dict(),
    )
