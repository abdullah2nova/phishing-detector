"""Message-level phishing analysis: weighted keywords + behavior patterns.

This module provides layered analysis of message text to detect common
social-engineering and phishing tactics. It operates independently of URL
analysis (see `url_analyzer.py`) for clear separation of concerns.

Components:
  1. Keyword analysis: Detects high-risk terms (password, verify, urgent, etc.)
     with weighted scores based on severity
  2. Behavior pattern analysis: Groups keywords into five social-engineering
     categories (urgency, fear, credential requests, financial requests, SE tactics)
  3. Recommendations: Generates actionable guidance based on detected signals

Signals analyzed by category:
  - Urgency tactics: Creates false time pressure
  - Fear tactics: Invokes account consequences or threats
  - Credential requests: Asks for passwords, codes, identity info
  - Financial requests: References money, transfers, payment methods
  - Social engineering indicators: Directs reader toward harmful action

Score is 0-100 based on number of active categories (20 points per category).
Mapped to risk levels: LOW (<20), MEDIUM (20-49), HIGH (50+).

This is rule-based heuristic analysis, not machine learning. For genuine semantic
analysis, see `threat_classifier.py` which integrates an optional LLM layer.

Limitations:
  - Tuned for English-language messages
  - Cannot understand context or intent, only keyword presence
  - Vulnerable to intentional obfuscation or keywords appearing legitimately
"""

from __future__ import annotations

import re

from app.utils.scoring import risk_level

# ---------------------------------------------------------------------------
# Keyword scoring
# ---------------------------------------------------------------------------

DANGEROUS_WORDS: dict[str, int] = {
    "password": 20,
    "verify": 15,
    "urgent": 15,
    "bank": 20,
    "login": 15,
    "account": 10,
    "security": 10,
    "click": 10,
    "gift card": 20,
    "wire transfer": 20,
    "social security": 25,
    "one-time code": 20,
    "otp": 20,
}

KEYWORD_REASONS: dict[str, str] = {
    "urgent": "Creates urgency and pressure.",
    "password": "Requests sensitive credentials.",
    "bank": "References financial information.",
    "verify": "Requests account verification.",
    "login": "Requests account access.",
    "account": "References an account that may be targeted.",
    "security": "Uses security language to trigger concern or appear legitimate.",
    "click": "Encourages clicking a link or button.",
    "gift card": "Gift card purchases are a classic irreversible scam payment.",
    "wire transfer": "Wire transfers are hard to reverse and favored by scammers.",
    "social security": "Requests a high-value government ID number.",
    "one-time code": "Requests a code that can be used to bypass two-factor authentication.",
    "otp": "Requests a one-time passcode that can be used to bypass two-factor authentication.",
}

# ---------------------------------------------------------------------------
# Behavior-pattern categories.
# NOTE: this is rule-based keyword grouping, not a model. See
# services/threat_classifier.py for the genuinely AI-powered layer.
# ---------------------------------------------------------------------------

BEHAVIOR_PATTERN_TERMS: dict[str, tuple[str, ...]] = {
    "Urgency tactics": (
        "urgent",
        "immediately",
        "right now",
        "act now",
        "within 24 hours",
        "expires",
        "deadline",
        "final warning",
        "limited time",
    ),
    "Fear tactics": (
        "locked",
        "suspended",
        "compromised",
        "fraud",
        "stolen",
        "warning",
        "danger",
        "blocked",
        "unauthorized",
        "legal action",
    ),
    "Credential requests": (
        "password",
        "passcode",
        "one-time code",
        "otp",
        "login",
        "username",
        "credentials",
        "verify your identity",
    ),
    "Financial requests": (
        "bank",
        "payment",
        "invoice",
        "credit card",
        "debit card",
        "transfer",
        "wire",
        "gift card",
        "refund",
        "billing",
        "account number",
    ),
    "Social engineering indicators": (
        "click",
        "reply",
        "send",
        "confirm",
        "verify",
        "download",
        "attachment",
        "keep confidential",
        "do not tell",
        "secure link",
    ),
}


def analyze_message(message: str) -> tuple[int, list[str]]:
    """Return the weighted keyword score and warning words found.
    
    This function performs keyword-based threat detection by matching dangerous
    terms in the message against a pre-defined dictionary with severity weights.
    
    Args:
        message: The text to analyze for phishing keywords.
    
    Returns:
        A tuple of (total_score, matched_keywords) where:
          - total_score: Sum of severity weights for all matched keywords (0-100+)
          - matched_keywords: List of keywords found in the message
    
    Example:
        >>> score, keywords = analyze_message("Please verify your password")
        >>> assert "password" in keywords
        >>> assert "verify" in keywords
        >>> assert score >= 35  # password (20) + verify (15)
    
    Note:
        - Matches are case-insensitive and respect word boundaries
        - Keywords are only matched as whole words, not as substrings
        - Score is cumulative across all matched keywords
    """
    lowered_message = message.casefold()
    matches = [
        word
        for word in DANGEROUS_WORDS
        if re.search(rf"\b{re.escape(word)}\b", lowered_message)
    ]
    return sum(DANGEROUS_WORDS[word] for word in matches), matches


def _find_signal_terms(message: str, terms: tuple[str, ...]) -> list[str]:
    lowered_message = message.casefold()
    return [
        term
        for term in terms
        if re.search(rf"(?<!\w){re.escape(term.casefold())}(?!\w)", lowered_message)
    ]


def analyze_behavior_patterns(message: str) -> dict[str, object]:
    """Categorize message keywords into social-engineering behavior patterns.
    
    Groups detected keywords into five semantic categories that represent common
    social-engineering tactics. This provides better explainability than raw
    keyword lists by showing the attacker's strategy.
    
    Args:
        message: The text to analyze for behavioral patterns.
    
    Returns:
        A dictionary containing:
          - "score": 0-100, based on number of active patterns (20 per pattern)
          - "level": Risk level mapped from score (LOW/MEDIUM/HIGH)
          - "signals": Dict mapping category name to detected terms in that category
          - "explanation": Human-readable summary of detected tactics
    
    Categories Detected:
        - Urgency tactics: Forces quick decision-making ("act now", "expires", etc.)
        - Fear tactics: Invokes threats ("suspended", "fraud", "legal action", etc.)
        - Credential requests: Asks for auth info ("password", "one-time code", etc.)
        - Financial requests: References money ("wire", "gift card", "payment", etc.)
        - Social engineering: Directs reader to action ("click", "reply", "download", etc.)
    
    Example:
        >>> result = analyze_behavior_patterns("URGENT: verify your password now!")
        >>> assert result["level"] in ("LOW", "MEDIUM", "HIGH")
        >>> assert "Urgency tactics" in result["signals"]
        >>> assert "Credential requests" in result["signals"]
    
    Note:
        - Score is calculated as min(active_patterns * 20, 100)
        - At least one active pattern is required to show non-zero score
        - A message with no signals still returns explanation text
    """
    signals = {
        category: _find_signal_terms(message, terms)
        for category, terms in BEHAVIOR_PATTERN_TERMS.items()
    }
    active_signals = {category: terms for category, terms in signals.items() if terms}
    score = min(len(active_signals) * 20, 100)

    explanation_parts: list[str] = []
    if signals["Urgency tactics"]:
        explanation_parts.append("It pressures the reader to act quickly.")
    if signals["Fear tactics"]:
        explanation_parts.append("It uses fear or account consequences to influence behavior.")
    if signals["Credential requests"]:
        explanation_parts.append("It asks for information that could enable account takeover.")
    if signals["Financial requests"]:
        explanation_parts.append("It references money or financial accounts.")
    if signals["Social engineering indicators"]:
        explanation_parts.append("It directs the reader toward an action that benefits the sender.")

    explanation = " ".join(explanation_parts) if explanation_parts else (
        "No common phishing tone or social-engineering patterns were detected."
    )

    return {
        "score": score,
        "level": risk_level(score),
        "signals": active_signals,
        "explanation": explanation,
    }


def build_recommendations(
    keyword_matches: list[str],
    url_results: list[dict[str, object]],
    pattern_analysis: dict[str, object],
) -> list[str]:
    """Return practical next steps based on the analysis."""
    recommendations = [
        "Do not click suspicious links.",
        "Verify the sender independently using a trusted channel \u2014 not by replying to the message.",
        "Never share passwords, passcodes, or one-time codes.",
        "Contact the official organization directly through its known website or app.",
    ]

    if url_results and any(result["reasons"] for result in url_results):
        recommendations.append("Open the official website by typing its address yourself instead of using the message link.")
    if "Fear tactics" in pattern_analysis["signals"]:
        recommendations.append("Pause before reacting to threats of suspension, fraud, or account closure.")
    if "Financial requests" in pattern_analysis["signals"]:
        recommendations.append("Confirm any payment or transfer request by phone, using a number you already know is correct.")
    if not keyword_matches and not url_results:
        recommendations.append("Treat unexpected messages cautiously even when no checklist signal is found.")

    return recommendations
