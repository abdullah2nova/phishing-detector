"""URL extraction and phishing-signal scoring.

This module provides:
  - URL extraction from messages (both scheme-based and bare domains)
  - Phishing risk scoring based on explainable signals
  - Brand impersonation and typosquatting detection
  - Suspicious encoding (punycode) detection

All functions are pure (no side effects, no network calls, no Flask/framework 
dependencies), making them easily testable and reusable in other contexts.

Signals analyzed:
  - IP addresses used as hostnames (high suspicion)
  - Unusually long URLs (may hide true destination)
  - Excessive hyphens in domain names (typosquatting indicator)
  - Suspicious keywords in URLs (login, verify, account, etc.)
  - Punycode/internationalized domains (homograph attacks)
  - Brand names in non-official domains (impersonation)
  - Edit distance from official brand domains (typosquatting)

Score is 0-100, mapped to risk levels: LOW (<20), MEDIUM (20-49), HIGH (50+).

Limitations:
  - Bare domain detection only recognizes a fixed TLD list, not the full public
    suffix list (use `tldextract` library for production)
  - Two-label domain extraction doesn't handle multi-part suffixes like .co.uk
  - English-language focused for keyword signals
"""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

from app.utils.scoring import risk_level

URL_PATTERN = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>()]+")

# Catches bare domains with no scheme/www prefix (e.g. "paypal-verify.tk"),
# which is common in real phishing text and would otherwise be missed
# entirely. Limitation: this only recognizes the TLDs listed below, not the
# full public suffix list (so e.g. "site.co.uk" won't match as a bare
# domain, though it's still caught fine if it appears with http(s):// or
# www.).
BARE_DOMAIN_PATTERN = re.compile(
    r"(?i)\b[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"
    r"\.(?:com|net|org|info|biz|gov|edu|xyz|top|club|shop|online|site|live"
    r"|link|click|tk|ml|ga|cf|gq|co|io|app|me)\b(?:/[^\s<>()]*)?"
)

URL_SUSPICIOUS_WORDS = (
    "login",
    "verify",
    "secure",
    "update",
    "account",
    "password",
    "bank",
)

BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    "amazon": ("amazon.com", "amazon.co.uk", "amazon.de"),
    "apple": ("apple.com", "icloud.com"),
    "facebook": ("facebook.com", "meta.com"),
    "google": ("google.com", "googleusercontent.com"),
    "microsoft": ("microsoft.com", "microsoftonline.com", "live.com", "office.com"),
    "netflix": ("netflix.com",),
    "paypal": ("paypal.com", "paypalobjects.com"),
    "chase": ("chase.com",),
    "wellsfargo": ("wellsfargo.com",),
    "irs": ("irs.gov",),
    "usps": ("usps.com",),
    "fedex": ("fedex.com",),
    "ups": ("ups.com",),
    "dhl": ("dhl.com",),
    "linkedin": ("linkedin.com",),
    "instagram": ("instagram.com",),
}


def extract_urls(message: str) -> list[str]:
    """Extract unique URLs from a message, including bare domains.

    Combines two detection patterns:
    1. Standard URLs with scheme (http/https) or www prefix
    2. Bare domains (recognized TLDs with no scheme)

    Prevents double-counting when both patterns match the same URL.

    Args:
        message: The text to search for URLs.

    Returns:
        A list of unique URL strings found. Order matches document order.
        Exact duplicates are deduplicated. URLs with trailing punctuation
        (.,!?;:)]}'") are cleaned up before returning.

    Example:
        >>> urls = extract_urls("Visit https://example.com or example.org")
        >>> assert "https://example.com" in urls
        >>> assert len(urls) == 2

    Detected TLDs for bare domains:
        .com, .net, .org, .info, .biz, .gov, .edu, .xyz, .top, .club,
        .shop, .online, .site, .live, .link, .click, .tk, .ml, .ga,
        .cf, .gq, .co, .io, .app, .me (and their respective /path variants)

    Limitations:
        - Does not recognize all public suffixes (e.g., .co.uk)
        - Bare-domain matching only works with recognized TLDs
        - May include false positives for domain-like text
    """
    urls: list[str] = []
    matched_spans: list[tuple[int, int]] = []

    def _add(match: re.Match[str]) -> None:
        cleaned_url = match.group(0).rstrip(".,!?;:)]}'\"")
        if cleaned_url and cleaned_url not in urls:
            urls.append(cleaned_url)
        matched_spans.append(match.span())

    for match in URL_PATTERN.finditer(message):
        _add(match)

    for match in BARE_DOMAIN_PATTERN.finditer(message):
        start, end = match.span()
        if any(s <= start and end <= e for s, e in matched_spans):
            continue
        _add(match)

    return urls


def _normalized_hostname(url: str) -> str:
    parsed = urlparse(url if "://" in url else f"http://{url}")
    return (parsed.hostname or "").casefold().strip(".")


def _is_official_brand_domain(hostname: str, official_domains: tuple[str, ...]) -> bool:
    return any(hostname == domain or hostname.endswith(f".{domain}") for domain in official_domains)


def _levenshtein_distance(a: str, b: str) -> int:
    """Iterative edit distance (insert/delete/substitute), O(len(a) * len(b))."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    previous_row = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        current_row = [i]
        for j, char_b in enumerate(b, start=1):
            insert_cost = previous_row[j] + 1
            delete_cost = current_row[j - 1] + 1
            substitute_cost = previous_row[j - 1] + (char_a != char_b)
            current_row.append(min(insert_cost, delete_cost, substitute_cost))
        previous_row = current_row
    return previous_row[-1]


def _registrable_domain(hostname: str) -> str:
    """Best-effort last-two-labels domain (e.g. 'amazon.com' from 'www.amazon.com').

    This is a simplification: it doesn't know about multi-part public
    suffixes like '.co.uk', so 'shop.amazon.co.uk' would reduce to 'co.uk'
    rather than 'amazon.co.uk'. A production system should use a
    public-suffix-list library (e.g. `tldextract`) instead; this keeps the
    module dependency-free.
    """
    labels = hostname.split(".")
    if len(labels) < 2:
        return hostname
    return ".".join(labels[-2:])


def detect_typosquatting(hostname: str) -> tuple[str, int] | None:
    """Return (brand, edit_distance) if hostname is a near-miss of a known brand domain.

    Uses Levenshtein (edit) distance to detect domains that are very similar to
    legitimate brand domains, which is a common typosquatting tactic. Also checks
    that length difference is small to reduce false positives.

    Args:
        hostname: A hostname to check (should be pre-normalized).

    Returns:
        A tuple (brand, distance) if a match is found, where:
          - brand: The brand name (lowercase, e.g., "amazon")
          - distance: Edit distance from legitimate domain (1 or 2)
        Returns None if no match or if hostname is already an official domain.

    Thresholds:
        - Maximum edit distance: 2 character changes
        - Maximum length difference: 2 characters
        - These are tuned to catch common typos (ama[z->z]on) while avoiding
          random domain matches (e.g., "website" vs "websote")

    Example:
        >>> result = detect_typosquatting("arnazon.com")
        >>> assert result is not None
        >>> assert result[0] == "amazon"
        >>> assert result[1] <= 2
        
        >>> result = detect_typosquatting("amazon.com")
        >>> assert result is None  # Official domain, not a typosquat

    Brands Checked:
        Amazon, Apple, Facebook, Google, Microsoft, Netflix, PayPal, Chase,
        Wells Fargo, IRS, USPS, FedEx, UPS, DHL, LinkedIn, Instagram

    Note:
        - Only checks the registrable domain (last two labels)
        - Does not handle multi-part TLDs like .co.uk correctly (limitation)
        - Case-insensitive matching
    """
    registrable = _registrable_domain(hostname)
    for brand, official_domains in BRAND_DOMAINS.items():
        for official_domain in official_domains:
            if registrable == official_domain:
                return None
            distance = _levenshtein_distance(registrable, official_domain)
            if distance <= 2 and abs(len(registrable) - len(official_domain)) <= 2:
                return brand, distance
    return None


def has_suspicious_encoding(hostname: str) -> bool:
    """Detect punycode-encoded labels, often abused for homograph attacks
    that visually imitate a trusted domain using look-alike characters."""
    return any(label.startswith("xn--") for label in hostname.split("."))


def analyze_url(url: str) -> dict[str, object]:
    """Score a single URL based on explainable phishing signals.

    Examines a URL for multiple red flags commonly seen in phishing attacks
    and returns a score (0-100) with detailed reasoning for each flag.

    Args:
        url: The URL to analyze (with or without scheme).

    Returns:
        A dictionary with keys:
          - "url": The input URL (normalized)
          - "hostname": Extracted and normalized hostname
          - "score": Risk score 0-100
          - "level": Risk level (LOW/MEDIUM/HIGH)
          - "reasons": List of human-readable explanations for the score

    Signals Detected:
        1. IP Address Hostname (+30): Uses IP instead of domain
           - Example: http://192.168.1.1/login
        
        2. Suspicious URL Length (+15): Very long URLs can hide true destination
           - Threshold: >100 characters
        
        3. Excessive Hyphens (+15): Heavy hyphenation is a typosquatting indicator
           - Threshold: 3+ hyphens in hostname
        
        4. Suspicious Keywords (+10-30): Terms like verify, login, secure, update
           - Found in URL path or domain
        
        5. Punycode Encoding (+25): Internationalized domains can enable homograph attacks
           - Detected by "xn--" prefix in domain labels
        
        6. Brand Impersonation (+35): Contains brand name but wrong official domain
           - Example: "paypal" in "paypal-secure.tk" (not paypal.com)
        
        7. Typosquatting (+35): Domain within 2 edits of official brand domain
           - Uses Levenshtein distance against known brands
           - Example: "arnazon.com" vs "amazon.com"

    Example:
        >>> result = analyze_url("http://192.168.1.1/amazon/login")
        >>> assert result["level"] == "MEDIUM" or result["level"] == "HIGH"
        >>> assert any("IP" in r for r in result["reasons"])
        >>> assert 0 <= result["score"] <= 100

    Note:
        - Score is capped at 100 even if multiple signals trigger
        - Reasons are always provided; empty reasons = no signals detected
        - Hostname is normalized to lowercase and trailing dots removed
        - Scheme defaults to "http://" if not provided
    """
    hostname = _normalized_hostname(url)
    lowered_url = url.casefold()
    score = 0
    reasons: list[str] = []

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        score += 30
        reasons.append("Uses an IP address instead of a recognizable domain name.")

    if len(url) > 100:
        score += 15
        reasons.append("Is unusually long, which can hide the true destination.")

    hyphen_count = hostname.count("-")
    if hyphen_count >= 3:
        score += 15
        reasons.append(f"Contains many hyphens ({hyphen_count}) in the domain name.")

    if has_suspicious_encoding(hostname):
        score += 25
        reasons.append(
            "Uses internationalized (punycode) domain encoding, sometimes used "
            "to visually imitate a trusted domain."
        )

    suspicious_words = [
        word for word in URL_SUSPICIOUS_WORDS if re.search(rf"\b{re.escape(word)}\b", lowered_url)
    ]
    if suspicious_words:
        score += min(30, len(suspicious_words) * 10)
        reasons.append("Contains suspicious terms: " + ", ".join(suspicious_words) + ".")

    brand_flagged = False
    for brand, official_domains in BRAND_DOMAINS.items():
        if brand in hostname and not _is_official_brand_domain(hostname, official_domains):
            score += 35
            reasons.append(f"May imitate the {brand.title()} brand without using its official domain.")
            brand_flagged = True
            break

    if not brand_flagged:
        typosquat = detect_typosquatting(hostname)
        if typosquat:
            brand, distance = typosquat
            score += 35
            reasons.append(
                f"Domain is only {distance} character edit(s) away from "
                f"{brand.title()}'s official domain \u2014 possible typosquatting."
            )

    return {
        "url": url,
        "hostname": hostname or "unknown host",
        "score": min(score, 100),
        "level": risk_level(min(score, 100)),
        "reasons": reasons,
    }
