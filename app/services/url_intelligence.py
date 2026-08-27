"""Deterministic, offline URL feature extraction and phishing risk analysis.

The engine intentionally makes no DNS, HTTP, certificate, or reputation
requests. Its output is therefore a local, explainable risk assessment—not a
claim that a URL is safe or malicious in the real world.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from app.models.analysis_result import ThreatSignal, UrlFinding
from app.services.brand_intelligence import detect_brand_impersonation, detect_typosquatting
from app.utils.scoring import risk_level

ANALYSIS_VERSION = "url-rules-v2"

# Centralized local-rule weights. They represent deterministic evidence
# strength, not probabilities or external reputation scores.
RISK_WEIGHTS = {
    "direct_ip": 30,
    "long_url": 15,
    "many_hyphens": 15,
    "suspicious_terms_per_match": 10,
    "punycode": 25,
    "brand_impersonation": 35,
    "typosquatting": 35,
    "embedded_credentials": 20,
    "numeric_host": 20,
    "encoded_separators": 15,
    "excessive_percent_encoding": 10,
    "deep_subdomains": 10,
    "shortened_url": 10,
    "unusual_port": 10,
    "excessive_special_characters": 10,
    "unicode_confusable": 15,
}

SUSPICIOUS_URL_TERMS = (
    "login",
    "verify",
    "secure",
    "update",
    "account",
    "password",
    "bank",
    "payment",
    "invoice",
    "banking",
    "wallet",
    "authentication",
    "confirmation",
)

# These hostnames are only a local indication that the destination may be
# hidden. No redirect expansion is attempted.
URL_SHORTENER_DOMAINS = frozenset({
    "bit.ly",
    "buff.ly",
    "is.gd",
    "ow.ly",
    "rebrand.ly",
    "t.co",
    "tinyurl.com",
})

PERCENT_ESCAPE = re.compile(r"%[0-9a-fA-F]{2}")
ENCODED_SEPARATOR = re.compile(r"%(?:2f|2F|3a|3A|40|5c|5C)")

# Narrow, explicit set of common cross-script lookalikes. It does not claim
# equivalent domains; it records that visually confusable characters appear.
ASCII_CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "Α": "A", "Β": "B", "Ε": "E",
    "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P",
    "Τ": "T", "Υ": "Y", "Χ": "X", "ο": "o", "ρ": "p", "ν": "v", "χ": "x",
}


@dataclass(frozen=True)
class NormalizedUrl:
    """Evidence-preserving canonical URL components used only by local rules."""

    original_url: str
    normalized_url: str
    scheme: str
    hostname: str
    ascii_hostname: str
    port: int | None
    path: str
    query: str
    fragment: str
    has_embedded_credentials: bool
    has_unicode_hostname: bool
    explicit_punycode: bool


@dataclass(frozen=True)
class UrlFeatures:
    """Safe, deterministic structural facts extracted from a normalized URL."""

    total_length: int
    hostname_length: int
    path_length: int
    query_length: int
    fragment_length: int
    subdomain_depth: int
    path_segments: int
    query_parameters: int
    special_characters: int
    separator_count: int
    digit_count: int
    hyphen_count: int
    dot_count: int
    percent_encoded_sequences: int
    encoded_separators: int
    tld: str | None
    ip_address_type: str | None
    is_shortened_url: bool
    suspicious_terms: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        return {
            "total_length": self.total_length,
            "hostname_length": self.hostname_length,
            "path_length": self.path_length,
            "query_length": self.query_length,
            "fragment_length": self.fragment_length,
            "subdomain_depth": self.subdomain_depth,
            "path_segments": self.path_segments,
            "query_parameters": self.query_parameters,
            "special_characters": self.special_characters,
            "separator_count": self.separator_count,
            "digit_count": self.digit_count,
            "hyphen_count": self.hyphen_count,
            "dot_count": self.dot_count,
            "percent_encoded_sequences": self.percent_encoded_sequences,
            "encoded_separators": self.encoded_separators,
            "tld": self.tld,
            "ip_address_type": self.ip_address_type,
            "is_shortened_url": self.is_shortened_url,
            "suspicious_terms": list(self.suspicious_terms),
        }


def normalize_url(url: str) -> NormalizedUrl:
    """Normalize parsing components while retaining the original URL verbatim."""
    original_url = url
    candidate = url.strip()
    if "://" not in candidate and not candidate.startswith("//"):
        candidate = f"http://{candidate}"

    try:
        parsed = urlsplit(candidate)
        raw_hostname = parsed.hostname or ""
        hostname = raw_hostname.casefold().rstrip(".")
        try:
            ascii_hostname = hostname.encode("idna").decode("ascii")
        except UnicodeError:
            ascii_hostname = hostname
        try:
            port = parsed.port
        except ValueError:
            port = None
    except ValueError:
        parsed = urlsplit("")
        raw_hostname = ""
        hostname = ""
        ascii_hostname = ""
        port = None

    scheme = parsed.scheme.casefold()
    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    rendered_host = ascii_hostname
    if ":" in rendered_host and not rendered_host.startswith("["):
        rendered_host = f"[{rendered_host}]"
    netloc = rendered_host
    if port is not None and not default_port:
        netloc = f"{netloc}:{port}"

    normalized_path = _uppercase_percent_escapes(parsed.path)
    normalized_query = _uppercase_percent_escapes(parsed.query)
    normalized_fragment = _uppercase_percent_escapes(parsed.fragment)
    normalized_url = urlunsplit((scheme, netloc, normalized_path, normalized_query, normalized_fragment))
    if not normalized_url:
        normalized_url = candidate

    return NormalizedUrl(
        original_url=original_url,
        normalized_url=normalized_url,
        scheme=scheme,
        hostname=hostname,
        ascii_hostname=ascii_hostname,
        port=port,
        path=parsed.path,
        query=parsed.query,
        fragment=parsed.fragment,
        has_embedded_credentials=parsed.username is not None or parsed.password is not None,
        has_unicode_hostname=any(ord(character) > 127 for character in raw_hostname),
        explicit_punycode=any(label.startswith("xn--") for label in raw_hostname.casefold().split(".")),
    )


def extract_features(normalized: NormalizedUrl) -> UrlFeatures:
    """Extract bounded structural and lexical facts without network access."""
    hostname = normalized.hostname
    ip_address_type = _ip_address_type(hostname)
    labels = [label for label in hostname.split(".") if label]
    subdomain_depth = 0 if ip_address_type else max(0, len(labels) - 2)
    url_text = normalized.original_url.casefold()
    suspicious_terms = tuple(
        term for term in SUSPICIOUS_URL_TERMS
        if re.search(rf"\b{re.escape(term)}\b", url_text)
    )
    path_segments = len([segment for segment in normalized.path.split("/") if segment])
    query_parameters = 0 if not normalized.query else normalized.query.count("&") + 1
    special_characters = sum(character in "@!$*'(),;:%" for character in normalized.original_url)
    separator_count = sum(character in "-._~:/?#[\\]@" for character in normalized.original_url)
    hostname_for_shortener = normalized.ascii_hostname.casefold()
    is_shortened_url = hostname_for_shortener in URL_SHORTENER_DOMAINS

    return UrlFeatures(
        total_length=len(normalized.original_url),
        hostname_length=len(hostname),
        path_length=len(normalized.path),
        query_length=len(normalized.query),
        fragment_length=len(normalized.fragment),
        subdomain_depth=subdomain_depth,
        path_segments=path_segments,
        query_parameters=query_parameters,
        special_characters=special_characters,
        separator_count=separator_count,
        digit_count=sum(character.isdigit() for character in normalized.original_url),
        hyphen_count=hostname.count("-"),
        dot_count=hostname.count("."),
        percent_encoded_sequences=len(PERCENT_ESCAPE.findall(normalized.original_url)),
        encoded_separators=len(ENCODED_SEPARATOR.findall(normalized.original_url)),
        tld=None if ip_address_type or not labels else labels[-1],
        ip_address_type=ip_address_type,
        is_shortened_url=is_shortened_url,
        suspicious_terms=suspicious_terms,
    )


class UrlAnalysisEngine:
    """Analyze URLs through normalization, features, signals, scoring, and explanation."""

    def analyze(self, url: str) -> UrlFinding:
        normalized = normalize_url(url)
        features = extract_features(normalized)
        signals, reasons = self._detect_signals(normalized, features)
        score = _score_signals(signals)
        classification = _classify(score, signals)
        confidence = _estimate_confidence(signals, score)
        return UrlFinding(
            url=url,
            hostname=normalized.hostname or "unknown host",
            score=score,
            level=risk_level(score),
            reasons=reasons,
            normalized_url=normalized.normalized_url,
            classification=classification,
            confidence=confidence,
            signals=signals,
            features=features.to_dict(),
            explanation=_build_explanation(classification, signals),
            recommendation=_build_recommendation(classification),
            analysis_version=ANALYSIS_VERSION,
        )

    def _detect_signals(
        self,
        normalized: NormalizedUrl,
        features: UrlFeatures,
    ) -> tuple[list[ThreatSignal], list[str]]:
        signals: list[ThreatSignal] = []
        reasons: list[str] = []

        def add(signal: ThreatSignal, legacy_reason: str | None = None) -> None:
            signals.append(signal)
            if legacy_reason:
                reasons.append(legacy_reason)

        add(_signal(
            "transport_scheme", "INFO", 0, "high", "Transport scheme observed",
            "HTTPS protects transport but does not establish that a destination is trustworthy."
            if normalized.scheme == "https" else "The URL does not use HTTPS.",
            normalized.scheme or "no scheme",
        ))

        if features.ip_address_type:
            add(_signal(
                "direct_ip", "MEDIUM", RISK_WEIGHTS["direct_ip"], "high", "Direct IP-address host",
                "Direct IP URLs can conceal the organization that controls the destination.",
                features.ip_address_type,
            ), "Uses an IP address instead of a recognizable domain name.")

        if features.total_length > 100:
            add(_signal(
                "long_url", "LOW", RISK_WEIGHTS["long_url"], "high", "Unusually long URL",
                "Long URLs can make the effective destination harder to inspect.",
                f"{features.total_length} characters",
            ), "Is unusually long, which can hide the true destination.")

        if features.hyphen_count >= 3:
            add(_signal(
                "many_hyphens", "LOW", RISK_WEIGHTS["many_hyphens"], "high", "Hyphen-heavy hostname",
                "Heavy hyphenation is sometimes used to imitate or obscure brand domains.",
                f"{features.hyphen_count} hyphens in hostname",
            ), f"Contains many hyphens ({features.hyphen_count}) in the domain name.")

        if features.suspicious_terms:
            term_weight = min(30, len(features.suspicious_terms) * RISK_WEIGHTS["suspicious_terms_per_match"])
            add(_signal(
                "credential_or_payment_terms", "LOW", term_weight, "high", "Credential or payment terms in URL",
                "These terms can occur in phishing URLs but are not conclusive by themselves.",
                ", ".join(features.suspicious_terms),
            ), "Contains suspicious terms: " + ", ".join(features.suspicious_terms) + ".")

        if normalized.explicit_punycode:
            add(_signal(
                "punycode_hostname", "MEDIUM", RISK_WEIGHTS["punycode"], "high", "Punycode hostname",
                "Punycode can represent internationalized domains and is sometimes abused for visual imitation.",
                normalized.ascii_hostname,
            ), "Uses internationalized (punycode) domain encoding, sometimes used to visually imitate a trusted domain.")

        if normalized.has_unicode_hostname:
            add(_signal(
                "unicode_hostname", "INFO", 0, "high", "Unicode hostname present",
                "The hostname contains non-ASCII characters; this is not malicious on its own.",
                normalized.hostname,
            ))
            confusables = _confusable_characters(normalized.hostname)
            if confusables:
                add(_signal(
                    "unicode_confusable", "LOW", RISK_WEIGHTS["unicode_confusable"], "medium",
                    "Potentially confusable Unicode characters",
                    "The hostname includes Unicode characters that may visually resemble ASCII letters.",
                    ", ".join(confusables),
                ))

        if normalized.has_embedded_credentials:
            add(_signal(
                "embedded_credentials", "MEDIUM", RISK_WEIGHTS["embedded_credentials"], "high",
                "Embedded URL credentials", "Credentials before a hostname can obscure the actual destination.",
                "credentials before hostname",
            ))

        if _looks_like_numeric_host(normalized.hostname) and not features.ip_address_type:
            add(_signal(
                "numeric_host", "MEDIUM", RISK_WEIGHTS["numeric_host"], "medium", "Numeric hostname representation",
                "An unusual numeric hostname can make the actual destination harder to recognize.",
                normalized.hostname,
            ))

        if features.encoded_separators >= 2:
            add(_signal(
                "encoded_separators", "MEDIUM", RISK_WEIGHTS["encoded_separators"], "high", "Encoded URL separators",
                "Repeated encoded separators can obscure URL boundaries during manual inspection.",
                f"{features.encoded_separators} encoded separators",
            ))
        elif features.percent_encoded_sequences >= 5:
            add(_signal(
                "excessive_percent_encoding", "LOW", RISK_WEIGHTS["excessive_percent_encoding"], "high",
                "Excessive percent encoding", "Heavy encoding can obscure otherwise visible URL content.",
                f"{features.percent_encoded_sequences} percent-encoded sequences",
            ))

        if features.subdomain_depth >= 4:
            add(_signal(
                "deep_subdomains", "LOW", RISK_WEIGHTS["deep_subdomains"], "high", "Deep subdomain chain",
                "Deep subdomains can make the registrable destination less obvious.",
                f"{features.subdomain_depth} subdomain labels",
            ))

        if features.is_shortened_url:
            add(_signal(
                "shortened_url", "LOW", RISK_WEIGHTS["shortened_url"], "high", "URL shortener",
                "The final destination is hidden behind a URL shortener; no redirect was followed.",
                normalized.hostname,
            ))

        if normalized.port is not None and normalized.port not in {80, 443}:
            add(_signal(
                "unusual_port", "LOW", RISK_WEIGHTS["unusual_port"], "high", "Unusual network port",
                "A nonstandard port can make a destination less recognizable.",
                str(normalized.port),
            ))

        if features.special_characters >= 20:
            add(_signal(
                "excessive_special_characters", "LOW", RISK_WEIGHTS["excessive_special_characters"], "high",
                "Many special characters", "An unusually complex URL can be harder to review safely.",
                f"{features.special_characters} special characters",
            ))

        brand = detect_brand_impersonation(normalized.ascii_hostname)
        if brand:
            add(_signal(
                "brand_impersonation", "HIGH", RISK_WEIGHTS["brand_impersonation"], "high", "Possible brand impersonation",
                "A known brand name appears in a hostname outside its configured official domains.",
                f"{brand} in {normalized.hostname}",
            ), f"May imitate the {brand.title()} brand without using its official domain.")
        else:
            typosquat = detect_typosquatting(normalized.ascii_hostname)
            if typosquat:
                brand, distance = typosquat
                add(_signal(
                    "typosquatting", "HIGH", RISK_WEIGHTS["typosquatting"], "high", "Possible typosquatting",
                    "The registrable hostname is a close edit-distance match to a configured official domain.",
                    f"{distance} edit(s) from {brand} official domain",
                ), (
                    f"Domain is only {distance} character edit(s) away from "
                    f"{brand.title()}'s official domain — possible typosquatting."
                ))

        return signals, reasons


def _uppercase_percent_escapes(value: str) -> str:
    return PERCENT_ESCAPE.sub(lambda match: match.group(0).upper(), value)


def _ip_address_type(hostname: str) -> str | None:
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        return None
    if address.is_loopback:
        return "loopback IP address"
    if address.is_link_local:
        return "link-local IP address"
    if address.is_private:
        return "private or reserved IP address"
    if address.is_global:
        return "public IP address"
    return "special-purpose IP address"


def _looks_like_numeric_host(hostname: str) -> bool:
    labels = hostname.split(".")
    return bool(hostname) and (
        hostname.casefold().startswith("0x")
        or all(label.isdigit() for label in labels)
    )


def _confusable_characters(hostname: str) -> list[str]:
    return [
        f"U+{ord(character):04X} ({unicodedata.name(character, 'UNKNOWN')})"
        for character in hostname
        if character in ASCII_CONFUSABLES
    ]


def _signal(
    signal_type: str,
    severity: str,
    weight: int,
    confidence: str,
    title: str,
    description: str,
    evidence: str,
) -> ThreatSignal:
    return ThreatSignal(
        type=signal_type,
        severity=severity,
        weight=weight,
        confidence=confidence,
        title=title,
        description=description,
        evidence=evidence,
    )


def _score_signals(signals: list[ThreatSignal]) -> int:
    """Normalize accumulated local-rule weights into the stable 0–100 range."""
    return max(0, min(100, sum(max(0, signal.weight) for signal in signals)))


def _classify(score: int, signals: list[ThreatSignal]) -> str:
    """Avoid a phishing verdict from a single weak structural signal."""
    weighted_signals = [signal for signal in signals if signal.weight > 0]
    high_evidence = any(signal.severity == "HIGH" for signal in weighted_signals)
    if not weighted_signals or score < 20:
        return "UNKNOWN"
    if score < 50:
        return "SUSPICIOUS"
    if high_evidence or len(weighted_signals) >= 2:
        return "PHISHING"
    return "SUSPICIOUS"


def _estimate_confidence(signals: list[ThreatSignal], score: int) -> str:
    """Estimate evidence support from independent deterministic signals, not score ratio."""
    weighted_signals = [signal for signal in signals if signal.weight > 0]
    high_signals = [signal for signal in weighted_signals if signal.severity == "HIGH"]
    if not weighted_signals:
        return "unknown"
    if len(high_signals) >= 2 or (score >= 70 and len(weighted_signals) >= 3):
        return "high"
    if high_signals or len(weighted_signals) >= 2:
        return "medium"
    return "low"


def _build_explanation(classification: str, signals: list[ThreatSignal]) -> str:
    weighted_signals = [signal for signal in signals if signal.weight > 0]
    if not weighted_signals:
        return (
            "No significant local phishing indicators were detected. This offline "
            "rule-based assessment cannot establish that a URL is safe."
        )
    reasons = ", ".join(signal.title.casefold() for signal in weighted_signals[:3])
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
