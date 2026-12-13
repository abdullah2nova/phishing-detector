"""Brand-domain helpers kept for existing callers.

The organisation data now lives in the engine's versioned dataset
(``app/engine/data/brands.json``, read through ``app.engine.brands``) and
registrable domains come from the Public Suffix List (``app.engine.psl``).
The functions below keep their earlier signatures and meaning; the URL
engine itself uses the richer checks in ``app.engine.urls``.

This is not reputation intelligence and does not claim that an unlisted
domain is safe.
"""

from __future__ import annotations

from app.engine.brands import catalog
from app.engine.psl import split_hostname

# Brand id -> its official domains (brands with at least one listed domain).
BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    brand.id: brand.official_domains for brand in catalog().brands if brand.official_domains
}


def is_official_brand_domain(hostname: str, official_domains: tuple[str, ...]) -> bool:
    """Return whether ``hostname`` is an official domain or its subdomain."""
    return any(hostname == domain or hostname.endswith(f".{domain}") for domain in official_domains)


def registrable_domain(hostname: str) -> str:
    """The registrable domain by the Public Suffix List ("stc.com.sa", not "com.sa").

    A host that is itself a public suffix (or an IP address) is returned unchanged.
    """
    return split_hostname(hostname).registrable_domain or hostname


def levenshtein_distance(left: str, right: str) -> int:
    """Compute edit distance iteratively, keeping memory proportional to input."""
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)

    previous_row = list(range(len(right) + 1))
    for row_index, left_character in enumerate(left, start=1):
        current_row = [row_index]
        for column_index, right_character in enumerate(right, start=1):
            current_row.append(min(
                previous_row[column_index] + 1,
                current_row[column_index - 1] + 1,
                previous_row[column_index - 1] + (left_character != right_character),
            ))
        previous_row = current_row
    return previous_row[-1]


def detect_typosquatting(hostname: str) -> tuple[str, int] | None:
    """Return a known brand and edit distance for a close domain lookalike."""
    registrable = registrable_domain(hostname)
    for brand, official_domains in BRAND_DOMAINS.items():
        for official_domain in official_domains:
            if registrable == official_domain:
                return None
            # Cheap length test first: the distance costs len(a) * len(b), and a
            # hostname thousands of characters long can never be within 2 edits.
            if abs(len(registrable) - len(official_domain)) > 2:
                continue
            distance = levenshtein_distance(registrable, official_domain)
            if distance <= 2:
                return brand, distance
    return None


def detect_brand_impersonation(hostname: str) -> str | None:
    """Return the brand whose name appears in ``hostname`` outside its official domains.

    Matching complete labels and hyphen-separated tokens avoids treating
    unrelated names such as ``notpaypal.example`` as impersonation.
    """
    tokens = {token for label in hostname.split(".") for token in label.split("-") if token}
    for brand in catalog().brands:
        if not brand.official_domains or brand.is_official(hostname):
            continue
        if tokens.intersection(brand.domain_tokens):
            return brand.id
    return None
