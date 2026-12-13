"""Small, local brand-domain reference used by deterministic URL rules.

This is not reputation intelligence and does not claim that an unlisted
domain is safe. The deliberately limited map is isolated here so it can be
reviewed, extended, or replaced without changing the analysis pipeline.
"""

from __future__ import annotations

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
    # Saudi Arabia and the Gulf: brands commonly impersonated in local
    # delivery, banking and government-service scams.
    "absher": ("absher.sa",),
    "aramex": ("aramex.com",),
    "smsa": ("smsaexpress.com",),
    "stc": ("stc.com.sa",),
    "alrajhibank": ("alrajhibank.com.sa",),
    "emiratesnbd": ("emiratesnbd.com",),
}

# Second-level public suffixes under which the registrable domain has three
# labels. A small, reviewed subset, not the Public Suffix List.
MULTI_PART_SUFFIXES = frozenset((
    "com.sa", "net.sa", "org.sa", "gov.sa", "edu.sa", "med.sa",
    "co.ae", "gov.ae", "com.kw", "gov.kw", "com.qa", "gov.qa", "com.bh", "gov.bh", "com.om", "gov.om",
    "com.eg", "gov.eg", "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au",
))


def is_official_brand_domain(hostname: str, official_domains: tuple[str, ...]) -> bool:
    """Return whether ``hostname`` is an official domain or its subdomain."""
    return any(hostname == domain or hostname.endswith(f".{domain}") for domain in official_domains)


def registrable_domain(hostname: str) -> str:
    """Return a best-effort registrable domain without a public-suffix DB.

    The last two labels, or three under a known second-level suffix
    ("stc.com.sa", not "com.sa").
    """
    labels = hostname.split(".")
    if len(labels) < 2:
        return hostname
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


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
    """Return a referenced brand token outside an official domain.

    Matching complete labels and hyphen-separated tokens avoids treating
    unrelated names such as ``notpaypal.example`` as impersonation.
    """
    for brand, official_domains in BRAND_DOMAINS.items():
        if is_official_brand_domain(hostname, official_domains):
            continue
        labels = hostname.split(".")
        brand_tokens = {
            token
            for label in labels
            for token in label.split("-")
            if token
        }
        if brand in brand_tokens:
            return brand
    return None
