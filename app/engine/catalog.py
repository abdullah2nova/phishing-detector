"""The fixed English text of every evidence code: a title and an explanation.

Results carry the code, this text and the exact evidence; the interface
translates the fixed text (frontend/src/i18n/backendText.ts lists every
string, tests/test_frontend_translations.py checks the list is complete).
Dynamic parts (a domain, a brand, the matched words) are never put in this
text: they travel in the evidence field, shown as received.

Where an earlier engine version had a signal with the same meaning, its
title and description are kept, so stored history and translations stay valid.
"""

from __future__ import annotations

TEXT: dict[str, tuple[str, str]] = {
    # ---------------------------------------------------------------- URL layer
    "tls_not_proof": (
        "Transport scheme observed",
        "HTTPS protects transport but does not establish that a destination is trustworthy.",
    ),
    "no_tls": ("Transport scheme observed", "The URL does not use HTTPS."),
    "dangerous_scheme": (
        "Script or embedded-page link",
        "The link runs code or carries a page inside itself (javascript:, data:, vbscript: or file:) instead of pointing to a website.",
    ),
    "unusual_scheme": ("Unusual link type", "The link uses a scheme other than http or https."),
    "ip_host": (
        "Direct IP-address host",
        "Direct IP URLs can conceal the organization that controls the destination.",
    ),
    "internal_address_host": (
        "Link to a private or local network address",
        "The link points to a private, local or reserved address, which no genuine public service sends. The engine never connects to it.",
    ),
    "obfuscated_ip_host": (
        "Disguised IP address",
        "The host is an IP address written in decimal, hexadecimal, octal or shortened form, a trick that hides where the link goes.",
    ),
    "userinfo_deception": (
        "Misleading address before the @",
        "A browser ignores everything before the @ in a link. Here that part looks like a trusted address while the real destination comes after it.",
    ),
    "embedded_credentials": (
        "Embedded URL credentials",
        "Credentials before a hostname can obscure the actual destination.",
    ),
    "unusual_port": ("Unusual network port", "A nonstandard port can make a destination less recognizable."),
    "punycode_hostname": (
        "Punycode hostname",
        "Punycode can represent internationalized domains and is sometimes abused for visual imitation.",
    ),
    "unicode_hostname": (
        "Unicode hostname present",
        "The hostname contains non-ASCII characters; this is not malicious on its own.",
    ),
    "mixed_script_hostname": (
        "Mixed alphabets in the domain",
        "One label of the domain mixes letters from different alphabets, such as Latin and Cyrillic, which is how look-alike domains are built.",
    ),
    "unicode_confusable": (
        "Potentially confusable Unicode characters",
        "The hostname includes Unicode characters that may visually resemble ASCII letters.",
    ),
    "homograph_brand": (
        "Look-alike characters imitate a brand",
        "Read with its look-alike characters as Latin letters, the domain spells a listed organisation's name, but it is not one of that organisation's official domains.",
    ),
    "brand_in_subdomain": (
        "Brand placed in front of another domain",
        "A listed organisation's name or domain appears at the start of the address, but the domain that actually receives the visit is a different one.",
    ),
    "brand_in_domain": (
        "Possible brand impersonation",
        "A known brand name appears in a hostname outside its configured official domains.",
    ),
    "lookalike_domain": (
        "Possible typosquatting",
        "The registrable hostname is a close edit-distance match to a configured official domain.",
    ),
    "brand_other_suffix": (
        "Brand name under an unlisted domain ending",
        "The domain is a listed organisation's name under a different ending. Organisations do own such domains, but this one is not in the official list.",
    ),
    "brand_in_path": (
        "Brand name in the link path",
        "A listed organisation's name or domain appears in the path of a link to an unrelated domain.",
    ),
    "official_brand_domain": (
        "Official domain of a listed organisation",
        "The link goes to a domain listed as official for this organisation. That does not make every page or request on it genuine.",
    ),
    "government_domain": (
        "Government domain ending",
        "The domain is under an ending reserved for government bodies (such as gov.sa). That does not make every page or request on it genuine.",
    ),
    "shared_hosting": (
        "Site on a shared hosting platform",
        "The domain is a subdomain of a platform where anyone can publish a site, so the name says little about who runs it.",
    ),
    "url_shortener": (
        "URL shortener",
        "The final destination is hidden behind a URL shortener; no redirect was followed.",
    ),
    "sensitive_terms_in_url": (
        "Credential or payment terms in URL",
        "These terms can occur in phishing URLs but are not conclusive by themselves.",
    ),
    "executable_download": (
        "Link to an app or program file",
        "The link points to an installable file (such as .apk or .exe). Messages that push installs outside official app stores are a common way to spread malware.",
    ),
    "double_encoding": (
        "Double-encoded characters",
        "Characters in the link are percent-encoded twice, which hides its real structure from people and filters.",
    ),
    "encoded_hostname": (
        "Encoded characters in the domain",
        "The domain itself contains percent-encoded characters, which hides what it really says.",
    ),
    "encoded_separators": (
        "Encoded URL separators",
        "Repeated encoded separators can obscure URL boundaries during manual inspection.",
    ),
    "excessive_percent_encoding": (
        "Excessive percent encoding",
        "Heavy encoding can obscure otherwise visible URL content.",
    ),
    "embedded_redirect": (
        "Link that forwards to another address",
        "A parameter of the link holds a second, complete address, a common way to pass through a trusted site to an untrusted destination. The second address was inspected too.",
    ),
    "long_url": ("Unusually long URL", "Long URLs can make the effective destination harder to inspect."),
    "many_hyphens": (
        "Hyphen-heavy hostname",
        "Heavy hyphenation is sometimes used to imitate or obscure brand domains.",
    ),
    "deep_subdomains": (
        "Deep subdomain chain",
        "Deep subdomains can make the registrable destination less obvious.",
    ),
    "numeric_host": (
        "Numeric hostname representation",
        "An unusual numeric hostname can make the actual destination harder to recognize.",
    ),
    "excessive_special_characters": (
        "Many special characters",
        "An unusually complex URL can be harder to review safely.",
    ),
    "random_looking_domain": (
        "Random-looking domain name",
        "The domain name looks machine-generated (long, with few vowels or many digits). This is a weak, statistical hint only.",
    ),
    "backslash_in_url": (
        "Backslashes in the link",
        "Backslashes are read as slashes by some browsers but not by people, which can disguise where a link goes.",
    ),
}


def title(code: str) -> str:
    return TEXT[code][0]


def description(code: str) -> str:
    return TEXT[code][1]


def all_text() -> set[str]:
    return {text for pair in TEXT.values() for text in pair}
