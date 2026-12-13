"""Layer D: static, offline inspection of one URL.

Nothing here opens a connection: no DNS lookup, no HTTP request, no
certificate check, no redirect is followed and no remote content is
fetched or run. Every finding comes from the characters of the URL, the
Public Suffix List and the brand dataset, so the result is the same on
every run and on a machine without network access.

What the checks can and cannot say:
  * a destination outside an organisation's listed official domains is
    reported as "not an official domain", never as malicious by itself;
  * HTTPS is recorded as context only -- it protects the connection, not
    the honesty of the site;
  * an unfamiliar domain with no other finding scores nothing.

The result is an ``UrlInspection``: the parts of the address (scheme,
host, registrable domain, subdomains), how the destination relates to a
listed organisation, and ``Evidence`` items scored by ``evidence.py``.
"""

from __future__ import annotations

import ipaddress
import re
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache
from urllib.parse import unquote, urlsplit, urlunsplit

from app.engine.brands import Brand, catalog
from app.engine.evidence import Evidence, Scored, score_evidence
from app.engine.psl import DomainParts, split_hostname
from app.engine.text import LATIN_LOOKALIKES, script_of

# ---------------------------------------------------------------------------
# Rule table: one place for every check's category, severity and strength
# ---------------------------------------------------------------------------

# code -> (evidence category, severity, strength or None for the severity's default).
# Where the previous engine (url-rules-v3) had the same check, its weight is
# kept as the strength, so ordinary structural findings score as before.
RULES: dict[str, tuple[str, str, float | None]] = {
    "tls_not_proof": ("url_structure", "info", None),
    "no_tls": ("url_structure", "info", None),
    "dangerous_scheme": ("obfuscation", "high", None),
    "unusual_scheme": ("url_structure", "low", None),
    "ip_host": ("url_structure", "medium", 0.30),
    "internal_address_host": ("url_structure", "medium", None),
    "obfuscated_ip_host": ("obfuscation", "high", None),
    "userinfo_deception": ("obfuscation", "high", None),
    "embedded_credentials": ("obfuscation", "medium", 0.20),
    "unusual_port": ("url_structure", "low", 0.10),
    "punycode_hostname": ("obfuscation", "medium", 0.25),
    "unicode_hostname": ("url_structure", "info", None),
    "mixed_script_hostname": ("obfuscation", "high", None),
    "unicode_confusable": ("obfuscation", "low", 0.15),
    "homograph_brand": ("brand_impersonation", "critical", None),
    "brand_in_subdomain": ("brand_impersonation", "high", None),
    "brand_in_domain": ("brand_impersonation", "high", None),
    "lookalike_domain": ("brand_impersonation", "high", None),
    "brand_other_suffix": ("brand_impersonation", "medium", None),
    "brand_in_path": ("brand_impersonation", "low", None),
    "official_brand_domain": ("brand_impersonation", "medium", 0.60),
    "government_domain": ("consistency", "medium", 0.50),
    "shared_hosting": ("url_structure", "low", 0.10),
    "url_shortener": ("url_structure", "low", 0.10),
    "sensitive_terms_in_url": ("credential_harvesting", "low", None),
    "executable_download": ("url_structure", "high", None),
    "double_encoding": ("obfuscation", "medium", None),
    "encoded_hostname": ("obfuscation", "medium", None),
    "encoded_separators": ("obfuscation", "medium", 0.15),
    "excessive_percent_encoding": ("obfuscation", "low", 0.10),
    "embedded_redirect": ("url_structure", "medium", 0.25),
    "long_url": ("url_structure", "low", 0.15),
    "many_hyphens": ("url_structure", "low", 0.15),
    "deep_subdomains": ("url_structure", "low", 0.10),
    "numeric_host": ("obfuscation", "medium", 0.20),
    "excessive_special_characters": ("url_structure", "low", 0.10),
    "random_looking_domain": ("url_structure", "low", 0.10),
    "backslash_in_url": ("obfuscation", "medium", None),
}

# Checks describing the same underlying fact share a group, so it counts once.
GROUPS: dict[str, str] = {
    "ip_host": "host_address",
    "internal_address_host": "host_address",
    "obfuscated_ip_host": "host_address",
    "numeric_host": "host_address",
    "userinfo_deception": "userinfo",
    "embedded_credentials": "userinfo",
    "punycode_hostname": "idn",
    "mixed_script_hostname": "idn",
    "unicode_confusable": "idn",
    "double_encoding": "encoding",
    "encoded_hostname": "encoding",
    "encoded_separators": "encoding",
    "excessive_percent_encoding": "encoding",
    "tls_not_proof": "transport",
    "no_tls": "transport",
}
BRAND_CODES = frozenset((
    "homograph_brand", "brand_in_subdomain", "brand_in_domain", "lookalike_domain",
    "brand_other_suffix", "brand_in_path",
))
MITIGATING_CODES = frozenset(("official_brand_domain", "government_domain"))

SUSPICIOUS_URL_TERMS = (
    "login", "verify", "secure", "update", "account", "password", "bank", "payment",
    "invoice", "banking", "wallet", "authentication", "confirmation",
)

# Hostnames of public link shorteners: the destination is hidden, and is not expanded here.
URL_SHORTENER_DOMAINS = frozenset((
    "bit.ly", "buff.ly", "is.gd", "ow.ly", "rebrand.ly", "t.co", "tinyurl.com", "cutt.ly",
    "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id", "v.gd", "bit.do", "goo.gl", "qrco.de",
    "shorte.st", "adf.ly", "tiny.one", "rotf.lol",
))

# Files that install or run code when opened.
EXECUTABLE_EXTENSIONS = (
    ".apk", ".xapk", ".exe", ".scr", ".msi", ".bat", ".cmd", ".js", ".vbs", ".jar",
    ".iso", ".img", ".dmg", ".ps1", ".hta", ".lnk",
)
DANGEROUS_SCHEMES = frozenset(("javascript", "data", "vbscript", "file"))
INTERNAL_NAME_SUFFIXES = (".localhost", ".local", ".internal", ".lan", ".home.arpa", ".intranet", ".corp")

# Words added to a brand name to make a convincing domain ("paypal-secure",
# "absherupdate"): a brand name joined only with these reads as the brand.
AFFIX_WORDS = frozenset((
    "secure", "security", "login", "logon", "signin", "verify", "verification", "update", "updates",
    "account", "accounts", "support", "service", "services", "help", "helpdesk", "online", "pay",
    "payment", "payments", "bank", "banking", "auth", "confirm", "alert", "alerts", "notice", "portal",
    "web", "app", "my", "id", "official", "center", "centre", "info", "ksa", "sa", "uae", "ae", "gov",
    "track", "tracking", "delivery", "post", "express", "customer", "care", "billing", "refund",
    "refunds", "reward", "rewards", "gift", "gifts", "bonus", "team", "mail", "wallet", "sms", "otp",
    "en", "ar", "global", "access", "check", "link", "shop", "store", "card", "cards", "points",
    "reset", "recovery", "unlock", "claim", "fee", "fees", "parcel", "package", "shipping", "ship",
    "invoice", "renew", "subscription", "member", "members", "client", "user", "users", "now", "new",
    "pass", "code", "sign", "in", "online", "net", "group", "co",
))

# Digit and letter-pair substitutions used to imitate a brand name ("paypa1", "arnazon").
_SUBSTITUTIONS = (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("4", "a"),
                  ("5", "s"), ("7", "t"), ("8", "b"), ("9", "g"), ("!", "i"), ("$", "s"))

# Ordinary words one edit away from a brand name ("mobile" / mobily, "cloud" / icloud,
# "career" / careem): never reported as look-alikes on that distance alone.
NOT_LOOKALIKES = frozenset((
    "mobile", "mobiles", "cloud", "career", "careers", "apply", "ample", "phase", "chose",
    "paypay", "amazing", "googly", "absent", "nafta",
))

PERCENT_ESCAPE = re.compile(r"%[0-9a-fA-F]{2}")
ENCODED_SEPARATOR = re.compile(r"%(?:2f|2F|3a|3A|40|5c|5C)")
DOUBLE_ENCODED = re.compile(r"%25[0-9a-fA-F]{2}")
_SCHEME = re.compile(r"^\s*([a-zA-Z][a-zA-Z0-9+.\-]{0,31}):")
_DOMAIN_LIKE = re.compile(r"^[a-z0-9\-]{1,63}(?:\.[a-z0-9\-]{1,63})+$")
_NESTED_URL = re.compile(r"(?:https?:)?//[^\s\"'<>/?#&]{3,253}[^\s\"'<>&]{0,300}|www\.[^\s\"'<>/?#&]{3,253}[^\s\"'<>&]{0,300}", re.I)
_VOWELS = frozenset("aeiouy")
MAX_LABELS = 40
MAX_TOKENS = 60
MAX_EMBEDDED = 2
EVIDENCE_LIMIT = 300


# ---------------------------------------------------------------------------
# Normalization and structural features (kept from url-rules-v3)
# ---------------------------------------------------------------------------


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
    userinfo: str = ""
    raw_host: str = ""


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


def _scheme_of(candidate: str) -> str | None:
    match = _SCHEME.match(candidate)
    return match.group(1).casefold() if match else None


def normalize_url(url: str) -> NormalizedUrl:
    """Normalize parsing components while retaining the original URL verbatim."""
    original_url = url
    candidate = url.strip()
    if "://" not in candidate and not candidate.startswith("//") and _scheme_of(candidate) not in DANGEROUS_SCHEMES:
        candidate = f"http://{candidate}"

    userinfo = ""
    raw_host = ""
    try:
        parsed = urlsplit(candidate)
        raw_hostname = parsed.hostname or ""
        netloc = parsed.netloc
        if "@" in netloc:
            userinfo = netloc.rsplit("@", 1)[0]
        raw_host = netloc.rsplit("@", 1)[-1]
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
        userinfo=userinfo,
        raw_host=raw_host,
    )


def extract_features(normalized: NormalizedUrl, parts: DomainParts | None = None) -> UrlFeatures:
    """Extract bounded structural and lexical facts without network access."""
    hostname = normalized.hostname
    address = _host_address(hostname)
    ip_address_type = _ip_address_type(address) if address is not None else None
    labels = [label for label in hostname.split(".") if label]
    if parts is None:
        parts = split_hostname(normalized.ascii_hostname)
    subdomain_depth = 0 if ip_address_type else len(parts.subdomain_labels)
    url_text = normalized.original_url.casefold()
    suspicious_terms = tuple(
        term for term in SUSPICIOUS_URL_TERMS
        if re.search(rf"\b{re.escape(term)}\b", url_text)
    )
    path_segments = len([segment for segment in normalized.path.split("/") if segment])
    query_parameters = 0 if not normalized.query else normalized.query.count("&") + 1
    special_characters = sum(character in "@!$*'(),;:%" for character in normalized.original_url)
    separator_count = sum(character in "-._~:/?#[\\]@" for character in normalized.original_url)
    host = normalized.ascii_hostname.casefold()
    is_shortened_url = host in URL_SHORTENER_DOMAINS or (parts.registrable_domain or "") in URL_SHORTENER_DOMAINS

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


def _uppercase_percent_escapes(value: str) -> str:
    return PERCENT_ESCAPE.sub(lambda match: match.group(0).upper(), value)


# ---------------------------------------------------------------------------
# Host addresses
# ---------------------------------------------------------------------------


def parse_legacy_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Read an IPv4 address the way ``inet_aton`` (and browsers) do.

    Accepts the forms people do not recognise as addresses: one decimal
    number (3232235777), hexadecimal (0xc0a80001), octal parts (0300.0250.0.1)
    and fewer than four parts (127.1). Returns None for anything else.
    """
    parts = host.split(".")
    if parts and parts[-1] == "":
        parts = parts[:-1]
    if not 1 <= len(parts) <= 4:
        return None
    values: list[int] = []
    for part in parts:
        if not part or len(part) > 12:
            return None
        lowered = part.casefold()
        try:
            if lowered.startswith("0x"):
                value = int(lowered[2:] or "0", 16)
            elif len(part) > 1 and part.startswith("0"):
                value = int(part, 8)
            elif part.isdigit():
                value = int(part, 10)
            else:
                return None
        except ValueError:
            return None
        values.append(value)
    head, last = values[:-1], values[-1]
    if any(value > 255 for value in head) or last >= 256 ** (4 - len(head)):
        return None
    number = sum(value << (8 * (3 - index)) for index, value in enumerate(head)) + last
    return ipaddress.IPv4Address(number)


def _host_address(hostname: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(hostname.strip("[]"))
    except ValueError:
        return None


def _ip_address_type(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    if address.is_loopback:
        return "loopback IP address"
    if address.is_link_local:
        return "link-local IP address"
    if address.is_private:
        return "private or reserved IP address"
    if address.is_global:
        return "public IP address"
    return "special-purpose IP address"


def _is_internal(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return not address.is_global


# ---------------------------------------------------------------------------
# Unicode host names
# ---------------------------------------------------------------------------


def unicode_hostname(ascii_hostname: str) -> str:
    """The host as people read it: punycode labels decoded, others unchanged."""
    if "xn--" not in ascii_hostname:
        return ascii_hostname
    labels = []
    for label in ascii_hostname.split("."):
        if label.startswith("xn--"):
            try:
                labels.append(label.encode("ascii").decode("idna"))
                continue
            except UnicodeError:
                pass
        labels.append(label)
    return ".".join(labels)


def skeleton(text: str) -> str:
    """Latin reading of a host: accents dropped, look-alike letters replaced."""
    result = []
    for character in unicodedata.normalize("NFKD", text):
        if unicodedata.combining(character):
            continue
        result.append(LATIN_LOOKALIKES.get(character, character))
    return "".join(result)


def _label_scripts(label: str) -> set[str]:
    return {script for script in map(script_of, label) if script not in ("digit", "other")}


def confusable_characters(hostname: str) -> list[str]:
    return [
        f"U+{ord(character):04X} ({unicodedata.name(character, 'UNKNOWN')})"
        for character in dict.fromkeys(hostname)
        if character in LATIN_LOOKALIKES
    ]


# ---------------------------------------------------------------------------
# Brand relation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BrandRelation:
    """How the destination relates to a listed organisation.

    status: ``official`` (a listed official or government domain),
    ``imitation`` (the address imitates a listed organisation it does not
    belong to) or ``none``. ``technique`` names how (subdomain, combosquat,
    lookalike, homograph, other_suffix, path, government_suffix, ...).
    """

    status: str = "none"
    brand: Brand | None = None
    technique: str | None = None
    via_redirect: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "brand": self.brand.id if self.brand else None,
            "brand_name": self.brand.name if self.brand else None,
            "brand_name_ar": self.brand.name_ar if self.brand else None,
            "official_domains": list(self.brand.official_domains) if self.brand else [],
            "technique": self.technique,
            "via_redirect": self.via_redirect,
        }


def edit_distance(left: str, right: str, limit: int) -> int:
    """Optimal-string-alignment distance (swaps count once), capped at ``limit + 1``."""
    if abs(len(left) - len(right)) > limit:
        return limit + 1
    before: list[int] | None = None
    previous = list(range(len(right) + 1))
    for i in range(1, len(left) + 1):
        current = [i] + [0] * len(right)
        best = i
        for j in range(1, len(right) + 1):
            value = min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (left[i - 1] != right[j - 1]))
            if before is not None and j > 1 and left[i - 1] == right[j - 2] and left[i - 2] == right[j - 1]:
                value = min(value, before[j - 2] + 1)
            current[j] = value
            best = min(best, value)
        if best > limit:
            return limit + 1
        before, previous = previous, current
    return previous[-1]


def _substituted(label: str) -> str:
    for old, new in _SUBSTITUTIONS:
        label = label.replace(old, new)
    return label


def _affix_only(rest: str) -> bool:
    """Whether ``rest`` is made only of affix words and digits ("secure", "login2", "sa-")."""
    rest = re.sub(r"[\d\-]+", "", rest)
    if not rest:
        return True
    if len(rest) > 30:
        return False
    reachable = [True] + [False] * len(rest)
    for end in range(1, len(rest) + 1):
        reachable[end] = any(reachable[start] and rest[start:end] in AFFIX_WORDS for start in range(max(0, end - 14), end))
    return reachable[-1]


@dataclass(frozen=True)
class _BrandHit:
    code: str
    brand: Brand
    technique: str
    evidence: str
    reliability: str = "high"


def _tokens(label: str) -> list[str]:
    return [token for token in label.split("-") if token][:MAX_TOKENS]


def _brand_hit(parts: DomainParts) -> _BrandHit | None:
    """The strongest way the host name imitates a listed organisation, if any."""
    brands = catalog()
    if not parts.registrable_domain:
        return None
    label = parts.registrable_label

    # 1. A brand name or official domain in front of an unrelated registrable domain.
    subdomain = parts.subdomain
    if subdomain:
        dotted = "." + subdomain + "."
        for brand in brands.brands:
            for domain in brand.official_domains:
                if "." + domain + "." in dotted:
                    return _BrandHit("brand_in_subdomain", brand, "subdomain", f"{domain} in {parts.hostname}")
        for sub_label in parts.subdomain_labels[:MAX_LABELS]:
            for token in [sub_label] + _tokens(sub_label):
                owners = brands.tokens.get(token)
                if owners:
                    return _BrandHit("brand_in_subdomain", owners[0], "subdomain", f"{token} in {parts.hostname}")

    if len(label) > 63:
        return None
    tokens = _tokens(label)

    # 2. The brand's own name as the domain, under an ending it is not listed with.
    owners = brands.tokens.get(label)
    if owners:
        return _BrandHit("brand_other_suffix", owners[0], "other_suffix", parts.registrable_domain, "medium")

    # 3. The brand name joined to other words with hyphens ("paypal-secure").
    if len(tokens) > 1:
        for token in tokens:
            owners = brands.tokens.get(token)
            if owners:
                return _BrandHit("brand_in_domain", owners[0], "combosquat", f"{token} in {parts.registrable_domain}")

    # 4. The brand name run together with affix words ("absherupdate", "mypaypal").
    compact = label.replace("-", "")
    for token, owners in brands.tokens.items():
        if len(token) >= 5 and token in compact and token != compact:
            start = compact.index(token)
            if _affix_only(compact[:start]) and _affix_only(compact[start + len(token):]):
                return _BrandHit("brand_in_domain", owners[0], "combosquat",
                                 f"{token} in {parts.registrable_domain}", "medium")

    # 5. Look-alike spellings: substituted characters or a small edit.
    candidates = [label] + (tokens if len(tokens) > 1 else [])
    for candidate in candidates:
        if candidate in brands.tokens:
            continue
        substituted = _substituted(candidate)
        if substituted != candidate and substituted in brands.tokens:
            return _BrandHit("lookalike_domain", brands.tokens[substituted][0], "character_substitution",
                             f"{candidate} reads as {substituted}")
        if candidate in NOT_LOOKALIKES:
            continue
        for target, brand in _typo_targets():
            limit = 1 if len(target) <= 7 else 2
            if edit_distance(candidate, target, limit) <= limit:
                return _BrandHit("lookalike_domain", brand, "typo",
                                 f"{candidate} is close to {target}", "high" if len(target) >= 7 else "medium")
    return None


@lru_cache(maxsize=1)
def _typo_targets() -> tuple[tuple[str, Brand], ...]:
    """Brand names and official-domain labels long enough for edit distance to mean something."""
    targets: dict[str, Brand] = {}
    for brand in catalog().brands:
        for name in brand.domain_tokens + tuple(domain.split(".", 1)[0] for domain in brand.official_domains):
            if len(name) >= 6:
                targets.setdefault(name, brand)
    return tuple(targets.items())


def _brand_in_path(normalized: NormalizedUrl) -> _BrandHit | None:
    text = (normalized.path + "?" + normalized.query)[:600].casefold()
    if len(text) < 4:
        return None
    for brand in catalog().brands:
        for domain in brand.official_domains:
            if domain in text:
                return _BrandHit("brand_in_path", brand, "path", domain)
        for token in brand.domain_tokens:
            if len(token) >= 5 and re.search(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", text):
                return _BrandHit("brand_in_path", brand, "path", token)
    return None


# ---------------------------------------------------------------------------
# Inspection
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class UrlInspection:
    url: str
    normalized: NormalizedUrl
    features: UrlFeatures
    parts: DomainParts
    unicode_host: str
    host_type: str          # domain, ipv4, ipv6, obfuscated_ipv4, internal_name, none
    brand: BrandRelation
    evidence: tuple[Evidence, ...]
    embedded: tuple["UrlInspection", ...] = field(default_factory=tuple)

    @property
    def scored(self) -> Scored:
        return score_evidence(list(self.evidence))

    @property
    def registrable_domain(self) -> str | None:
        return self.parts.registrable_domain

    def domain_dict(self) -> dict[str, object]:
        result = self.parts.to_dict()
        result.update({
            "unicode_hostname": self.unicode_host,
            "host_type": self.host_type,
            "scheme": self.normalized.scheme,
            "subdomains": list(self.parts.subdomain_labels),
            "port": self.normalized.port,
        })
        return result


def _make(code: str, evidence: str, *, url: str, group: str | None = None, reliability: str = "high",
          strength: float | None = None, severity: str | None = None, detail: dict[str, object] | None = None) -> Evidence:
    category, default_severity, default_strength = RULES[code]
    return Evidence(
        code=code,
        category=category,
        severity=severity or default_severity,
        layer="url",
        evidence=evidence[:EVIDENCE_LIMIT],
        group=group or GROUPS.get(code, code),
        polarity="mitigating" if code in MITIGATING_CODES else "risk",
        reliability=reliability,
        strength=strength if strength is not None else default_strength,
        url=url,
        detail=detail or {},
    )


def _random_looking(label: str) -> bool:
    if len(label) < 12 or "-" in label:
        return False
    letters = [character for character in label if character.isalpha()]
    digits = sum(character.isdigit() for character in label)
    if not letters:
        return False
    vowel_share = sum(character in _VOWELS for character in letters) / len(letters)
    longest_consonants = max((len(run) for run in re.findall(r"[b-df-hj-np-tv-xz]+", label)), default=0)
    return vowel_share < 0.2 or longest_consonants >= 6 or (digits >= 4 and len(letters) >= 4)


def _embedded_urls(normalized: NormalizedUrl) -> list[str]:
    tail = normalized.path + ("?" + normalized.query if normalized.query else "") + ("#" + normalized.fragment if normalized.fragment else "")
    tail = tail[:2048]
    decoded = unquote(unquote(tail))
    found: list[str] = []
    for match in _NESTED_URL.finditer(decoded):
        candidate = match.group(0)
        if candidate.startswith("//") and match.start() == 0:
            continue  # a path that merely starts with two slashes
        found.append(candidate)
        if len(found) >= MAX_EMBEDDED:
            break
    return found


def inspect_url(url: str, *, _depth: int = 0) -> UrlInspection:
    """Inspect one URL. Pure function of its text: no network access of any kind."""
    normalized = normalize_url(url)
    host = normalized.ascii_hostname
    parts = split_hostname(host) if host else DomainParts("", "", None, "", "none", False)
    features = extract_features(normalized, parts)
    unicode_host = unicode_hostname(host) if host else ""
    items: list[Evidence] = []

    def add(code: str, evidence: str, **options: object) -> None:
        items.append(_make(code, evidence, url=url, **options))  # type: ignore[arg-type]

    # -- scheme --------------------------------------------------------------
    scheme = normalized.scheme
    if scheme in DANGEROUS_SCHEMES:
        add("dangerous_scheme", f"{scheme}:")
    elif scheme == "https":
        add("tls_not_proof", scheme)
    elif scheme == "http":
        add("no_tls", scheme)
    elif scheme:
        add("unusual_scheme", f"{scheme}:")

    # -- host address --------------------------------------------------------
    address = _host_address(host)
    host_type = "none" if not host else "domain"
    if address is not None:
        host_type = "ipv6" if address.version == 6 else "ipv4"
        add("ip_host", _ip_address_type(address))
        if _is_internal(address):
            add("internal_address_host", str(address))
    elif host:
        legacy = parse_legacy_ipv4(host)
        if legacy is not None:
            host_type = "obfuscated_ipv4"
            add("obfuscated_ip_host", f"{host} = {legacy}")
            if _is_internal(legacy):
                add("internal_address_host", str(legacy))
        elif host == "localhost" or host.endswith(INTERNAL_NAME_SUFFIXES):
            host_type = "internal_name"
            add("internal_address_host", host)
        elif all(label.isdigit() for label in host.split(".") if label) or host.startswith("0x"):
            add("numeric_host", host)

    # -- user information before "@" -----------------------------------------
    if normalized.has_embedded_credentials:
        user = unquote(normalized.userinfo.split(":", 1)[0]).casefold()
        user_parts = split_hostname(user) if _DOMAIN_LIKE.match(user) else None
        looks_trusted = bool(user_parts and user_parts.registrable_domain and user_parts.section != "unlisted") or any(
            token in catalog().tokens for token in re.split(r"[.\-_]", user) if token
        )
        if looks_trusted:
            add("userinfo_deception", f"{user} @ {normalized.hostname}")
        else:
            add("embedded_credentials", "credentials before hostname")
    if "\\" in normalized.original_url:
        add("backslash_in_url", normalized.original_url[:120])

    # -- port ------------------------------------------------------------------
    if normalized.port is not None and normalized.port not in {80, 443}:
        add("unusual_port", str(normalized.port))

    # -- internationalised names ------------------------------------------------
    labels = unicode_host.split(".")[:MAX_LABELS] if unicode_host else []
    mixed = [label for label in labels if len(_label_scripts(label)) > 1]
    confusables = confusable_characters(unicode_host)
    if normalized.explicit_punycode:
        deceptive = bool(mixed or confusables)
        add("punycode_hostname", host, severity=None if deceptive else "low", strength=None if deceptive else 0.10)
    if normalized.has_unicode_hostname or unicode_host != host:
        add("unicode_hostname", unicode_host)
    if mixed:
        add("mixed_script_hostname", mixed[0])
    if confusables:
        add("unicode_confusable", ", ".join(confusables[:6]))
    if "%" in normalized.raw_host:
        add("encoded_hostname", normalized.raw_host[:120])

    # -- organisation (brand) relation ---------------------------------------
    brands = catalog()
    relation = BrandRelation()
    registrable = parts.registrable_domain or host
    brand_group = f"brand_destination:{registrable}"
    official = brands.official_brand_for(host) if host_type == "domain" else None
    if official is not None:
        relation = BrandRelation("official", official, "official_domain")
        add("official_brand_domain", registrable, detail={"brand": official.id})
    elif host_type == "domain" and brands.is_government_host(host):
        relation = BrandRelation("official", None, "government_suffix")
        add("government_domain", registrable)
    elif host_type == "domain":
        hit: _BrandHit | None = None
        visible = skeleton(unicode_host)
        if visible != unicode_host and visible.isascii():
            spoofed = split_hostname(visible)
            imitated = brands.official_brand_for(visible)
            if imitated is None:
                inner = _brand_hit(spoofed)
                imitated = inner.brand if inner else None
            if imitated is not None:
                hit = _BrandHit("homograph_brand", imitated, "homograph", f"{unicode_host} reads as {visible}")
        if hit is None:
            hit = _brand_hit(parts)
        if hit is None:
            hit = _brand_in_path(normalized)
            if hit is not None:
                add(hit.code, hit.evidence, group=f"brand_in_path:{registrable}", reliability=hit.reliability,
                    detail={"brand": hit.brand.id, "technique": hit.technique})
                relation = BrandRelation("imitation", hit.brand, hit.technique)
                hit = None
        if hit is not None:
            relation = BrandRelation("imitation", hit.brand, hit.technique)
            add(hit.code, hit.evidence, group=brand_group, reliability=hit.reliability,
                detail={"brand": hit.brand.id, "technique": hit.technique})

    # -- hosting and shortening ------------------------------------------------
    if parts.section == "private" and parts.registrable_domain and relation.status != "official":
        add("shared_hosting", parts.public_suffix, reliability="medium")
    if features.is_shortened_url:
        add("url_shortener", normalized.hostname)

    # -- path, query and encoding ----------------------------------------------
    if features.suspicious_terms:
        add("sensitive_terms_in_url", ", ".join(features.suspicious_terms),
            strength=min(0.30, 0.10 * len(features.suspicious_terms)))
    last_segment = unquote(normalized.path.rsplit("/", 1)[-1]).casefold()
    if last_segment.endswith(EXECUTABLE_EXTENSIONS):
        add("executable_download", last_segment[-100:])
    if DOUBLE_ENCODED.search(normalized.original_url):
        add("double_encoding", DOUBLE_ENCODED.search(normalized.original_url).group(0))  # type: ignore[union-attr]
    if features.encoded_separators >= 2:
        add("encoded_separators", f"{features.encoded_separators} encoded separators")
    elif features.percent_encoded_sequences >= 5:
        add("excessive_percent_encoding", f"{features.percent_encoded_sequences} percent-encoded sequences")
    if features.total_length > 100:
        add("long_url", f"{features.total_length} characters")
    if features.hyphen_count >= 3:
        add("many_hyphens", f"{features.hyphen_count} hyphens in hostname")
    if features.subdomain_depth >= 4:
        add("deep_subdomains", f"{features.subdomain_depth} subdomain labels")
    if features.special_characters >= 20:
        add("excessive_special_characters", f"{features.special_characters} special characters")
    if host_type == "domain" and relation.status == "none" and _random_looking(parts.registrable_label):
        add("random_looking_domain", parts.registrable_domain or host, reliability="low")

    # -- an address carried inside the address (open redirects) ------------------
    embedded: list[UrlInspection] = []
    if _depth == 0:
        for nested_url in _embedded_urls(normalized):
            nested = inspect_url(nested_url, _depth=1)
            if not nested.parts.hostname or nested.parts.hostname == parts.hostname:
                continue
            embedded.append(nested)
            add("embedded_redirect", nested_url)
            for item in nested.evidence:
                if item.polarity == "risk" and item.effective > 0 and item.code != "embedded_redirect":
                    items.append(item.with_(detail={**item.detail, "via_redirect": True}))
            if relation.status != "imitation" and nested.brand.status == "imitation":
                relation = BrandRelation("imitation", nested.brand.brand, nested.brand.technique, via_redirect=True)
        if embedded:
            # A trusted site that forwards elsewhere vouches for nothing.
            items = [
                item.with_(strength=0.0) if item.polarity == "mitigating" else item
                for item in items
            ]

    return UrlInspection(
        url=url,
        normalized=normalized,
        features=features,
        parts=parts,
        unicode_host=unicode_host,
        host_type=host_type,
        brand=relation,
        evidence=tuple(items),
        embedded=tuple(embedded),
    )
