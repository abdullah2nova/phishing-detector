"""Brand intelligence: the versioned organisation data in ``data/brands.json``.

Kept apart from the detection logic: the data says which names an
organisation goes by and which domains it officially uses; ``urls.py`` and
``correlation.py`` decide what a mismatch means. Nothing here claims that a
domain outside the list is malicious, only that it is not one of the
listed official domains.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from app.engine.matcher import Term, compile_term, find_spans

DATA_FILE = Path(__file__).resolve().parent / "data" / "brands.json"


@dataclass(frozen=True)
class Brand:
    id: str
    category: str          # bank, payment, government, courier, telecom, ecommerce, technology, social
    country: str
    role: str              # "sender" or "channel" (named as a way to get in touch)
    names_en: tuple[str, ...]
    names_en_cased: tuple[str, ...]
    names_ar: tuple[str, ...]
    domain_tokens: tuple[str, ...]
    official_domains: tuple[str, ...]

    @property
    def name(self) -> str:
        return (self.names_en + self.names_en_cased + self.names_ar + (self.id,))[0]

    @property
    def name_ar(self) -> str:
        return (self.names_ar + (self.name,))[0]

    def is_official(self, hostname: str) -> bool:
        host = hostname.casefold().rstrip(".")
        return any(host == domain or host.endswith("." + domain) for domain in self.official_domains)

    def to_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "name": self.name,
            "name_ar": self.name_ar,
            "category": self.category,
            "official_domains": list(self.official_domains),
        }


@dataclass(frozen=True)
class BrandMention:
    brand: Brand
    text: str        # original characters
    start: int       # original range
    end: int
    norm_start: int  # folded range (-1 for a cased match found in the original)
    norm_end: int


class BrandCatalog:
    def __init__(self, data: dict) -> None:
        self.version: str = data["version"]
        self.review_note: str = data.get("review_note", "")
        self.government_suffixes: tuple[str, ...] = tuple(data.get("government_suffixes", ()))
        brands: list[Brand] = []
        for item in data["brands"]:
            names = item.get("names", {})
            brands.append(Brand(
                id=item["id"],
                category=item["category"],
                country=item.get("country", ""),
                role=item.get("role", "sender"),
                names_en=tuple(names.get("en", ())),
                names_en_cased=tuple(names.get("en_cased", ())),
                names_ar=tuple(names.get("ar", ())),
                domain_tokens=tuple(token.casefold() for token in item.get("domain_tokens", ())),
                official_domains=tuple(domain.casefold() for domain in item.get("official_domains", ())),
            ))
        self.brands: tuple[Brand, ...] = tuple(brands)
        self._by_id = {brand.id: brand for brand in brands}
        self._folded_names: tuple[tuple[Term, Brand], ...] = tuple(
            (compile_term(name), brand) for brand in brands for name in brand.names_en + brand.names_ar
        )
        self._cased_names: tuple[tuple[re.Pattern[str], Brand], ...] = tuple(
            (re.compile(rf"(?<![A-Za-z0-9]){re.escape(name)}(?![A-Za-z0-9])"), brand)
            for brand in brands for name in brand.names_en_cased
        )
        tokens: dict[str, list[Brand]] = {}
        for brand in brands:
            for token in brand.domain_tokens:
                tokens.setdefault(token, []).append(brand)
        self.tokens: dict[str, tuple[Brand, ...]] = {token: tuple(owners) for token, owners in tokens.items()}

    def get(self, brand_id: str) -> Brand | None:
        return self._by_id.get(brand_id)

    def official_brand_for(self, hostname: str) -> Brand | None:
        """The brand whose official domain (or a subdomain of it) ``hostname`` is."""
        for brand in self.brands:
            if brand.official_domains and brand.is_official(hostname):
                return brand
        return None

    def is_government_host(self, hostname: str) -> bool:
        """Under a government suffix (gov.sa, gov, ...) or an official domain of a government brand."""
        host = hostname.casefold().rstrip(".")
        if any(host == suffix or host.endswith("." + suffix) for suffix in self.government_suffixes):
            return True
        brand = self.official_brand_for(host)
        return brand is not None and brand.category == "government"

    def find_mentions(self, folded_text: str, original: str, origin_span, excluded: tuple[tuple[int, int], ...]) -> list[BrandMention]:
        """Names of organisations in a message.

        ``folded_text`` is the message folded with URLs masked; ``origin_span``
        maps a folded range to the original range; ``excluded`` are original
        ranges (URLs, e-mail addresses) whose letters are not message text.
        """
        mentions: list[BrandMention] = []
        for term, brand in self._folded_names:
            for norm_start, norm_end in find_spans(folded_text, term, limit=5):
                start, end = origin_span(norm_start, norm_end)
                mentions.append(BrandMention(brand, original[start:end], start, end, norm_start, norm_end))
        for pattern, brand in self._cased_names:
            for match in pattern.finditer(original):
                start, end = match.span()
                if any(start < stop and other < end for other, stop in excluded):
                    continue
                mentions.append(BrandMention(brand, match.group(0), start, end, -1, -1))
                if len(mentions) > 200:
                    break
        mentions.sort(key=lambda mention: (mention.start, -(mention.end - mention.start)))
        # Keep the longest mention where several names overlap ("Al Rajhi Bank" over "Al Rajhi").
        kept: list[BrandMention] = []
        for mention in mentions:
            if kept and mention.start < kept[-1].end:
                continue
            kept.append(mention)
        return kept


@lru_cache(maxsize=1)
def catalog() -> BrandCatalog:
    return BrandCatalog(json.loads(DATA_FILE.read_text(encoding="utf-8")))
