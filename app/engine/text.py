"""Layer A -- input intelligence.

Turns a message into the representations the other layers work on, without
ever replacing the original:

  1. ``original``    the text exactly as received
  2. ``normalized``  folded for matching (see normalize.py), with URLs and
                     e-mail addresses masked so words inside a link are
                     judged by the URL layer, not as message language
  3. ``tokens``      words of the folded text, each mapped to its original span
  4. ``entities``    URLs, e-mail addresses, phone numbers, money amounts,
                     numeric codes, IBAN-like and card-like numbers
  5. ``obfuscation`` deliberate disguises found in the original: invisible
                     and bidirectional control characters, words mixing
                     Latin with Cyrillic or Greek look-alikes, leetspeak
                     ("p@ssw0rd") and spaced-out letters ("p a s s w o r d").
                     Disguised words are decoded in the folded text, so the
                     lexicons still see "password".

It also identifies the scripts, the language (ar, en, arabizi, mixed,
unknown) with dialect hints, and splits the text into sentences; a sentence
repeated verbatim is analysed once (``repeated_sentences`` counts the rest).
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

from app.engine.matcher import Term, compile_terms, occurs
from app.engine.normalize import BIDI_REORDERING, INVISIBLE_CHARACTERS, Normalized, fold
from app.services.url_analyzer import extract_urls

# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Span:
    """A range of the original text and the folded range it maps to."""

    start: int          # original start
    end: int            # original end (exclusive)
    norm_start: int
    norm_end: int


@dataclass(frozen=True)
class Token:
    text: str           # original characters
    norm: str           # folded form
    span: Span
    script: str         # arabic, latin, digit, mixed, other


@dataclass(frozen=True)
class Sentence:
    index: int
    text: str           # original characters
    span: Span
    repeated: bool = False  # an exact repeat of an earlier sentence


@dataclass(frozen=True)
class Entity:
    kind: str           # url, email, phone, amount, numeric_code, iban, card_number
    text: str           # original characters
    start: int
    end: int
    value: str = ""     # normalised value (digits only for numbers, currency for amounts)


@dataclass(frozen=True)
class Obfuscation:
    code: str           # invisible_characters, bidi_control, mixed_script_word, leetspeak, spaced_letters
    text: str           # original characters
    start: int
    end: int
    decoded: str = ""   # what the disguised text reads as, when decoded


@dataclass(frozen=True)
class LanguageProfile:
    code: str                         # ar, en, arabizi, mixed, unknown
    shares: dict[str, float]          # script share of the letters: arabic, latin
    latin_language: str | None        # en or arabizi, for the Latin-script part
    varieties: tuple[str, ...]        # dialect hints: gulf, egyptian, levantine, msa
    variety_markers: dict[str, tuple[str, ...]]
    arabic_letters: int
    latin_letters: int

    def to_dict(self) -> dict[str, object]:
        return {
            "code": self.code,
            "shares": self.shares,
            "latin_language": self.latin_language,
            "varieties": list(self.varieties),
            "variety_markers": {key: list(value) for key, value in self.variety_markers.items()},
        }


@dataclass
class TextAnalysis:
    original: str
    normalized: Normalized
    tokens: tuple[Token, ...]
    sentences: tuple[Sentence, ...]
    entities: tuple[Entity, ...]
    urls: tuple[str, ...]
    url_spans: tuple[tuple[int, int], ...]
    obfuscation: tuple[Obfuscation, ...]
    language: LanguageProfile
    repeated_sentences: int
    word_count: int
    anchors: tuple[tuple[str, str], ...] = field(default_factory=tuple)  # (link text, href) pairs

    @property
    def text(self) -> str:
        return self.normalized.text

    def original_slice(self, norm_start: int, norm_end: int) -> str:
        start, end = self.normalized.original_span(norm_start, norm_end)
        return self.original[start:end]

    def sentence_at(self, norm_index: int) -> int:
        """Index of the sentence containing a folded position (the last one before it)."""
        from bisect import bisect_right

        starts = [sentence.span.norm_start for sentence in self.sentences]
        return max(0, bisect_right(starts, norm_index) - 1)

    def entities_of(self, kind: str) -> list[Entity]:
        return [entity for entity in self.entities if entity.kind == kind]

    def to_dict(self) -> dict[str, object]:
        counts: dict[str, int] = {}
        for entity in self.entities:
            counts[entity.kind] = counts.get(entity.kind, 0) + 1
        return {
            "language": self.language.to_dict(),
            "sentences": len(self.sentences),
            "repeated_sentences": self.repeated_sentences,
            "words": self.word_count,
            "entities": counts,
            "obfuscation": [
                {"code": item.code, "text": item.text, "decoded": item.decoded} for item in self.obfuscation
            ],
        }


# ---------------------------------------------------------------------------
# Scripts
# ---------------------------------------------------------------------------

_SCRIPT_CACHE: dict[str, str] = {}


def script_of(character: str) -> str:
    """arabic, latin, cyrillic, greek, armenian, digit or other."""
    cached = _SCRIPT_CACHE.get(character)
    if cached is not None:
        return cached
    if character.isdigit():
        result = "digit"
    elif not character.isalpha():
        result = "other"
    else:
        name = unicodedata.name(character, "")
        if name.startswith("ARABIC"):
            result = "arabic"
        elif name.startswith("LATIN") or "LATIN" in name.split(" ")[:3]:
            result = "latin"
        elif name.startswith("CYRILLIC"):
            result = "cyrillic"
        elif name.startswith("GREEK"):
            result = "greek"
        elif name.startswith("ARMENIAN"):
            result = "armenian"
        else:
            result = "other"
    if len(_SCRIPT_CACHE) < 8192:
        _SCRIPT_CACHE[character] = result
    return result


# Cyrillic, Greek and Armenian letters that look like Latin ones (a small,
# reviewed subset of Unicode's confusables data, lower case after folding).
LATIN_LOOKALIKES: dict[str, str] = {
    # Cyrillic
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d",
    "ԛ": "q", "ԝ": "w", "г": "r", "к": "k", "м": "m", "н": "h",
    "т": "t", "в": "b", "ї": "i", "ӏ": "l", "ѵ": "v", "ѡ": "w",
    # Greek
    "ο": "o", "ρ": "p", "ν": "v", "χ": "x", "α": "a", "ι": "i",
    "κ": "k", "τ": "t", "υ": "u", "ε": "e", "η": "n", "ω": "w",
    # Armenian
    "օ": "o", "ո": "n", "ս": "u", "հ": "h", "գ": "q", "զ": "q",
}


# ---------------------------------------------------------------------------
# Obfuscation
# ---------------------------------------------------------------------------

# Words worth disguising: a decoded disguise counts only when it reads as one
# of these, so ordinary codes ("covid19") and Arabizi ("3ajel") are left alone.
SENSITIVE_LATIN_WORDS = frozenset((
    "password", "passwords", "passcode", "login", "logon", "signin", "verify", "verification", "account",
    "accounts", "bank", "banking", "paypal", "amazon", "apple", "icloud", "microsoft", "outlook", "office",
    "netflix", "secure", "security", "update", "urgent", "suspended", "suspend", "blocked", "locked",
    "code", "codes", "otp", "pin", "card", "cards", "credit", "debit", "gift", "wallet", "crypto",
    "bitcoin", "refund", "prize", "winner", "free", "click", "confirm", "invoice", "payment", "transfer",
    "absher", "alrajhi", "rajhi", "aramex", "dhl", "fedex", "whatsapp", "telegram", "support", "cvv",
))
SENSITIVE_ARABIC_STEMS = tuple(fold(term) for term in (
    "رمز", "كود", "كلمةالمرور", "كلمةالسر", "الرقمالسري", "تحقق", "حساب", "بطاقة", "تحويل", "سداد",
))

_LEET = {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g",
         "@": "a", "$": "s", "!": "i", "|": "l", "€": "e"}
_LEET_ALTERNATIVE = {"1": "i", "!": "l"}
_CHUNK = re.compile(r"\S+")
_EDGE_PUNCTUATION = ".,;:!?\"'()[]{}<>،؛؟«»*"
_SPACED = re.compile(r"(?<![^\W_])[^\W\d_](?:[ .\-_*·][^\W\d_]){3,}(?![^\W_])")


def _decode_leet(chunk: str) -> str | None:
    core = chunk.strip(_EDGE_PUNCTUATION)
    lowered = core.casefold()
    if len(lowered) < 4 or not any(character in _LEET for character in lowered):
        return None
    if sum(character.isalpha() for character in lowered) < 2:
        return None
    for table in (_LEET, {**_LEET, **_LEET_ALTERNATIVE}):
        decoded = "".join(table.get(character, character) for character in lowered)
        if decoded.isalpha() and decoded in SENSITIVE_LATIN_WORDS and decoded != lowered:
            return decoded
    return None


def _decode_lookalikes(chunk: str) -> str | None:
    """A word mixing Latin with look-alike letters of another script, read as Latin."""
    core = chunk.strip(_EDGE_PUNCTUATION)
    scripts = {script_of(character) for character in core if character.isalpha()}
    if "latin" not in scripts or not scripts & {"cyrillic", "greek", "armenian"}:
        return None
    folded = core.casefold()
    return "".join(LATIN_LOOKALIKES.get(character, character) for character in folded)


def detect_obfuscation(original: str, url_spans: list[tuple[int, int]]) -> tuple[list[Obfuscation], dict[int, tuple[int, str]]]:
    """Find disguises in ``original`` (outside URLs) and the decoded replacements for matching."""
    findings: list[Obfuscation] = []
    replacements: dict[int, tuple[int, str]] = {}

    def inside_url(start: int, end: int) -> bool:
        """Whether [start, end) overlaps a URL or e-mail address (inspected by the URL layer)."""
        return any(start < url_end and url_start < end for url_start, url_end in url_spans)

    invisible_positions = [index for index, character in enumerate(original) if character in INVISIBLE_CHARACTERS]
    reordering = [index for index in invisible_positions if original[index] in BIDI_REORDERING]
    if reordering:
        start = reordering[0]
        findings.append(Obfuscation(
            "bidi_control", original[max(0, start - 12):start + 12], start, start + 1,
            decoded=f"{len(reordering)} bidirectional control character(s)",
        ))
    # Invisible characters inside a word (between two letters) hide it from plain matching.
    inside_words = [
        index for index in invisible_positions
        if original[index] not in BIDI_REORDERING
        and index > 0 and index + 1 < len(original)
        and original[index - 1].isalnum() and original[index + 1].isalnum()
    ]
    if inside_words:
        start = inside_words[0]
        findings.append(Obfuscation(
            "invisible_characters", original[max(0, start - 12):start + 12], start, start + 1,
            decoded=f"{len(inside_words)} invisible character(s) inside words",
        ))

    for match in _CHUNK.finditer(original):
        start, end = match.span()
        if inside_url(start, end) or "@" in match.group(0) and "." in match.group(0).split("@")[-1]:
            continue  # URLs and e-mail addresses are inspected as such
        chunk = match.group(0)
        if len(chunk) > 64:
            continue
        decoded = _decode_lookalikes(chunk)
        if decoded is not None:
            findings.append(Obfuscation("mixed_script_word", chunk, start, end, decoded=decoded))
            replacements[start] = (end, decoded)
            continue
        decoded = _decode_leet(chunk)
        if decoded is not None:
            core_start = start + (len(chunk) - len(chunk.lstrip(_EDGE_PUNCTUATION)))
            core_end = end - (len(chunk) - len(chunk.rstrip(_EDGE_PUNCTUATION)))
            findings.append(Obfuscation("leetspeak", original[core_start:core_end], core_start, core_end, decoded=decoded))
            replacements[core_start] = (core_end, decoded)

    for match in _SPACED.finditer(original):
        start, end = match.span()
        if inside_url(start, end):
            continue
        letters = "".join(character for character in match.group(0) if character.isalpha())
        folded = fold(letters)
        if folded in SENSITIVE_LATIN_WORDS or any(stem in folded for stem in SENSITIVE_ARABIC_STEMS):
            findings.append(Obfuscation("spaced_letters", match.group(0), start, end, decoded=folded))
            replacements[start] = (end, letters)

    findings.sort(key=lambda item: item.start)
    return findings, replacements


# ---------------------------------------------------------------------------
# Entities
# ---------------------------------------------------------------------------

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8}")
_PHONE = re.compile(r"(?<![\w+])(?:\+|00)?\d(?:[ \-]?\d){7,14}(?!\d)")
_CURRENCY = (
    r"(?:sar|aed|usd|kwd|qar|bhd|omr|egp|eur|gbp|\$|€|£|riyals?|dirhams?|dinars?|dollars?|pounds?"
    r"|ريال|ريالات|ر\.\s?س|رس|درهم|دراهم|دينار|دنانير|دولار|جنيه)"
)
_AMOUNT = re.compile(
    rf"(?<![\w.])(?:{_CURRENCY}\s?\d{{1,9}}(?:[.,]\d{{1,3}})*|\d{{1,9}}(?:[.,]\d{{1,3}})*\s?{_CURRENCY})(?![^\W\d_])"
)
_CODE = re.compile(r"(?<![\w.,/-])\d{4,8}(?![\w,/-]|\.\d)")
_IBAN = re.compile(r"(?<![a-z0-9])[a-z]{2}\d{2}(?: ?[a-z0-9]{4}){3,7}(?: ?[a-z0-9]{1,3})?(?![a-z0-9])")
_CARD = re.compile(r"(?<!\d)\d{4}(?:[ -]?\d{4}){2}[ -]?\d{1,7}(?!\d)")


def _luhn_valid(digits: str) -> bool:
    total = 0
    for position, character in enumerate(reversed(digits)):
        value = int(character)
        if position % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def extract_entities(original: str, normalized: Normalized, url_spans: list[tuple[int, int]],
                     urls: list[str]) -> list[Entity]:
    entities: list[Entity] = [Entity("url", url, start, end, value=url) for url, (start, end) in zip(urls, url_spans)]
    taken: list[tuple[int, int]] = list(url_spans)

    def free(start: int, end: int) -> bool:
        return not any(start < other_end and other_start < end for other_start, other_end in taken)

    for match in _EMAIL.finditer(original):
        if free(*match.span()):
            entities.append(Entity("email", match.group(0), *match.span(), value=match.group(0).casefold()))
            taken.append(match.span())

    text = normalized.text

    def add(kind: str, match: re.Match[str], value: str) -> None:
        start, end = normalized.original_span(*match.span())
        if free(start, end):
            entities.append(Entity(kind, original[start:end], start, end, value=value))
            taken.append((start, end))

    for match in _AMOUNT.finditer(text):
        add("amount", match, match.group(0))
    for match in _IBAN.finditer(text):
        add("iban", match, match.group(0).replace(" ", "").upper())
    for match in _CARD.finditer(text):
        digits = re.sub(r"\D", "", match.group(0))
        if 13 <= len(digits) <= 19 and _luhn_valid(digits):
            add("card_number", match, digits)
    for match in _PHONE.finditer(text):
        digits = re.sub(r"\D", "", match.group(0))
        if 8 <= len(digits) <= 15:
            add("phone", match, digits)
    for match in _CODE.finditer(text):
        add("numeric_code", match, match.group(0))
    entities.sort(key=lambda entity: entity.start)
    return entities


# ---------------------------------------------------------------------------
# Language and dialect
# ---------------------------------------------------------------------------

ENGLISH_MARKERS = frozenset((
    "the", "and", "you", "your", "yours", "to", "of", "is", "are", "was", "for", "please", "this", "that",
    "with", "have", "has", "been", "will", "be", "on", "in", "at", "it", "we", "our", "us", "a", "an", "or",
    "if", "not", "do", "does", "did", "can", "now", "here", "there", "from", "by", "as", "my", "me", "i",
    "dear", "hello", "hi", "thanks", "thank", "account", "click", "link", "verify", "send", "today",
))
ARABIZI_MARKERS = frozenset((
    "ana", "enta", "enti", "inta", "inti", "ahlan", "salam", "marhaba", "elly", "illi", "elli", "3ala",
    "3shan", "ashan", "3ashan", "msh", "mesh", "mish", "wallah", "inshallah", "yalla", "yallah", "shu",
    "eish", "wesh", "leh", "lesh", "ma3", "mn", "hatha", "hada", "haza", "kaman", "bas", "zain", "zein",
    "tamam", "habibi", "7abibi", "akhoy", "ukhti", "3ndak", "3endak", "3indak", "ab8a", "abgha", "abi",
    "abeek", "3ady", "3adi", "shlonak", "shlon", "kifak", "keef", "izzay", "ezay", "delwa2ti", "7aga",
    "wa7ed", "shway", "shwai", "el", "ya", "w", "fe", "fi", "3", "eza", "iza", "law", "lw", "3al",
))
_ARABIZI_DIGIT_WORD = re.compile(r"^[a-z']*[2356789][a-z']+[a-z2356789']*$")
_ARABIC_LETTER = re.compile("[ء-يٮ-ۓ]")
_LATIN_LETTER = re.compile("[a-z]")

# Dialect hints: words typical of one variety. A hint, not a classification:
# a short message may carry none, and the varieties share most vocabulary.
VARIETY_MARKERS: dict[str, tuple[str, ...]] = {
    "gulf": (
        "الحين", "وش", "ايش", "عشان", "زين", "ابي", "ابغى", "أبغى", "يبي", "تبي", "مب", "وايد", "شلون",
        "اللي", "عطني", "عطنا", "هلا", "يالغالي", "دحين", "دز", "دزلي", "طرش", "حق", "ترى", "ياخوي",
        "يبه", "يمه", "بينقفل", "بيتوقف", "بيتسكر", "علشان",
    ),
    "egyptian": ("عايز", "عاوز", "ازاي", "إزاي", "دلوقتي", "بتاع", "كده", "اوي", "أوي", "ايه", "إيه", "مش", "النهارده"),
    "levantine": ("هلق", "هلأ", "شو", "بدي", "بدك", "كتير", "منيح", "هيك", "لسه", "ليش", "مشان"),
    "msa": (
        "سوف", "الذي", "التي", "الذين", "لقد", "يرجى", "نود", "عزيزي العميل", "عميلنا العزيز", "حيث",
        "إذ", "لذا", "وفقا", "بناء على", "نحيطكم", "يسعدنا",
    ),
}


_VARIETY_TERMS: dict[str, tuple[Term, ...]] = {
    variety: compile_terms(markers) for variety, markers in VARIETY_MARKERS.items()
}


def _variety_hints(text: str) -> dict[str, tuple[str, ...]]:
    hints: dict[str, tuple[str, ...]] = {}
    for variety, terms in _VARIETY_TERMS.items():
        found = tuple(term.text for term in terms if occurs(text, term))
        if found:
            hints[variety] = found[:6]
    return hints


def identify_language(normalized_text: str, tokens: tuple[Token, ...]) -> LanguageProfile:
    arabic = len(_ARABIC_LETTER.findall(normalized_text))
    latin = len(_LATIN_LETTER.findall(normalized_text))
    total = arabic + latin
    latin_tokens = [token.norm for token in tokens if token.script in ("latin", "mixed")]
    english_hits = sum(1 for word in latin_tokens if word in ENGLISH_MARKERS)
    arabizi_hits = sum(
        1 for word in latin_tokens
        if word in ARABIZI_MARKERS or _ARABIZI_DIGIT_WORD.match(word)
    )
    latin_language: str | None = None
    if latin_tokens:
        if arabizi_hits >= 2 and arabizi_hits >= english_hits:
            latin_language = "arabizi"
        else:
            latin_language = "en"
    hints = _variety_hints(normalized_text) if arabic else {}
    varieties = tuple(sorted(hints, key=lambda name: (-len(hints[name]), name)))
    if total == 0:
        code = "unknown"
        shares = {"arabic": 0.0, "latin": 0.0}
    else:
        share = arabic / total
        shares = {"arabic": round(share, 2), "latin": round(1 - share, 2)}
        if share >= 0.85:
            code = "ar"
        elif share <= 0.15:
            code = latin_language or "en"
        else:
            code = "mixed"
    return LanguageProfile(
        code=code,
        shares=shares,
        latin_language=latin_language,
        varieties=varieties,
        variety_markers=hints,
        arabic_letters=arabic,
        latin_letters=latin,
    )


# ---------------------------------------------------------------------------
# Sentences and tokens
# ---------------------------------------------------------------------------

_SENTENCE_END = re.compile(r"[.!?؟۔;؛]+(?=\s|$)|\n+|[!?؟]+")
_WORD = re.compile(r"[^\W_]+")
MAX_SENTENCES = 2000


def _url_spans(original: str, urls: list[str]) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    position = 0
    for url in urls:
        index = original.find(url, position)
        if index == -1:
            index = original.find(url)
        if index == -1:
            spans.append((len(original), len(original)))
            continue
        spans.append((index, index + len(url)))
        position = index + len(url)
    return spans


def _sentences(original: str, normalized: Normalized, masked: list[tuple[int, int]]) -> tuple[list[Sentence], int]:
    boundaries: list[int] = []
    for match in _SENTENCE_END.finditer(original):
        end = match.end()
        if any(start < end <= stop for start, stop in masked):
            continue  # a dot inside a URL or address
        boundaries.append(end)
        if len(boundaries) >= MAX_SENTENCES:
            break
    sentences: list[Sentence] = []
    seen: set[str] = set()
    repeated = 0
    start = 0
    for end in boundaries + [len(original)]:
        piece = original[start:end]
        if piece.strip():
            leading = len(piece) - len(piece.lstrip())
            trailing = len(piece) - len(piece.rstrip())
            span_start, span_end = start + leading, end - trailing
            norm_start, norm_end = normalized.norm_index(span_start), normalized.norm_index(span_end)
            key = normalized.text[norm_start:norm_end]
            is_repeat = key in seen and len(key) > 3
            repeated += is_repeat
            seen.add(key)
            sentences.append(Sentence(
                index=len(sentences),
                text=original[span_start:span_end],
                span=Span(span_start, span_end, norm_start, norm_end),
                repeated=is_repeat,
            ))
        start = end
    return sentences, repeated


def _token_script(word: str) -> str:
    scripts = {script_of(character) for character in word}
    scripts.discard("other")
    if not scripts:
        return "other"
    if scripts == {"digit"}:
        return "digit"
    scripts.discard("digit")
    if len(scripts) == 1:
        script = scripts.pop()
        return script if script in ("arabic", "latin") else "other"
    return "mixed"


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

_ANCHOR_HTML = re.compile(r"<a\s[^>]{0,500}?href\s*=\s*[\"']([^\"'\s>]{1,2048})[\"'][^>]{0,500}>(.{0,300}?)</a\s*>", re.I | re.S)
_ANCHOR_MARKDOWN = re.compile(r"\[([^\[\]\n]{1,300})\]\((https?://[^\s()]{1,2048})\)")
_TAG = re.compile(r"<[^>]{0,500}>")


def link_anchors(original: str) -> list[tuple[str, str]]:
    """(visible text, target) pairs from HTML anchors and Markdown links in a pasted message."""
    anchors = [(_TAG.sub("", text).strip(), href) for href, text in _ANCHOR_HTML.findall(original)]
    anchors += [(text.strip(), href) for text, href in _ANCHOR_MARKDOWN.findall(original)]
    return anchors[:50]


def analyze_text(original: str) -> TextAnalysis:
    urls = extract_urls(original)
    url_spans = _url_spans(original, urls)
    emails = [match.span() for match in _EMAIL.finditer(original)]
    masked = url_spans + emails
    obfuscation, replacements = detect_obfuscation(original, masked)
    # URLs and e-mail addresses are masked as one space in the folded text.
    for start, end in masked:
        if end > start:
            replacements[start] = (end, " ")
    normalized = Normalized.of(original, replacements)
    entities = extract_entities(original, normalized, url_spans, urls)

    tokens: list[Token] = []
    for match in _WORD.finditer(normalized.text):
        norm_start, norm_end = match.span()
        start, end = normalized.original_span(norm_start, norm_end)
        word = match.group(0)
        tokens.append(Token(
            text=original[start:end], norm=word, span=Span(start, end, norm_start, norm_end),
            script=_token_script(word),
        ))
    token_tuple = tuple(tokens)
    sentences, repeated = _sentences(original, normalized, masked)
    return TextAnalysis(
        original=original,
        normalized=normalized,
        tokens=token_tuple,
        sentences=tuple(sentences),
        entities=tuple(entities),
        urls=tuple(urls),
        url_spans=tuple(url_spans),
        obfuscation=tuple(obfuscation),
        language=identify_language(normalized.text, token_tuple),
        repeated_sentences=repeated,
        word_count=sum(1 for token in tokens if token.script in ("arabic", "latin", "mixed")),
        anchors=tuple(link_anchors(original)),
    )
