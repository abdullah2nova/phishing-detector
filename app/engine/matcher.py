"""Whole-word term matching on folded text, with Arabic clitics.

A term matches as a whole word. An Arabic term may also carry attached
clitics: a conjunction (و ف), a preposition (ب ل ك) and the article (ال)
before it, or the contracted لل; a pronoun suffix or plural ending after it.
A term ending in ta marbuta (folded to ه) also matches its plural in ات and
its construct form in ت before a suffix (غرامة -> غرامات, بطاقة -> بطاقتك).

Matching is plain substring search plus boundary checks, linear in the text
length for each term whatever the input (no backtracking regular expressions).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.engine.normalize import fold

_ARABIC_LETTER = re.compile("[ء-يٮ-ۓ]")

ARABIC_PREFIXES: frozenset[str] = frozenset(({
    conjunction + preposition + article
    for conjunction in ("", "و", "ف")
    for preposition in ("", "ب", "ل", "ك")
    for article in ("", "ال")
} | {conjunction + "لل" for conjunction in ("", "و", "ف")}) - {""})
ARABIC_SUFFIXES: frozenset[str] = frozenset((
    "ها", "هم", "هن", "كم", "كن", "نا",
    "ات", "ين", "ون", "ان", "ك", "ه", "ي",
    "هالك",  # Gulf "ـهالك" is rare; kept harmlessly short list otherwise
    "لي", "لك", "لنا",  # Gulf/Levantine attached "to me/you/us" (ارسلّي, دزلي)
))
_MAX_PREFIX = max(map(len, ARABIC_PREFIXES))
_MAX_SUFFIX = max(map(len, ARABIC_SUFFIXES))
# The most occurrences of one term recorded per text: enough for evidence and
# counting, and it bounds the work on adversarial input that repeats a term.
MAX_SPANS_PER_TERM = 25


def is_word_char(text: str, index: int) -> bool:
    return 0 <= index < len(text) and (text[index].isalnum() or text[index] == "_")


@dataclass(frozen=True)
class Term:
    """A lexicon entry prepared for matching."""

    text: str     # as written in the lexicon
    body: str     # folded
    arabic: bool
    forms: tuple[tuple[str, bool], ...]  # (folded form, suffix required)


def compile_term(text: str) -> Term:
    body = fold(text).strip()
    arabic = bool(_ARABIC_LETTER.search(body))
    forms: tuple[tuple[str, bool], ...] = ((body, False),)
    if arabic and body.endswith("ه") and " " not in body[-2:]:
        stem = body[:-1]
        forms += ((stem + "ات", False), (stem + "ت", True))
    return Term(text=text, body=body, arabic=arabic, forms=forms)


def compile_terms(texts: tuple[str, ...] | list[str]) -> tuple[Term, ...]:
    compiled: list[Term] = []
    seen: set[str] = set()
    for text in texts:
        term = compile_term(text)
        if term.body and term.body not in seen:
            seen.add(term.body)
            compiled.append(term)
    return tuple(compiled)


def _starts_word(text: str, index: int, arabic: bool) -> bool:
    if not is_word_char(text, index - 1):
        return True
    if not arabic:
        return False
    start = index - 1
    while start > 0 and index - start < _MAX_PREFIX and is_word_char(text, start - 1):
        start -= 1
    return not is_word_char(text, start - 1) and text[start:index] in ARABIC_PREFIXES


def _ends_word(text: str, index: int, arabic: bool, *, suffix_required: bool = False) -> tuple[bool, int]:
    """Whether a word ends at ``index`` (or after an attached suffix), and where it ends."""
    if not is_word_char(text, index):
        return (not suffix_required), index
    if not arabic:
        return False, index
    end = index + 1
    while end - index < _MAX_SUFFIX and is_word_char(text, end):
        end += 1
    if not is_word_char(text, end) and text[index:end] in ARABIC_SUFFIXES:
        return True, end
    return False, index


def find_spans(text: str, term: Term, limit: int = MAX_SPANS_PER_TERM) -> list[tuple[int, int]]:
    """Folded-text spans where ``term`` occurs as a whole word (clitics included in the span)."""
    spans: list[tuple[int, int]] = []
    for form, suffix_required in term.forms:
        index = text.find(form)
        while index != -1 and len(spans) < limit:
            end = index + len(form)
            if _starts_word(text, index, term.arabic):
                ends, word_end = _ends_word(text, end, term.arabic, suffix_required=suffix_required)
                if ends:
                    start = index
                    while start > 0 and is_word_char(text, start - 1):
                        start -= 1  # include an attached prefix in the evidence
                    spans.append((start, word_end))
            index = text.find(form, index + 1)
    spans.sort()
    return spans


def occurs(text: str, term: Term) -> bool:
    return bool(find_spans(text, term, limit=1))
