"""Evidence-preserving normalisation for matching Arabic, English and Arabizi text.

``fold`` turns a term or a text into the form the lexicons are matched in.
``Normalized`` does the same for a whole message but also records, for every
character of the result, the index of the original character it came from,
so a match in the folded text is always reported with the exact original
text as evidence. The original is never modified.

Folding:
  * compatibility decomposition (fullwidth, ligatures, mathematical letters,
    Arabic presentation forms) with combining marks removed: Arabic
    harakat, shadda and tanween, Latin accents ("pàssword"), hamza carriers
    (أ إ آ ؤ ئ become ا و ي)
  * Arabic letter variants unified: ى -> ي, ة -> ه, Persian kaf and yeh,
    tatweel removed
  * Arabic-Indic and Extended Arabic-Indic digits -> ASCII digits
  * case folding; typographic apostrophes -> '
  * invisible characters (zero-width, soft hyphen, bidirectional controls)
    removed -- ``text.py`` reports them as obfuscation first
  * runs of three or more of the same letter collapsed to one
    ("urgeeeent", "عاااجل"); digits are never collapsed
  * any whitespace run -> one space

Security-relevant distinctions are kept elsewhere: URLs are analysed from
the original characters (``urls.py``), so a Cyrillic letter in a hostname is
never folded away before it is inspected.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from bisect import bisect_left
from functools import lru_cache

INVISIBLE_CHARACTERS = frozenset(
    "\u00ad\u061c\u180e\u200b\u200c\u200d\u200e\u200f"
    "\u202a\u202b\u202c\u202d\u202e\u2060\u2061\u2062\u2063\u2064"
    "\u2066\u2067\u2068\u2069\ufeff"
)
# Overrides and isolates reorder the displayed text ("Trojan source"); the
# plain marks (LRM, RLM, ALM) only nudge neutral characters.
BIDI_REORDERING = frozenset("\u202a\u202b\u202d\u202e\u2066\u2067\u2068\u2069")

_ARABIC_MARKS = frozenset(
    [chr(code) for code in range(0x0610, 0x061B)]
    + [chr(code) for code in range(0x064B, 0x0660)]
    + ["ٰ"]
    + [chr(code) for code in range(0x06D6, 0x06EE)]
)
_FOLD = str.maketrans({
    "ى": "ي",  # alef maqsura -> yeh
    "ة": "ه",  # ta marbuta -> heh
    "ک": "ك",  # keheh -> kaf
    "ی": "ي",  # Farsi yeh -> yeh
    "ٱ": "ا",  # alef wasla -> alef
    "ـ": None,      # tatweel
    "‘": "'", "’": "'", "ʼ": "'", "،": ",", "؛": ";", "؟": "?",
    **{chr(0x0660 + digit): str(digit) for digit in range(10)},
    **{chr(0x06F0 + digit): str(digit) for digit in range(10)},
})


@lru_cache(maxsize=4096)
def fold_char(character: str) -> str:
    """The folded form of one character: usually one character, sometimes none or several."""
    if character in INVISIBLE_CHARACTERS:
        return ""
    if character.isspace():
        return " "
    decomposed = unicodedata.normalize("NFKD", character)
    kept = "".join(
        part for part in decomposed
        if not unicodedata.combining(part) and part not in _ARABIC_MARKS
    )
    return kept.translate(_FOLD).casefold()


def fold(text: str) -> str:
    """Fold ``text`` for matching (lexicon terms go through this too)."""
    return Normalized.of(text).text


@dataclass(frozen=True)
class Normalized:
    """A folded text and, per folded character, the original range it came from."""

    text: str
    origin: tuple[int, ...]       # original start index of each folded character
    origin_end: tuple[int, ...]   # original end index (exclusive) of each folded character
    source_length: int

    @classmethod
    def of(cls, source: str, replacements: dict[int, tuple[int, str]] | None = None) -> "Normalized":
        """Fold ``source``.

        ``replacements`` maps an original start index to (end, text): the
        original range is folded as ``text`` instead (a de-obfuscated word),
        and every resulting character points back to the whole range.
        """
        replacements = replacements or {}
        pieces: list[tuple[str, int, int]] = []  # (folded character, original start, original end)
        index = 0
        length = len(source)
        while index < length:
            replacement = replacements.get(index)
            if replacement is not None:
                end, text = replacement
                for character in text:
                    for folded in fold_char(character):
                        pieces.append((folded, index, end))
                index = max(end, index + 1)
                continue
            for folded in fold_char(source[index]):
                pieces.append((folded, index, index + 1))
            index += 1

        characters: list[str] = []
        starts: list[int] = []
        ends: list[int] = []
        count = len(pieces)
        position = 0
        while position < count:
            character, start, end = pieces[position]
            if character == " ":
                if characters and characters[-1] != " ":
                    characters.append(" ")
                    starts.append(start)
                    ends.append(end)
                position += 1
                continue
            # A run of three or more identical letters becomes one letter; a
            # genuine double letter ("account", "free") is kept.
            run_end = position + 1
            if character.isalpha():
                while run_end < count and pieces[run_end][0] == character and run_end - position < 64:
                    run_end += 1
            run = run_end - position
            if run >= 3:
                characters.append(character)
                starts.append(start)
                ends.append(pieces[run_end - 1][2])
            else:
                for offset in range(run):
                    piece = pieces[position + offset]
                    characters.append(piece[0])
                    starts.append(piece[1])
                    ends.append(piece[2])
            position = run_end
        while characters and characters[-1] == " ":
            characters.pop()
            starts.pop()
            ends.pop()
        return cls(text="".join(characters), origin=tuple(starts), origin_end=tuple(ends), source_length=length)

    def original_span(self, start: int, end: int) -> tuple[int, int]:
        """The original [start, end) range that the folded [start, end) range came from."""
        if not self.origin or start >= len(self.origin) or end <= start:
            return self.source_length, self.source_length
        return self.origin[start], self.origin_end[min(end, len(self.origin)) - 1]

    def norm_index(self, original_index: int) -> int:
        """The first folded position whose original start is at or after ``original_index``."""
        return bisect_left(self.origin, original_index)
