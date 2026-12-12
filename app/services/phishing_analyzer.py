"""Message-level phishing analysis: weighted keywords + behavior patterns.

This module provides layered analysis of message text to detect common
social-engineering and phishing tactics. It operates independently of URL
analysis (see `url_analyzer.py`) for clear separation of concerns.

Components:
  1. Normalisation: Unicode NFKC, invisible characters removed, Arabic
     diacritics and tatweel removed, Arabic letter variants unified
     (alef forms, alef maqsura, ta marbuta, hamza carriers) and
     Arabic-Indic digits mapped to ASCII, so "عــاجِل" and "عاجل" match alike.
  2. Keyword analysis: weighted high-risk terms in English and Arabic.
  3. Behavior pattern analysis: terms grouped into seven social-engineering
     categories, each with a lexicon of English, Arabic (Modern Standard and
     Gulf dialect) and Arabizi (Arabic written in Latin letters and digits)
     terms.
  4. Language: the script mix of the message (ar, en, mixed, arabizi, unknown).
  5. Recommendations: actionable guidance, each with a stable code that a
     client can translate.

Categories (weights add up to the pattern score, capped at 100):
  - Urgency tactics (20): false time pressure
  - Fear tactics (20): account suspension, fines, legal threats
  - Credential requests (20): passwords, PINs, one-time codes, ID numbers
  - Financial requests (20): payments, fees, transfers, card details
  - Social engineering indicators (20): directs the reader to click, reply, send
  - Prize or job lures (20): unexpected winnings, rewards, job offers
  - Impersonation indicators (10): names a bank, government service or courier.
    Weighted lower because a genuine message from that organisation names it
    too; on its own it is weak evidence.

Risk levels: LOW (<20), MEDIUM (20-49), HIGH (50+).

This is rule-based heuristic analysis, not machine learning. Every finding is
an indicator, not confirmation that a message is malicious. For semantic
analysis, see `threat_classifier.py`, which integrates an optional LLM layer.

Limitations:
  - Lexicons are hand-written. Coverage of Arabic dialects other than Gulf
    and of Arabizi spelling variants is partial (see docs/ARABIC_DETECTION.md).
  - Arabic words are matched with a small set of attached prefixes
    (و ف ب ل ك ال) and suffixes (pronouns, plurals), not full morphology.
  - Cannot understand context or intent, only term presence; a legitimate
    message that uses the same words (a genuine one-time-code notice) is
    flagged too.
  - Vulnerable to deliberate obfuscation beyond the normalisation above.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from app.utils.scoring import risk_level

# ---------------------------------------------------------------------------
# Normalisation
# ---------------------------------------------------------------------------

# Zero-width and bidi control characters: invisible, and used to split words
# so that "pass\u200bword" escapes a plain substring match.
_INVISIBLE = re.compile("[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]")
# Quranic marks, harakat (fatha, damma, kasra, tanween, shadda, sukun) and
# superscript alef: optional in written Arabic, so stripped before matching.
_ARABIC_DIACRITICS = re.compile("[\u0610-\u061a\u064b-\u065f\u0670\u06d6-\u06ed]")
_ARABIC_FOLD = str.maketrans({
    "\u0623": "\u0627",  # alef with hamza above -> alef
    "\u0625": "\u0627",  # alef with hamza below -> alef
    "\u0622": "\u0627",  # alef with madda -> alef
    "\u0671": "\u0627",  # alef wasla -> alef
    "\u0649": "\u064a",  # alef maqsura -> yeh
    "\u0629": "\u0647",  # ta marbuta -> heh
    "\u0624": "\u0648",  # waw with hamza -> waw
    "\u0626": "\u064a",  # yeh with hamza -> yeh
    "\u06a9": "\u0643",  # Persian keheh -> kaf
    "\u06cc": "\u064a",  # Farsi yeh -> yeh
    "\u0640": None,      # tatweel (kashida) only stretches a word visually
    "\u2018": "'",       # typographic quotes and apostrophe, so "you\u2019ve" matches "you've"
    "\u2019": "'",
    **{chr(0x0660 + digit): str(digit) for digit in range(10)},  # Arabic-Indic digits
    **{chr(0x06F0 + digit): str(digit) for digit in range(10)},  # Extended Arabic-Indic digits
})


def normalize_text(text: str) -> str:
    """Return ``text`` folded for matching (see the module docstring).

    The result is used only for matching; the stored and displayed message
    is never altered.
    """
    folded = unicodedata.normalize("NFKC", text)
    folded = _INVISIBLE.sub("", folded)
    folded = _ARABIC_DIACRITICS.sub("", folded)
    folded = _WHITESPACE.sub(" ", folded)
    return folded.translate(_ARABIC_FOLD).casefold()


_WHITESPACE = re.compile(r"\s+")
_ARABIC_LETTER = re.compile("[\u0621-\u064a\u066e-\u06d3]")
_LATIN_LETTER = re.compile("[a-z]")

# Attached Arabic clitics allowed before a term: conjunction (و ف), then a
# preposition (ب ل ك), then the article (ال); or the contracted ل + ال (لل).
_ARABIC_PREFIXES: tuple[str, ...] = tuple(sorted(({
    conjunction + preposition + article
    for conjunction in ("", "\u0648", "\u0641")
    for preposition in ("", "\u0628", "\u0644", "\u0643")
    for article in ("", "\u0627\u0644")
} | {conjunction + "\u0644\u0644" for conjunction in ("", "\u0648", "\u0641")}) - {""}))
# Attached pronoun suffixes and plural endings allowed after a term.
_ARABIC_SUFFIXES: tuple[str, ...] = (
    "\u0647\u0627", "\u0647\u0645", "\u0647\u0646", "\u0643\u0645", "\u0643\u0646", "\u0646\u0627",
    "\u0627\u062a", "\u064a\u0646", "\u0648\u0646", "\u0627\u0646", "\u0643", "\u0647", "\u064a",
)


def _is_word_char(text: str, index: int) -> bool:
    return 0 <= index < len(text) and (text[index].isalnum() or text[index] == "_")


@dataclass(frozen=True)
class _CompiledTerm:
    term: str    # as written in the lexicon, returned to the caller
    body: str    # normalised, single-spaced
    arabic: bool  # Arabic terms may carry attached prefixes and suffixes
    # (form, suffix required): the body, plus for a word ending in ta marbuta
    # (normalised to ه) its plural in ات and its construct form in ت, which
    # occurs only before a suffix: غرامة -> غرامات, بطاقة -> بطاقتك.
    forms: tuple[tuple[str, bool], ...]


def _compile_term(term: str) -> _CompiledTerm:
    body = normalize_text(term).strip()
    arabic = bool(_ARABIC_LETTER.search(body))
    forms: tuple[tuple[str, bool], ...] = ((body, False),)
    if arabic and body.endswith("\u0647"):
        stem = body[:-1]
        forms += ((stem + "\u0627\u062a", False), (stem + "\u062a", True))
    return _CompiledTerm(term=term, body=body, arabic=arabic, forms=forms)


def _compile_terms(terms: tuple[str, ...]) -> tuple[_CompiledTerm, ...]:
    compiled: list[_CompiledTerm] = []
    seen: set[str] = set()
    for term in terms:
        item = _compile_term(term)
        if item.body not in seen:
            seen.add(item.body)
            compiled.append(item)
    return tuple(compiled)


_PREFIX_SET = frozenset(_ARABIC_PREFIXES)
_SUFFIX_SET = frozenset(_ARABIC_SUFFIXES)
_MAX_PREFIX = max(map(len, _ARABIC_PREFIXES))
_MAX_SUFFIX = max(map(len, _ARABIC_SUFFIXES))


def _starts_word(text: str, index: int, arabic: bool) -> bool:
    """A word starts at ``index``, or (Arabic) only an attached prefix precedes it."""
    if not _is_word_char(text, index - 1):
        return True
    if not arabic:
        return False
    start = index - 1
    while start > 0 and index - start < _MAX_PREFIX and _is_word_char(text, start - 1):
        start -= 1
    return not _is_word_char(text, start - 1) and text[start:index] in _PREFIX_SET


def _ends_word(text: str, index: int, arabic: bool, *, suffix_required: bool = False) -> bool:
    """A word ends at ``index``, or (Arabic) only an attached suffix follows it."""
    if not _is_word_char(text, index):
        return not suffix_required
    if not arabic:
        return False
    end = index + 1
    while end - index < _MAX_SUFFIX and _is_word_char(text, end):
        end += 1
    return not _is_word_char(text, end) and text[index:end] in _SUFFIX_SET


def _occurs(normalized_message: str, item: _CompiledTerm) -> bool:
    """Whether the term occurs as a whole word (with clitics, for Arabic).

    Plain substring search plus boundary checks at each occurrence: linear
    in the message length for every term, whatever the input (a regex per
    term with optional prefixes was several seconds on a 100 000-character
    message).
    """
    for form, suffix_required in item.forms:
        index = normalized_message.find(form)
        while index != -1:
            end = index + len(form)
            if _starts_word(normalized_message, index, item.arabic) and _ends_word(
                normalized_message, end, item.arabic, suffix_required=suffix_required
            ):
                return True
            index = normalized_message.find(form, index + 1)
    return False


def _matched_terms(normalized_message: str, compiled: tuple[_CompiledTerm, ...]) -> list[str]:
    return [item.term for item in compiled if _occurs(normalized_message, item)]


# ---------------------------------------------------------------------------
# Keyword scoring
# ---------------------------------------------------------------------------

DANGEROUS_WORDS: dict[str, int] = {
    "password": 20,
    "verify": 15,
    "urgent": 15,
    "bank": 20,
    "login": 15,
    "account": 10,
    "security": 10,
    "click": 10,
    "gift card": 20,
    "wire transfer": 20,
    "social security": 25,
    "one-time code": 20,
    "otp": 20,
    "verification code": 20,
    "cvv": 25,
    # Arabic (normalised before matching, so spelling variants match too)
    "كلمة المرور": 20,
    "كلمة السر": 20,
    "الرقم السري": 25,
    "رمز التحقق": 20,
    "كود التحقق": 20,
    "رمز التفعيل": 20,
    "بيانات البطاقة": 25,
    "رقم البطاقة": 20,
    "عاجل": 15,
}

KEYWORD_REASONS: dict[str, str] = {
    "urgent": "Creates urgency and pressure.",
    "password": "Requests sensitive credentials.",
    "bank": "References financial information.",
    "verify": "Requests account verification.",
    "login": "Requests account access.",
    "account": "References an account that may be targeted.",
    "security": "Uses security language to trigger concern or appear legitimate.",
    "click": "Encourages clicking a link or button.",
    "gift card": "Gift card purchases are a classic irreversible scam payment.",
    "wire transfer": "Wire transfers are hard to reverse and favored by scammers.",
    "social security": "Requests a high-value government ID number.",
    "one-time code": "Requests a code that can be used to bypass two-factor authentication.",
    "otp": "Requests a one-time passcode that can be used to bypass two-factor authentication.",
    "verification code": "Requests a code that can be used to bypass two-factor authentication.",
    "cvv": "Requests the security code of a payment card.",
    "كلمة المرور": "Requests a password.",
    "كلمة السر": "Requests a password.",
    "الرقم السري": "Requests a PIN or secret number.",
    "رمز التحقق": "Requests a verification code that can bypass two-factor authentication.",
    "كود التحقق": "Requests a verification code that can bypass two-factor authentication.",
    "رمز التفعيل": "Requests an activation code that can be used to take over an account.",
    "بيانات البطاقة": "Requests payment card details.",
    "رقم البطاقة": "Requests a payment card number.",
    "عاجل": "Creates urgency and pressure.",
}

_KEYWORD_TERMS = _compile_terms(tuple(DANGEROUS_WORDS))

# ---------------------------------------------------------------------------
# Behavior-pattern categories.
# NOTE: this is rule-based keyword grouping, not a model. See
# services/threat_classifier.py for the genuinely AI-powered layer.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PatternCategory:
    """One social-engineering tactic and the terms that indicate it.

    ``name`` is the stable key used in results and stored history;
    ``code`` is a stable identifier clients translate.
    """

    code: str
    name: str
    weight: int
    explanation: str
    english: tuple[str, ...]
    arabic: tuple[str, ...] = ()
    arabizi: tuple[str, ...] = ()

    @property
    def terms(self) -> tuple[str, ...]:
        return self.english + self.arabic + self.arabizi


PATTERN_CATEGORIES: tuple[PatternCategory, ...] = (
    PatternCategory(
        code="urgency",
        name="Urgency tactics",
        weight=20,
        explanation="It pressures the reader to act quickly.",
        english=(
            "urgent", "immediately", "right now", "act now", "within 24 hours", "expires", "deadline",
            "final warning", "limited time", "asap", "last chance", "today only", "within 12 hours",
            "within 48 hours", "within one hour",
        ),
        arabic=(
            "عاجل", "فوراً", "حالاً", "بأسرع وقت", "خلال 24 ساعة", "خلال 48 ساعة", "خلال ساعة",
            "خلال ساعتين", "آخر فرصة", "آخر تنبيه", "تنبيه أخير", "قبل انتهاء", "سارع", "لا تتأخر",
            "اليوم فقط", "مهلة",
            # Gulf dialect. "الحين" (now) is deliberately absent: it is too
            # common in everyday Gulf speech to signal pressure.
            "بسرعة", "ضروري",
        ),
        arabizi=("3ajel", "3ajil", "fawran", "bsor3a"),
    ),
    PatternCategory(
        code="fear",
        name="Fear tactics",
        weight=20,
        explanation="It uses fear or account consequences to influence behavior.",
        english=(
            "locked", "suspended", "compromised", "fraud", "stolen", "warning", "danger", "blocked",
            "unauthorized", "legal action", "deactivated", "restricted", "penalty", "violation",
            "arrest", "will be closed",
        ),
        arabic=(
            "إيقاف", "تعليق حساب", "تعليق الحساب", "سيتم تعليق", "تم تعليق", "معلق", "موقوف", "حظر", "محظور", "تجميد", "مجمد", "إغلاق", "احتيال",
            "اختراق", "مخترق", "غير مصرح", "مخالفة", "غرامة", "إجراءات قانونية", "إجراء قانوني",
            "مساءلة", "سيتم حذف", "انتهت صلاحية",
            # Gulf dialect
            "بينقفل", "بيتوقف", "بيتسكر", "انقفل", "تسكير",
        ),
        arabizi=("eqaf", "ee8af", "7athr", "mo3allaq", "ghrama", "mokhalafa"),
    ),
    PatternCategory(
        code="credentials",
        name="Credential requests",
        weight=20,
        explanation="It asks for information that could enable account takeover.",
        english=(
            "password", "passcode", "one-time code", "otp", "login", "username", "credentials",
            "verify your identity", "pin code", "cvv", "verification code", "security code",
            "activation code", "code we sent", "code you received", "login details", "national id",
            "iqama number",
        ),
        arabic=(
            "كلمة المرور", "كلمة السر", "الرقم السري", "رمز التحقق", "كود التحقق", "رمز التفعيل",
            "كود التفعيل", "الرمز المرسل", "الكود المرسل", "رمز لمرة واحدة", "رمز التأكيد",
            "رقم الهوية", "رقم الإقامة", "بيانات الدخول", "اسم المستخدم",
            # Gulf dialect
            "الرمز اللي وصلك", "الكود اللي وصلك", "عطني الكود", "ارسل الكود", "أرسل الرمز",
        ),
        arabizi=(
            "el code", "elcode", "ramz el ta7aqoq", "kalimat el sir", "kalmat al sir", "el ramz",
            "elramz", "3teni el code",
        ),
    ),
    PatternCategory(
        code="financial",
        name="Financial requests",
        weight=20,
        explanation="It references money or financial accounts.",
        english=(
            "bank", "payment", "invoice", "credit card", "debit card", "transfer", "wire", "gift card",
            "refund", "billing", "account number", "fee", "fees", "pay now", "card details", "iban",
            "bitcoin", "crypto", "usdt",
        ),
        arabic=(
            "تحويل", "حوالة", "دفع", "سداد", "رسوم", "فاتورة", "مبلغ", "بطاقة ائتمان", "بطاقة الائتمان",
            "بطاقة مدى", "رقم البطاقة", "بيانات البطاقة", "حساب بنكي", "آيبان", "استرداد", "رصيد",
            "ريال", "درهم", "دينار", "بنك", "مصرف",
        ),
        arabizi=("7awel", "7awwel", "ta7weel", "tahweel", "rsoom", "flous", "floos", "mablagh", "fatoora"),
    ),
    PatternCategory(
        code="action_request",
        name="Social engineering indicators",
        weight=20,
        explanation="It directs the reader toward an action that benefits the sender.",
        english=(
            "click", "reply", "send", "confirm", "verify", "download", "attachment", "keep confidential",
            "do not tell", "secure link", "tap the link", "open the link", "follow the link",
            "update your details", "update your information", "log in here", "fill in",
        ),
        arabic=(
            "اضغط", "انقر", "افتح الرابط", "ادخل على الرابط", "على الرابط", "عبر الرابط", "الرابط التالي",
            "حدث بياناتك", "تحديث بياناتك",
            "تحديث البيانات", "أكد بياناتك", "تأكيد بياناتك", "أرسل", "حمّل التطبيق", "تحميل المرفق",
            "لا تخبر أحد", "لا تخبر أحداً", "بسرية تامة",
            # Gulf dialect
            "دخل على الرابط", "اضغط هنا",
        ),
        arabizi=(
            "edghat", "eftah el rabet", "3ala el rabet", "7adeth bayanatak", "arsel", "ersel",
            "dakhel 3ala el rabet",
        ),
    ),
    PatternCategory(
        code="prize_or_job_lure",
        name="Prize or job lures",
        weight=20,
        explanation="It promises an unexpected prize, reward or job, a common lure for fees or personal data.",
        english=(
            "you have won", "you've won", "winner", "lottery", "prize", "claim your reward",
            "free gift", "job offer", "work from home", "earn up to", "daily income", "guaranteed profit",
            "investment opportunity", "selected to receive",
        ),
        arabic=(
            "فزت", "ربحت", "فائز", "جائزة", "السحب على", "هدية مجانية", "عرض وظيفي", "فرصة عمل",
            "وظيفة براتب", "عمل من المنزل", "دخل يومي", "دخل إضافي", "أرباح مضمونة", "ربح مضمون",
            "فرصة استثمارية", "تم اختيارك",
            # Gulf dialect
            "كسبت",
        ),
        arabizi=("fizt", "fozt", "rbe7t", "rba7t", "kasabt", "ja2iza", "jaeza", "jayza"),
    ),
    PatternCategory(
        code="impersonation",
        name="Impersonation indicators",
        weight=10,
        explanation=(
            "It names a bank, government service or delivery company. Impersonation messages rely on "
            "trusted names; naming one is not proof the message came from it."
        ),
        english=(
            "customs", "post office", "courier", "delivery attempt", "your parcel", "your package",
            "your shipment", "ministry", "government portal", "it department", "help desk", "support team",
            "security team", "fraud department", "absher", "nafath", "tawakkalna", "aramex", "smsa",
            "saudi post", "dhl", "fedex", "usps", "paypal", "amazon", "apple id", "netflix", "al rajhi",
            "alrajhi", "stc", "zatca", "emirates nbd",
        ),
        arabic=(
            # "أبشر" alone is also an everyday Gulf reply ("consider it done"),
            # so only phrases that name the platform are listed.
            "منصة أبشر", "أبشر أفراد", "في أبشر", "عبر أبشر", "منصة نفاذ", "نفاذ الوطني", "توكلنا",
            "البريد السعودي", "أرامكس", "سمسا", "الراجحي", "البنك الأهلي", "الأهلي السعودي",
            "إس تي سي", "وزارة", "الجوازات", "إدارة المرور", "الجمارك", "هيئة الزكاة",
            "البنك المركزي", "الدعم الفني", "خدمة العملاء", "فريق الأمن", "شركة الشحن", "شحنة",
            "طرد",
        ),
    ),
)

# Category name -> terms, as before the categories carried codes and weights.
BEHAVIOR_PATTERN_TERMS: dict[str, tuple[str, ...]] = {category.name: category.terms for category in PATTERN_CATEGORIES}

_CATEGORY_TERMS: tuple[tuple[PatternCategory, tuple[_CompiledTerm, ...]], ...] = tuple(
    (category, _compile_terms(category.terms)) for category in PATTERN_CATEGORIES
)
ARABIZI_TERMS: frozenset[str] = frozenset(term for category in PATTERN_CATEGORIES for term in category.arabizi)


def analyze_message(message: str) -> tuple[int, list[str]]:
    """Return the weighted keyword score and warning words found.

    This function performs keyword-based threat detection by matching dangerous
    terms in the message against a pre-defined dictionary with severity weights.

    Args:
        message: The text to analyze for phishing keywords.

    Returns:
        A tuple of (total_score, matched_keywords) where:
          - total_score: Sum of severity weights for all matched keywords (0-100+)
          - matched_keywords: List of keywords found in the message

    Example:
        >>> score, keywords = analyze_message("Please verify your password")
        >>> assert "password" in keywords
        >>> assert "verify" in keywords
        >>> assert score >= 35  # password (20) + verify (15)

    Note:
        - Matching runs on normalised text (see ``normalize_text``)
        - Keywords are only matched as whole words, not as substrings;
          Arabic keywords may carry attached prefixes and suffixes
        - Score is cumulative across all matched keywords
    """
    matches = _matched_terms(normalize_text(message), _KEYWORD_TERMS)
    return sum(DANGEROUS_WORDS[word] for word in matches), matches


def detect_language(message: str, matched_terms: list[str] | tuple[str, ...] = ()) -> str:
    """Classify the message's script mix: ``ar``, ``en``, ``mixed``, ``arabizi`` or ``unknown``.

    Letters inside URLs and domains are ignored. ``en`` means Latin script
    with no Arabizi term found; the Latin-script lexicons are English, so
    other Latin-script languages are analysed only through those terms.
    ``arabizi`` means Latin script in which an Arabizi lexicon term matched.
    """
    text = _without_urls(normalize_text(message))
    arabic = len(_ARABIC_LETTER.findall(text))
    latin = len(_LATIN_LETTER.findall(text))
    if arabic + latin == 0:
        return "unknown"
    share = arabic / (arabic + latin)
    if share >= 0.85:
        return "ar"
    if share <= 0.15:
        return "arabizi" if any(term in ARABIZI_TERMS for term in matched_terms) else "en"
    return "mixed"


_DOMAIN_LIKE = re.compile(r"\.[a-z]{2,}")


def _without_urls(text: str) -> str:
    """Drop whitespace-separated tokens that look like URLs or domains (linear time)."""
    return " ".join(
        token for token in text.split(" ")
        if not ("://" in token or token.startswith("www.") or _DOMAIN_LIKE.search(token))
    )


def analyze_behavior_patterns(message: str) -> dict[str, object]:
    """Categorize message terms into social-engineering behavior patterns.

    Args:
        message: The text to analyze for behavioral patterns.

    Returns:
        A dictionary containing:
          - "score": 0-100, the sum of the weights of the active categories
          - "level": Risk level mapped from score (LOW/MEDIUM/HIGH)
          - "signals": Dict mapping category name to detected terms in that category
          - "categories": the active categories, in lexicon order, each as
            {"code", "name", "weight", "terms", "explanation"}
          - "explanation": Human-readable summary of detected tactics
          - "language": see ``detect_language``

    Example:
        >>> result = analyze_behavior_patterns("URGENT: verify your password now!")
        >>> assert "Urgency tactics" in result["signals"]
        >>> assert "Credential requests" in result["signals"]
    """
    normalized = normalize_text(message)
    categories: list[dict[str, object]] = []
    for category, compiled in _CATEGORY_TERMS:
        terms = _matched_terms(normalized, compiled)
        if terms:
            categories.append({
                "code": category.code,
                "name": category.name,
                "weight": category.weight,
                "terms": terms,
                "explanation": category.explanation,
            })

    score = min(sum(int(category["weight"]) for category in categories), 100)
    explanation = " ".join(str(category["explanation"]) for category in categories) or (
        "No common phishing tone or social-engineering patterns were detected."
    )
    matched = [term for category in categories for term in category["terms"]]  # type: ignore[union-attr]

    return {
        "score": score,
        "level": risk_level(score),
        "signals": {str(category["name"]): list(category["terms"]) for category in categories},  # type: ignore[call-overload]
        "categories": categories,
        "explanation": explanation,
        "language": detect_language(message, matched),
    }


# Each recommendation has a stable code so a client can show it in the
# reader's language; the English text stays in the result for API clients.
RECOMMENDATIONS: dict[str, str] = {
    "avoid_suspicious_links": "Do not click suspicious links.",
    "verify_sender_independently": (
        "Verify the sender independently using a trusted channel \u2014 not by replying to the message."
    ),
    "never_share_codes": "Never share passwords, passcodes, or one-time codes.",
    "contact_official_channel": "Contact the official organization directly through its known website or app.",
    "type_official_address": (
        "Open the official website by typing its address yourself instead of using the message link."
    ),
    "pause_on_threats": "Pause before reacting to threats of suspension, fraud, or account closure.",
    "confirm_payment_by_phone": (
        "Confirm any payment or transfer request by phone, using a number you already know is correct."
    ),
    "check_entity_official_app": (
        "If the message claims to come from a bank, government service or courier, check your account "
        "in that organization's official app instead."
    ),
    "distrust_unexpected_prizes": (
        "Be skeptical of unexpected prizes, rewards or job offers, especially ones that ask for a fee or "
        "personal details."
    ),
    "stay_cautious_unexpected": "Treat unexpected messages cautiously even when no checklist signal is found.",
}


def recommendation_codes(
    keyword_matches: list[str],
    url_results: list[dict[str, object]],
    pattern_analysis: dict[str, object],
) -> list[str]:
    """Return the codes of the practical next steps for this analysis."""
    signals = pattern_analysis["signals"]
    codes = [
        "avoid_suspicious_links",
        "verify_sender_independently",
        "never_share_codes",
        "contact_official_channel",
    ]
    if url_results and any(result["reasons"] for result in url_results):
        codes.append("type_official_address")
    if "Fear tactics" in signals:  # type: ignore[operator]
        codes.append("pause_on_threats")
    if "Financial requests" in signals:  # type: ignore[operator]
        codes.append("confirm_payment_by_phone")
    if "Impersonation indicators" in signals:  # type: ignore[operator]
        codes.append("check_entity_official_app")
    if "Prize or job lures" in signals:  # type: ignore[operator]
        codes.append("distrust_unexpected_prizes")
    if not keyword_matches and not url_results:
        codes.append("stay_cautious_unexpected")
    return codes


def build_recommendations(
    keyword_matches: list[str],
    url_results: list[dict[str, object]],
    pattern_analysis: dict[str, object],
) -> list[str]:
    """Return practical next steps based on the analysis."""
    return [RECOMMENDATIONS[code] for code in recommendation_codes(keyword_matches, url_results, pattern_analysis)]
