"""Layers B and C: what the message asks for, and how it pushes.

The message is read as combinations, not keywords:

  * a **request** is an action (send, enter, verify, pay, transfer, buy,
    open, install) applied to an object (a one-time code, a password, card
    or bank details, an identity number, personal data, gift cards) in the
    same sentence or the one before. "Verify" alone, or "code" alone, is
    not a request;
  * an action preceded by a negation ("لا تشاركه", "never share", "we will
    never ask") is **protective advice**, not a request; one reported as
    done ("تم تحديث بياناتك", "has been updated") is a notification;
  * **claims** are the organisations and roles the message speaks as or
    about (a brand from the dataset, "customer service", a ministry);
  * **techniques** are the pressure around the request: urgency and
    deadlines, threats of loss or legal action, rewards, secrecy,
    isolation, a new number, a "sent by mistake" pretext, a family emergency.

Each finding becomes an ``Evidence`` item with the exact original text it
rests on. Requests and techniques on their own are mostly weak; the
correlation layer (``correlation.py``) decides what their combination with
each other, with the claimed sender and with the links means.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from dataclasses import dataclass, field, replace
from functools import lru_cache

from app.engine import lexicon
from app.engine.brands import Brand, catalog
from app.engine.evidence import Evidence
from app.engine.matcher import Term, compile_term, find_spans
from app.engine.normalize import fold
from app.engine.text import TextAnalysis

MAX_HITS_PER_TERM = 10
EVIDENCE_LIMIT = 200


@dataclass(frozen=True)
class Hit:
    kind: str           # action, object or cue
    concept: str
    term: str           # the lexicon entry
    text: str           # the original characters
    start: int          # original range
    end: int
    norm_start: int     # folded range
    norm_end: int
    sentence: int
    negated: bool = False    # "لا تشاركه", "never share"
    completed: bool = False  # "تم تحديث", "has been updated"
    reported: bool = False   # "scam messages ask you to verify ..." (described, not asked)

    @property
    def active(self) -> bool:
        return not self.negated and not self.completed and not self.reported


@dataclass(frozen=True)
class Request:
    code: str            # credential_request, personal_data_request, payment_request, ...
    action: Hit
    obj: Hit | None
    text: str            # original text from the action to the object
    detail: str = ""     # the object concept (otp, card, ...) or the amount


@dataclass(frozen=True)
class Claim:
    kind: str            # brand, authority, government
    text: str
    start: int
    end: int
    brand: Brand | None = None
    as_sender: bool = False   # in the opening of the message ("البنك الأهلي: ...", "it's your CEO")

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "text": self.text,
            "brand": self.brand.id if self.brand else None,
            "brand_name": self.brand.name if self.brand else None,
            "brand_name_ar": self.brand.name_ar if self.brand else None,
            "category": self.brand.category if self.brand else None,
            "as_sender": self.as_sender,
        }


@dataclass
class Linguistics:
    hits: tuple[Hit, ...]
    requests: tuple[Request, ...]
    protective: tuple[Hit, ...]
    claims: tuple[Claim, ...]
    deadlines: tuple[tuple[str, int, int], ...]
    evidence: list[Evidence] = field(default_factory=list)

    def cue(self, concept: str) -> list[Hit]:
        return [hit for hit in self.hits if hit.kind == "cue" and hit.concept == concept]

    def has(self, concept: str) -> bool:
        return any(hit.concept == concept for hit in self.hits)

    def requests_of(self, *codes: str) -> list[Request]:
        return [request for request in self.requests if request.code in codes]

    def sender_brands(self) -> list[Brand]:
        """Organisations the message speaks for (not a channel such as WhatsApp)."""
        brands: list[Brand] = []
        for claim in self.claims:
            if claim.brand is not None and claim.brand.role != "channel" and claim.brand not in brands:
                brands.append(claim.brand)
        return brands


# ---------------------------------------------------------------------------
# Lexicon compilation and matching
# ---------------------------------------------------------------------------


@lru_cache(maxsize=1)
def _compiled() -> tuple[tuple[str, str, Term], ...]:
    entries: list[tuple[str, str, Term]] = []
    for kind, table in (("action", lexicon.ACTIONS), ("object", lexicon.OBJECTS), ("cue", lexicon.CUES)):
        for concept, terms in table.items():
            seen: set[str] = set()
            for text in terms:
                term = compile_term(text)
                if term.body and term.body not in seen:
                    seen.add(term.body)
                    entries.append((kind, concept, term))
    return tuple(entries)


def _alternation(words: tuple[str, ...]) -> str:
    folded = sorted({fold(word) for word in words}, key=len, reverse=True)
    return "|".join(re.escape(word) for word in folded)


_NEGATED = re.compile(rf"(?:^|[^\w'])[وف]?(?:{_alternation(lexicon.NEGATORS)})(?:\s+[\w']+){{0,2}}\s*$")
_CONDITIONAL = re.compile(rf"(?:^|[^\w'])[وف]?(?:{_alternation(lexicon.CONDITIONALS)})\s+(?:[\w']+\s+){{0,1}}$")
_COMPLETED = re.compile(rf"(?:^|[^\w'])[وف]?(?:{_alternation(lexicon.COMPLETED)})(?:\s+[\w']+){{0,1}}\s*$")
_REPORTED = re.compile(rf"(?:^|[^\w'])(?:{_alternation(lexicon.REPORTING_VERBS)})(?![\w])")
_DEADLINE = re.compile(lexicon.DEADLINE_PATTERN)
_ME_AFTER = re.compile(r"^\s{0,2}(?:لي|li|me|to me|for me|علي)(?![\w])")


def _negated(window: str) -> bool:
    match = _NEGATED.search(window)
    if not match:
        return False
    # "if you do not update ..." / "إذا ما ..." is a condition: the action is still asked for.
    return not _CONDITIONAL.search(window[:match.start() + 1])


def _swallowed_by(hit: Hit, other: Hit) -> bool:
    """Whether ``other`` (longer, containing ``hit``) makes ``hit`` a misreading."""
    if other.kind == hit.kind:
        # "code" inside "verification code"; two cues only within one concept, so
        # "التوصيل" (delivery) inside "رسوم التوصيل" (fee) keeps both readings.
        return hit.kind != "cue" or other.concept == hit.concept
    if hit.kind == "action":
        return other.concept != "link"   # "التحقق" inside "رمز التحقق"
    if hit.kind == "cue":
        return other.kind == "object"     # "المرور" (traffic police) inside "كلمة المرور"
    return False


def _resolve_overlaps(hits: list[Hit]) -> list[Hit]:
    """Remove duplicate hits and hits that are part of a longer, different reading."""
    unique: dict[tuple[str, str, int, int], Hit] = {}
    for hit in hits:
        unique.setdefault((hit.kind, hit.concept, hit.norm_start, hit.norm_end), hit)
    hits = list(unique.values())
    kept: list[Hit] = []
    for hit in hits:
        length = hit.norm_end - hit.norm_start
        if not any(
            other is not hit and other.norm_start <= hit.norm_start and hit.norm_end <= other.norm_end
            and other.norm_end - other.norm_start > length and _swallowed_by(hit, other)
            for other in hits
        ):
            kept.append(hit)
    return kept


def find_hits(analysis: TextAnalysis) -> list[Hit]:
    text = analysis.text
    sentence_starts = [sentence.span.norm_start for sentence in analysis.sentences]

    def sentence_of(index: int) -> int:
        return max(0, bisect_right(sentence_starts, index) - 1)

    raw: list[Hit] = []
    for kind, concept, term in _compiled():
        for norm_start, norm_end in find_spans(text, term, limit=MAX_HITS_PER_TERM):
            start, end = analysis.normalized.original_span(norm_start, norm_end)
            raw.append(Hit(kind, concept, term.text, analysis.original[start:end], start, end,
                           norm_start, norm_end, sentence_of(norm_start)))
    hits = _resolve_overlaps(raw)

    about_scams = {hit.sentence for hit in hits if hit.kind == "cue" and hit.concept == "awareness"}
    resolved: list[Hit] = []
    for hit in hits:
        if hit.kind == "action":
            sentence_start = sentence_starts[hit.sentence] if sentence_starts else 0
            window = text[max(sentence_start, hit.norm_start - 48):hit.norm_start]
            negated = _negated(window)
            completed = not negated and bool(_COMPLETED.search(window))
            # In a sentence about scams, everything after "they ask you to" is described:
            # "scammers ask you to confirm your password or send a code".
            reported = hit.sentence in about_scams and bool(_REPORTED.search(text[sentence_start:hit.norm_start]))
            if negated or completed or reported:
                hit = replace(hit, negated=negated, completed=completed, reported=reported)
        resolved.append(hit)
    resolved.sort(key=lambda hit: (hit.norm_start, hit.norm_end))
    return resolved


# ---------------------------------------------------------------------------
# Requests, protective advice and claims
# ---------------------------------------------------------------------------

REQUEST_ACTIONS = {"send", "enter", "verify"}


def _span_text(analysis: TextAnalysis, first: Hit, second: Hit | None) -> str:
    if second is None:
        return first.text
    start, end = min(first.start, second.start), max(first.end, second.end)
    text = analysis.original[start:end]
    return text if len(text) <= EVIDENCE_LIMIT else f"{first.text} … {second.text}"


def _near(hit: Hit, candidates: list[Hit]) -> Hit | None:
    """The closest candidate in the same sentence, else in the sentence before."""
    same = [other for other in candidates if other.sentence == hit.sentence]
    previous = [other for other in candidates if other.sentence == hit.sentence - 1]
    pool = same or previous
    if not pool:
        return None
    return min(pool, key=lambda other: abs(other.norm_start - hit.norm_start))


def find_requests(analysis: TextAnalysis, hits: list[Hit]) -> list[Request]:
    actions = [hit for hit in hits if hit.kind == "action" and hit.active]
    objects = [hit for hit in hits if hit.kind == "object"]
    sensitive = [hit for hit in objects if hit.concept in lexicon.SENSITIVE_OBJECTS]
    personal = [hit for hit in objects if hit.concept == "personal_data"]
    account = [hit for hit in hits if hit.kind == "cue" and hit.concept == "account"]
    gift_cards = [hit for hit in objects if hit.concept == "gift_card"]
    remote_tools = [hit for hit in objects if hit.concept == "remote_tool"]
    cues = {hit.concept for hit in hits if hit.kind == "cue"}
    entity_kinds = {entity.kind for entity in analysis.entities}
    url_sentences = {
        bisect_right([s.span.start for s in analysis.sentences], start) - 1 for start, _ in analysis.url_spans
    }
    link_sentences = url_sentences | {hit.sentence for hit in hits if hit.concept == "link"}
    has_link = bool(analysis.urls) or bool(analysis.anchors)

    requests: list[Request] = []
    for action in actions:
        concept = action.concept
        if concept in REQUEST_ACTIONS:
            target = _near(action, sensitive)
            if target is not None:
                requests.append(Request("credential_request", action, target, _span_text(analysis, action, target),
                                        target.concept))
                continue
            target = _near(action, personal) or (_near(action, account) if concept == "verify" and has_link else None)
            if target is not None:
                requests.append(Request("personal_data_request", action, target, _span_text(analysis, action, target),
                                        target.concept))
                continue
        if concept in ("buy", "send") and (target := _near(action, gift_cards)) is not None:
            requests.append(Request("gift_card_request", action, target, _span_text(analysis, action, target)))
            continue
        if concept == "transfer":
            after = analysis.text[action.norm_end:action.norm_end + 12]
            if ({"amount", "iban"} & entity_kinds) or _ME_AFTER.match(after) or "bank_account" in {o.concept for o in objects}:
                requests.append(Request("money_transfer_request", action, None, action.text))
                continue
            if "fee" in cues:
                requests.append(Request("payment_request", action, None, action.text, "fee"))
                continue
        if concept == "pay" and ({"fee", "fine", "subscription"} & cues or "amount" in entity_kinds or has_link):
            requests.append(Request("payment_request", action, None, action.text))
            continue
        if concept == "install" and (remote_tools or "التطبيق" in action.term or "app" in action.term):
            requests.append(Request("install_request", action, remote_tools[0] if remote_tools else None,
                                    action.text, "remote_tool" if remote_tools else "app"))
            continue
        if concept in ("open_link", "enter") and action.sentence in link_sentences:
            requests.append(Request("link_action_request", action, None, action.text))
            continue
        if concept == "contact" and "channel_switch" in cues:
            requests.append(Request("contact_request", action, None, action.text))
    for tool in remote_tools:
        if not any(request.code == "install_request" for request in requests):
            requests.append(Request("install_request", tool, tool, tool.text, "remote_tool"))
    # One request per action word (several lexicon forms can match the same word).
    unique: dict[tuple[str, int], Request] = {}
    for request in requests:
        unique.setdefault((request.code, request.action.norm_start), request)
    return list(unique.values())


def find_protective(hits: list[Hit]) -> list[Hit]:
    """Negated actions: "do not share it", "we will never ask for", "لا تضغط على الروابط"."""
    return [hit for hit in hits if hit.kind == "action" and hit.negated
            and hit.concept in ("send", "ask", "enter", "open_link", "transfer", "pay", "contact")]


def find_claims(analysis: TextAnalysis, hits: list[Hit]) -> list[Claim]:
    opening_end = analysis.sentences[0].span.end if analysis.sentences else len(analysis.original)
    opening_end = max(opening_end, min(len(analysis.original), 60))
    excluded = tuple(analysis.url_spans) + tuple((entity.start, entity.end) for entity in analysis.entities_of("email"))
    claims: list[Claim] = []
    for mention in catalog().find_mentions(analysis.text, analysis.original, analysis.normalized.original_span, excluded):
        kind = "government" if mention.brand.category == "government" else "brand"
        claims.append(Claim(kind, mention.text, mention.start, mention.end, mention.brand, mention.start < opening_end))
    brand_spans = [(claim.start, claim.end) for claim in claims]
    for hit in hits:
        if hit.kind == "cue" and hit.concept in ("authority_role", "government"):
            if any(hit.start < end and start < hit.end for start, end in brand_spans):
                continue  # a word inside an organisation's name ("هيئة الزكاة والضريبة")
            kind = "authority" if hit.concept == "authority_role" else "government"
            claims.append(Claim(kind, hit.text, hit.start, hit.end, None, hit.start < opening_end))
    claims.sort(key=lambda claim: claim.start)
    return claims


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

# code -> (category, severity, strength or None)
RULES: dict[str, tuple[str, str, float | None]] = {
    "credential_request": ("credential_harvesting", "high", None),
    "personal_data_request": ("credential_harvesting", "medium", 0.25),
    "payment_request": ("financial_manipulation", "low", None),
    "money_transfer_request": ("financial_manipulation", "medium", None),
    "gift_card_request": ("financial_manipulation", "high", None),
    "install_request": ("message_intent", "medium", None),
    "remote_access_request": ("message_intent", "high", None),
    "link_action_request": ("message_intent", "info", None),
    "contact_request": ("social_engineering", "low", None),
    "urgency": ("social_engineering", "low", None),
    "deadline": ("social_engineering", "low", 0.15),
    "threat_of_loss": ("social_engineering", "low", 0.15),
    "legal_threat": ("social_engineering", "medium", None),
    "reward_lure": ("social_engineering", "low", None),
    "job_or_investment_lure": ("social_engineering", "low", None),
    "secrecy_request": ("social_engineering", "medium", None),
    "isolation": ("social_engineering", "medium", 0.25),
    "channel_switch": ("social_engineering", "low", None),
    "new_number_claim": ("social_engineering", "medium", 0.25),
    "wrong_recipient_pretext": ("social_engineering", "low", None),
    "family_emergency": ("social_engineering", "medium", 0.25),
    "tech_support_scare": ("social_engineering", "low", None),
    "procedure_bypass": ("social_engineering", "medium", None),
    "security_alert_pretext": ("social_engineering", "info", None),
    "authority_claim": ("brand_impersonation", "info", None),
    "protective_advice": ("consistency", "medium", 0.35),
    "awareness_context": ("consistency", "high", 0.55),
    "official_channel_reference": ("consistency", "low", 0.20),
    "contradictory_instructions": ("contradiction", "high", None),
    "text_bidi_control": ("obfuscation", "high", None),
    "text_invisible_characters": ("obfuscation", "medium", 0.25),
    "text_mixed_script_word": ("obfuscation", "medium", None),
    "text_leetspeak": ("obfuscation", "medium", 0.25),
    "text_spaced_letters": ("obfuscation", "low", None),
}
MITIGATING = frozenset(("protective_advice", "awareness_context", "official_channel_reference"))
# Pressure techniques that describe one tactic count once between them.
GROUPS = {"urgency": "urgency", "deadline": "urgency", "threat_of_loss": "threat", "legal_threat": "threat",
          "new_number_claim": "channel_switch", "channel_switch": "channel_switch"}


def make(code: str, evidence: str, *, layer: str = "linguistic", reliability: str = "high",
         group: str | None = None, detail: dict[str, object] | None = None, strength: float | None = None) -> Evidence:
    category, severity, default = RULES[code]
    return Evidence(
        code=code, category=category, severity=severity, layer=layer, evidence=evidence[:EVIDENCE_LIMIT],
        group=group or GROUPS.get(code, code), polarity="mitigating" if code in MITIGATING else "risk",
        reliability=reliability, strength=strength if strength is not None else default, detail=detail or {},
    )


def _first(hits: list[Hit]) -> str:
    return hits[0].text if hits else ""


def build_evidence(analysis: TextAnalysis, result: Linguistics) -> list[Evidence]:
    items: list[Evidence] = []
    requests = list(result.requests)

    # -- requests -----------------------------------------------------------
    for code in ("credential_request", "personal_data_request", "gift_card_request", "money_transfer_request",
                 "payment_request", "contact_request", "link_action_request"):
        found = [request for request in requests if request.code == code]
        if found:
            items.append(make(code, found[0].text, detail={"object": found[0].detail, "count": len(found)}))
    installs = result.requests_of("install_request")
    if installs:
        remote = [request for request in installs if request.detail == "remote_tool"]
        if remote:
            items.append(make("remote_access_request", remote[0].text, group="install_request"))
        else:
            items.append(make("install_request", installs[0].text, reliability="medium"))

    # -- techniques ---------------------------------------------------------
    cue = result.cue
    if cue("urgency"):
        items.append(make("urgency", _first(cue("urgency"))))
    if result.deadlines:
        items.append(make("deadline", result.deadlines[0][0]))
    if cue("threat"):
        items.append(make("threat_of_loss", _first(cue("threat"))))
    if cue("legal"):
        items.append(make("legal_threat", _first(cue("legal"))))
    if cue("reward"):
        items.append(make("reward_lure", _first(cue("reward"))))
    if cue("job") or cue("investment"):
        items.append(make("job_or_investment_lure", _first(cue("job") or cue("investment"))))
    if cue("secrecy"):
        items.append(make("secrecy_request", _first(cue("secrecy"))))
    if cue("isolation"):
        items.append(make("isolation", _first(cue("isolation"))))
    new_number = [hit for hit in cue("channel_switch") if any(word in hit.term for word in ("رقمي", "number", "phone", "rgmi", "ra8mi"))]
    if new_number:
        items.append(make("new_number_claim", new_number[0].text))
    elif cue("channel_switch") and result.requests_of("contact_request"):
        items.append(make("channel_switch", _first(cue("channel_switch"))))
    if cue("wrong_pretext"):
        items.append(make("wrong_recipient_pretext", _first(cue("wrong_pretext"))))
    if cue("family") and (cue("distress") or result.requests_of("money_transfer_request")):
        items.append(make("family_emergency", _first(cue("family"))))
    if cue("tech_support"):
        items.append(make("tech_support_scare", _first(cue("tech_support"))))
    if cue("procedure_bypass"):
        items.append(make("procedure_bypass", _first(cue("procedure_bypass"))))
    if cue("login_alert"):
        items.append(make("security_alert_pretext", _first(cue("login_alert"))))
    authority = [claim for claim in result.claims if claim.kind in ("authority", "government") and claim.brand is None]
    if authority:
        items.append(make("authority_claim", authority[0].text))

    # -- protective content and its contradictions ------------------------------
    sensitive_asks = result.requests_of("credential_request", "gift_card_request", "money_transfer_request")
    if result.protective:
        if sensitive_asks:
            items.append(make("contradictory_instructions",
                              f"{result.protective[0].text} … {sensitive_asks[0].text}",
                              detail={"protective": result.protective[0].text, "request": sensitive_asks[0].text}))
        else:
            items.append(make("protective_advice", _protective_text(analysis, result.protective[0])))
    awareness = cue("awareness")
    asks_outward = result.requests_of("credential_request", "personal_data_request", "payment_request",
                                      "money_transfer_request", "gift_card_request", "install_request")
    if awareness and not asks_outward and (result.protective or len(awareness) >= 2):
        items.append(make("awareness_context", _first(awareness)))
    if cue("official_channel") and not analysis.urls and not asks_outward:
        items.append(make("official_channel_reference", _first(cue("official_channel"))))

    # -- disguised text (input layer) ----------------------------------------
    seen: set[str] = set()
    for finding in analysis.obfuscation:
        code = f"text_{finding.code}"
        if code in RULES and code not in seen:
            seen.add(code)
            shown = finding.text if not finding.decoded else f"{finding.text} → {finding.decoded}"
            items.append(make(code, shown, layer="input", group="text_obfuscation"))
    return items


def _protective_text(analysis: TextAnalysis, hit: Hit) -> str:
    sentence = analysis.sentences[hit.sentence] if hit.sentence < len(analysis.sentences) else None
    if sentence is not None and len(sentence.text) <= EVIDENCE_LIMIT:
        return sentence.text.strip()
    return hit.text


def analyze_language(analysis: TextAnalysis) -> Linguistics:
    hits = find_hits(analysis)
    deadlines: list[tuple[str, int, int]] = []
    for match in _DEADLINE.finditer(analysis.text):
        start, end = analysis.normalized.original_span(*match.span())
        deadlines.append((analysis.original[start:end], start, end))
        if len(deadlines) >= 5:
            break
    result = Linguistics(
        hits=tuple(hits),
        requests=tuple(find_requests(analysis, hits)),
        protective=tuple(find_protective(hits)),
        claims=tuple(find_claims(analysis, hits)),
        deadlines=tuple(deadlines),
    )
    result.evidence = build_evidence(analysis, result)
    return result
