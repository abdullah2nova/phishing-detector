"""Layer E: what the findings mean together.

The linguistic layer says what the message asks for and how it pushes; the
URL layer says where its links really go. This layer relates the two:

  * **sender against destination**: a message that speaks for a listed
    organisation (or a government body) but links outside its official
    domains -- or to a domain imitating it -- is the core of most
    impersonation phishing. Links that all go to the claimed sender's
    official domains count in the message's favour, but never cancel a
    request for codes, passwords or money;
  * **scenarios**: requests combined with their usual pretext -- a delivery
    problem with a fee, a fine with a payment link, a prize that needs
    data, a job that needs a fee, a code "sent by mistake", a relative on
    a new number who needs money, a security alert that asks for the code;
  * **pressure**: threats or deadlines attached to a request;
  * **contradictions**: link text that shows another address than the link.

Each correlation is one ``Evidence`` item. The URL findings of every link
are merged so that one kind of signal counts once across links, while a
safe official link never lowers the weight of a different, suspicious one.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.engine.brands import Brand, catalog
from app.engine.evidence import Evidence
from app.engine.linguistics import Linguistics
from app.engine.psl import split_hostname
from app.engine.text import TextAnalysis
from app.engine.urls import UrlInspection, normalize_url

# code -> (category, severity, strength or None)
RULES: dict[str, tuple[str, str, float | None]] = {
    "brand_link_mismatch": ("consistency", "high", None),
    "brand_link_imitation": ("brand_impersonation", "critical", None),
    "government_link_mismatch": ("consistency", "high", None),
    "impersonated_request": ("brand_impersonation", "high", None),
    "delivery_fee_lure": ("financial_manipulation", "high", None),
    "government_fine_lure": ("financial_manipulation", "high", None),
    "prize_lure": ("social_engineering", "high", None),
    "job_fee_lure": ("financial_manipulation", "high", None),
    "wrong_number_code": ("credential_harvesting", "critical", None),
    "family_transfer": ("financial_manipulation", "high", None),
    "pressure_to_act": ("social_engineering", "medium", None),
    "security_alert_request": ("credential_harvesting", "high", None),
    "tech_support_lure": ("social_engineering", "high", None),
    "deceptive_link_text": ("contradiction", "high", None),
    "mixed_link_destinations": ("consistency", "medium", None),
    "links_match_sender": ("consistency", "medium", 0.35),
}
MITIGATING = frozenset(("links_match_sender",))
SECRET_REQUESTS = ("credential_request", "gift_card_request", "money_transfer_request")
OUTWARD_REQUESTS = ("credential_request", "personal_data_request", "payment_request", "money_transfer_request",
                    "gift_card_request", "install_request", "link_action_request")
# A URL counts as suspicious at message level from this URL score.
SUSPICIOUS_URL_SCORE = 20


def make(code: str, evidence: str, *, group: str | None = None, url: str | None = None,
         reliability: str = "high", strength: float | None = None, detail: dict[str, object] | None = None) -> Evidence:
    category, severity, default = RULES[code]
    return Evidence(
        code=code, category=category, severity=severity, layer="correlation", evidence=evidence[:240],
        group=group or code, polarity="mitigating" if code in MITIGATING else "risk", reliability=reliability,
        strength=strength if strength is not None else default, url=url, detail=detail or {},
    )


@dataclass
class LinkVerdict:
    """How one link relates to the claimed sender (for the per-URL output)."""

    url: str
    consistency: str          # official, matches_claimed_sender, differs_from_claimed_sender,
                              # imitates_claimed_sender, not_government, no_claim
    claimed: list[str] = field(default_factory=list)  # ids of the organisations the message speaks for


def _url_is_suspicious(inspection: UrlInspection) -> bool:
    return inspection.scored.score >= SUSPICIOUS_URL_SCORE


def merge_url_evidence(inspections: list[UrlInspection]) -> list[Evidence]:
    """URL findings at message level: one group per kind of signal across links
    (several links with "login" in them are one signal), brand findings per
    destination, and no mitigation from official links (handled by correlation)."""
    merged: list[Evidence] = []
    for inspection in inspections:
        if inspection.brand.status == "official" and not _url_is_suspicious(inspection):
            continue  # a clean official link contributes nothing on its own
        for item in inspection.evidence:
            if item.polarity != "risk" or item.effective <= 0:
                continue
            group = item.key if item.key.startswith("brand_") else f"url:{item.key}"
            merged.append(item.with_(group=group))
    return merged


def _claimed_brands(language: Linguistics) -> list[Brand]:
    return language.sender_brands()


def _government_claim(language: Linguistics) -> bool:
    return any(claim.kind == "government" for claim in language.claims)


def _relate_links(language: Linguistics, inspections: list[UrlInspection]) -> tuple[list[Evidence], list[LinkVerdict]]:
    items: list[Evidence] = []
    verdicts: list[LinkVerdict] = []
    brands = _claimed_brands(language)
    claimed_ids = [brand.id for brand in brands]
    government = _government_claim(language)
    domain_owners = catalog()
    official_links = 0
    suspicious_links = 0

    for inspection in inspections:
        host = inspection.parts.hostname
        relation = inspection.brand
        registrable = inspection.registrable_domain or host or inspection.url
        group = f"brand_destination:{registrable}"
        is_official = relation.status == "official"
        official_for_claim = any(brand.is_official(host) for brand in brands) if host else False
        is_government_host = bool(host) and domain_owners.is_government_host(host)

        if is_official and not inspection.embedded:
            official_links += 1
        if _url_is_suspicious(inspection):
            suspicious_links += 1

        if not brands and not government:
            verdicts.append(LinkVerdict(inspection.url, "official" if is_official else "no_claim"))
            continue
        if official_for_claim or (government and is_government_host and not brands):
            verdicts.append(LinkVerdict(inspection.url, "matches_claimed_sender", claimed_ids))
            continue
        imitated = relation.brand if relation.status == "imitation" else None
        if imitated is not None and (imitated.id in claimed_ids or (government and imitated.category == "government")):
            verdicts.append(LinkVerdict(inspection.url, "imitates_claimed_sender", claimed_ids))
            items.append(make("brand_link_imitation", f"{imitated.name} → {registrable}", group=group,
                              url=inspection.url, detail={"brand": imitated.id, "domain": registrable}))
            continue
        if brands:
            verdicts.append(LinkVerdict(inspection.url, "differs_from_claimed_sender", claimed_ids))
            # A shortener or an unknown domain is not proof of deceit: organisations use
            # marketing domains too. Medium reliability keeps this short of a verdict alone.
            items.append(make("brand_link_mismatch", f"{brands[0].name} → {registrable}", group=group,
                              url=inspection.url, reliability="medium",
                              detail={"brand": brands[0].id, "domain": registrable}))
        elif government and not is_government_host:
            verdicts.append(LinkVerdict(inspection.url, "not_government", claimed_ids))
            items.append(make("government_link_mismatch", registrable, group=group, url=inspection.url,
                              reliability="medium", detail={"domain": registrable}))
        else:
            verdicts.append(LinkVerdict(inspection.url, "no_claim", claimed_ids))

    if official_links and suspicious_links:
        items.append(make("mixed_link_destinations", f"{official_links} official, {suspicious_links} other"))
    secret_asked = bool(language.requests_of(*SECRET_REQUESTS))
    if inspections and official_links == len(inspections) and not secret_asked and not suspicious_links:
        items.append(make("links_match_sender", ", ".join(sorted({i.registrable_domain or "" for i in inspections}))))
    return items, verdicts


def _anchor_contradictions(analysis: TextAnalysis) -> list[Evidence]:
    """<a href="evil">bank.com</a> and [bank.com](evil): the shown address is not the destination."""
    items: list[Evidence] = []
    for shown, href in analysis.anchors:
        shown_text = shown.strip()
        if "." not in shown_text or " " in shown_text or len(shown_text) > 253:
            continue
        shown_host = normalize_url(shown_text).ascii_hostname
        real_host = normalize_url(href).ascii_hostname
        if not shown_host or not real_host:
            continue
        shown_domain = split_hostname(shown_host).registrable_domain
        real_domain = split_hostname(real_host).registrable_domain
        if shown_domain and real_domain and shown_domain != real_domain:
            items.append(make("deceptive_link_text", f"{shown_text} → {real_host}", url=href,
                              detail={"shown": shown_domain, "actual": real_domain}))
            break
    return items


def _scenarios(analysis: TextAnalysis, language: Linguistics, inspections: list[UrlInspection]) -> list[Evidence]:
    items: list[Evidence] = []
    cue = language.has
    requests = language.requests_of
    has_link = bool(inspections) or bool(language.requests_of("link_action_request"))
    suspicious_link = any(_url_is_suspicious(inspection) for inspection in inspections)
    unofficial_link = any(inspection.brand.status != "official" for inspection in inspections)
    claims = [claim for claim in language.claims if claim.kind in ("brand", "authority", "government")]
    claimed_sender = [claim for claim in claims if claim.brand is None or claim.brand.role != "channel"]

    credentials = requests("credential_request")
    personal = requests("personal_data_request")
    payment = requests("payment_request")
    transfer = requests("money_transfer_request")

    def first_text(*groups: list) -> str:
        for group in groups:
            if group:
                return group[0].text
        return ""

    # Secrets requested in an organisation's or authority's name.
    if credentials and claimed_sender:
        items.append(make("impersonated_request", f"{claimed_sender[0].text} … {credentials[0].text}"))

    # Delivery problem + fee or payment (scenario B).
    delivery = cue("delivery") and (payment or cue("fee")) and (cue("delivery_problem") or has_link or credentials)
    if delivery:
        strength = None if (unofficial_link or credentials or not inspections) else 0.30
        items.append(make("delivery_fee_lure", first_text(payment, language.cue("fee"), language.cue("delivery")),
                          strength=strength))

    # Fine or legal action to settle through the message (scenario C).
    # "Unpaid" alone is not a fine: a courier's customs fee is owed money too.
    fine_or_legal = cue("fine") or cue("legal")
    government = any(claim.kind == "government" for claim in language.claims)
    official_context = government or cue("legal") or not delivery
    if fine_or_legal and (payment or (has_link and unofficial_link) or credentials) and official_context:
        items.append(make("government_fine_lure", first_text(language.cue("fine"), language.cue("legal"), payment)))

    # Prize or refund that needs data, a fee or a link.
    if cue("reward") and (credentials or personal or payment or cue("fee") or (has_link and unofficial_link)):
        items.append(make("prize_lure", first_text(language.cue("reward"))))

    # Income that needs paying first.
    if (cue("job") or cue("investment")) and (payment or transfer or cue("fee")):
        items.append(make("job_fee_lure", first_text(language.cue("job"), language.cue("investment"))))

    # A code "sent by mistake".
    if cue("wrong_pretext") and any(request.detail == "otp" for request in credentials):
        items.append(make("wrong_number_code", f"{language.cue('wrong_pretext')[0].text} … {credentials[0].text}"))

    # A relative in need, or on a new number, asking for money.
    family = [item for item in language.evidence if item.code in ("family_emergency", "new_number_claim")]
    if transfer and (family or cue("secrecy")):
        items.append(make("family_transfer", transfer[0].text))

    # A security alert used to ask for the code or the data.
    if cue("login_alert") and (credentials or personal):
        items.append(make("security_alert_request", first_text(language.cue("login_alert"))))

    # Fake technical support.
    if cue("tech_support") and (requests("install_request") or requests("contact_request") or payment or cue("contact")):
        items.append(make("tech_support_lure", first_text(language.cue("tech_support"))))

    # Threats or deadlines attached to a request.
    pressure = language.cue("threat") or language.cue("legal") or language.cue("urgency") or list(language.deadlines)
    asks = [request for request in language.requests if request.code in OUTWARD_REQUESTS]
    if pressure and asks and (credentials or personal or payment or transfer or suspicious_link or unofficial_link):
        shown = pressure[0][0] if isinstance(pressure[0], tuple) else pressure[0].text
        items.append(make("pressure_to_act", f"{shown} … {asks[0].text}"))
    return items


@dataclass
class Correlation:
    evidence: list[Evidence]
    url_evidence: list[Evidence]
    links: list[LinkVerdict]


def correlate(analysis: TextAnalysis, language: Linguistics, inspections: list[UrlInspection]) -> Correlation:
    link_items, verdicts = _relate_links(language, inspections)
    items = link_items + _anchor_contradictions(analysis) + _scenarios(analysis, language, inspections)
    return Correlation(evidence=items, url_evidence=merge_url_evidence(inspections), links=verdicts)
