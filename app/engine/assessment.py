"""Layer F: the explainable assessment of one message.

``assess`` runs every layer -- input analysis, the linguistic and
social-engineering reading, static inspection of every link, and the
correlation between them -- and scores the combined evidence
(``evidence.py``). The result says:

  * the risk level (LOW, MEDIUM, HIGH, CRITICAL) and score, and separately
    how well the evidence supports it (confidence);
  * the state: indicators found, only weak ones, none clear, or too little
    content to judge. A low score is never presented as proof of safety;
  * what the message wants, what it asks the reader to do and which
    techniques it uses, with the exact text each finding rests on;
  * for every link: its parts (scheme, host, registrable domain,
    subdomains), how it relates to the organisation the message speaks
    for, and its findings;
  * practical recommendations in English and Arabic, and the language to
    show them in (the message's).

Everything runs locally and deterministically: no network access, no model.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.engine import catalog as text
from app.engine.brands import catalog as brand_catalog
from app.engine.correlation import Correlation, correlate
from app.engine.evidence import Confidence, Evidence, Scored, confidence, score_evidence
from app.engine.lexicon import LEXICON_VERSION
from app.engine.linguistics import Linguistics, analyze_language
from app.engine.psl import default_list
from app.engine.text import TextAnalysis, analyze_text
from app.engine.urls import UrlInspection, inspect_url

ENGINE_VERSION = "intel-v1"
SUPPORTED_LANGUAGES = frozenset(("ar", "en", "arabizi", "mixed"))
MAX_LISTED_EVIDENCE = 40

GOAL_OF_REQUEST = {
    "credential_request": "credentials",
    "personal_data_request": "personal_data",
    "gift_card_request": "gift_cards",
    "money_transfer_request": "money_transfer",
    "payment_request": "payment",
    "link_action_request": "visit_link",
    "contact_request": "contact",
}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Intelligence:
    analysis: TextAnalysis
    language: Linguistics
    inspections: list[UrlInspection]
    correlation: Correlation
    evidence: list[Evidence]
    scored: Scored
    confidence: Confidence
    state: str
    limitations: list[str] = field(default_factory=list)

    @property
    def score(self) -> int:
        return self.scored.score

    @property
    def level(self) -> str:
        return self.scored.level

    @property
    def display_language(self) -> str:
        profile = self.analysis.language
        if profile.code in ("ar", "arabizi"):
            return "ar"
        if profile.code == "mixed":
            return "ar" if profile.shares.get("arabic", 0) >= 0.35 else "en"
        return "en"

    # -- parts of the output ----------------------------------------------------

    def goals(self) -> list[str]:
        goals: list[str] = []
        for request in self.language.requests:
            if request.code == "install_request":
                goal = "remote_access" if request.detail == "remote_tool" else "install"
            else:
                goal = GOAL_OF_REQUEST.get(request.code, "")
            if goal and goal not in goals:
                goals.append(goal)
        order = list(text.GOALS)
        goals.sort(key=order.index)
        return goals or ["none"]

    def understanding(self) -> dict[str, object]:
        techniques: list[dict[str, str]] = []
        seen: set[str] = set()
        for item in self.language.evidence:
            if item.polarity == "risk" and item.category in ("social_engineering", "obfuscation") and item.code not in seen:
                seen.add(item.code)
                techniques.append({"code": item.code, "text": item.evidence, **text.localized(item.code)})
        claims: list[dict[str, object]] = []
        claimed: set[str] = set()
        for claim in self.language.claims:
            key = claim.brand.id if claim.brand else claim.text.casefold()
            if key not in claimed:
                claimed.add(key)
                claims.append(claim.to_dict())
        return {
            "goals": [text.pair(text.GOALS, goal) for goal in self.goals()],
            "requested_actions": [
                {"code": request.code, "text": request.text, "object": request.detail, **text.localized(request.code)}
                for request in self.language.requests
            ][:8],
            "techniques": techniques,
            "claims": claims[:8],
            "protective_advice": bool(self.language.protective),
            "awareness_content": any(item.code == "awareness_context" for item in self.language.evidence),
        }

    def recommendation_codes(self) -> list[str]:
        if self.state == "insufficient_content":
            return ["insufficient_content"]
        requests = {request.code for request in self.language.requests}
        installs = self.language.requests_of("install_request")
        risky_link = any(i.brand.status != "official" or i.scored.score >= 20 for i in self.inspections)
        claimed = bool(self.language.claims)
        codes: list[str] = []
        if requests & {"credential_request", "personal_data_request"} or self.score >= 50:
            codes.append("never_share_secrets")
        if self.inspections and risky_link and self.score >= 20:
            codes.append("avoid_link")
        if claimed and self.score >= 20:
            codes.append("verify_official_channel")
        if "payment_request" in requests and self.score >= 20:
            codes.append("do_not_pay")
        if "money_transfer_request" in requests:
            codes.append("verify_person")
        if "gift_card_request" in requests:
            codes.append("no_gift_cards")
        if installs:
            codes.append("no_remote_access")
        if self.score >= 50:
            codes += ["if_already_acted", "report_message"]
        if self.score < 20:
            codes.append("stay_cautious")
            if claimed and "verify_official_channel" not in codes:
                codes.append("verify_official_channel")
        return list(dict.fromkeys(codes))

    def evidence_list(self) -> list[dict[str, object]]:
        rows = []
        for index, item in enumerate(self.evidence):
            if item.effective <= 0 and item.polarity == "risk" and item.severity != "info":
                continue
            rows.append((index, item))
        rows.sort(key=lambda pair: (-abs(self.scored.contributions.get(pair[0], 0)),
                                    SEVERITY_ORDER[pair[1].severity], pair[0]))
        listed = []
        for index, item in rows[:MAX_LISTED_EVIDENCE]:
            listed.append({
                "code": item.code,
                "category": item.category,
                "severity": item.severity,
                "layer": item.layer,
                "polarity": item.polarity,
                "reliability": item.reliability,
                "evidence": item.evidence,
                "url": item.url,
                "counted": index in self.scored.counted,
                "contribution": self.scored.contributions.get(index, 0),
                **text.localized(item.code),
            })
        return listed

    def url_list(self) -> list[dict[str, object]]:
        verdicts = {verdict.url: verdict for verdict in self.correlation.links}
        listed = []
        for inspection in self.inspections:
            scored = inspection.scored
            verdict = verdicts.get(inspection.url)
            listed.append({
                "url": inspection.url,
                **inspection.domain_dict(),
                "score": scored.score,
                "level": scored.level,
                "brand_relation": inspection.brand.to_dict(),
                "consistency": verdict.consistency if verdict else "no_claim",
                "embedded_urls": [nested.url for nested in inspection.embedded],
                "indicators": [
                    {"code": item.code, "severity": item.severity, "evidence": item.evidence, **text.localized(item.code)}
                    for item in inspection.evidence if item.severity != "info" or item.polarity == "mitigating"
                ],
            })
        return listed

    def to_dict(self) -> dict[str, object]:
        brands = brand_catalog()
        statement = text.pair(text.STATEMENTS, self.state)
        return {
            "engine": ENGINE_VERSION,
            "method": "deterministic_local_rules",
            "network_lookups": False,
            "uses_ai": False,
            "versions": {
                "engine": ENGINE_VERSION,
                "lexicon": LEXICON_VERSION,
                "brand_dataset": brands.version,
                "public_suffix_list": default_list().version,
            },
            "score": self.score,
            "level": self.level,
            "state": self.state,
            "statement": statement,
            "confirmed_malicious": False,
            "confidence": self.confidence.to_dict(),
            "language": self.analysis.language.to_dict(),
            "display_language": self.display_language,
            "understanding": self.understanding(),
            "category_scores": self.scored.category_scores,
            "evidence": self.evidence_list(),
            "urls": self.url_list(),
            "recommendations": [text.pair(text.RECOMMENDATIONS, code) for code in self.recommendation_codes()],
            "limitations": self.limitations,
            "input": {
                "characters": len(self.analysis.original),
                "words": self.analysis.word_count,
                "sentences": len(self.analysis.sentences),
                "urls": len(self.analysis.urls),
                "repeated_sentences": self.analysis.repeated_sentences,
                "entities": self.analysis.to_dict().get("entities", {}),
            },
        }


def _state(scored: Scored, items: list[Evidence], analysis: TextAnalysis, supported: bool) -> str:
    if scored.score >= 20:
        return "indicators_found"
    if (analysis.word_count < 3 and not analysis.urls) or not supported:
        return "insufficient_content"
    if any(index in scored.counted and items[index].polarity == "risk" for index in range(len(items))):
        return "weak_indicators"
    return "no_clear_indicators"


def assess(message: str, inspections: list[UrlInspection] | None = None) -> Intelligence:
    """Assess ``message``. ``inspections`` may pass already inspected links (in URL order)."""
    analysis = analyze_text(message)
    language = analyze_language(analysis)
    if inspections is None:
        inspections = [inspect_url(url) for url in analysis.urls]
    correlation = correlate(analysis, language, inspections)
    items = language.evidence + correlation.url_evidence + correlation.evidence
    scored = score_evidence(items)
    supported = analysis.language.code in SUPPORTED_LANGUAGES
    limitations = ["no_reputation_data", "links_not_visited"]
    if not supported:
        limitations.append("language_not_supported")
    if analysis.language.code in ("ar", "mixed", "arabizi") and analysis.language.varieties:
        limitations.append("dialect_coverage_partial")
    level_confidence = confidence(items, scored, supported_language=supported, word_count=analysis.word_count,
                                  has_urls=bool(analysis.urls))
    return Intelligence(
        analysis=analysis,
        language=language,
        inspections=inspections,
        correlation=correlation,
        evidence=items,
        scored=scored,
        confidence=level_confidence,
        state=_state(scored, items, analysis, supported),
        limitations=limitations,
    )
