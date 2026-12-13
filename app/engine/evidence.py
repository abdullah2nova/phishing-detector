"""Evidence and its combination into a risk score and a separate confidence.

Every finding of every layer is an ``Evidence`` item: a stable code, an
evidence category, a severity, how reliable the detection is, the exact
text or URL part it rests on, and a ``group`` naming the underlying signal.

Scoring (deterministic, explainable):
  * each item's strength comes from its severity, scaled by its reliability
    (high 1.0, medium 0.8, low 0.6);
  * items in the same group describe one underlying signal (a brand name in
    the domain and the same brand claimed in the text and linked to that
    domain), so only the strongest item of a group counts -- several
    manifestations of one behaviour never add up;
  * distinct groups combine like independent pieces of evidence
    (1 - product of (1 - strength)): each adds less the higher the score
    already is, and one strong finding outweighs many weak ones;
  * mitigating evidence (an official destination, a protective disclaimer,
    an advisory context) reduces the result by its combined strength,
    at most by 70%;
  * ``contribution`` is how many points the score would lose without the
    item's group (or, for mitigating items, gain): an explanation of the
    result, not a share that sums to it.

Risk levels: LOW < 20, MEDIUM 20-49, HIGH 50-79, CRITICAL >= 80. A single
finding peaks at 75, so CRITICAL always needs at least two independent
strong findings. Confidence is computed separately (``confidence``).
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

SEVERITY_STRENGTH: dict[str, float] = {
    "info": 0.0,
    "low": 0.12,
    "medium": 0.30,
    "high": 0.55,
    "critical": 0.75,
}
RELIABILITY_FACTOR: dict[str, float] = {"high": 1.0, "medium": 0.8, "low": 0.6}
MAX_MITIGATION = 0.70

CATEGORIES: tuple[str, ...] = (
    "message_intent",
    "social_engineering",
    "credential_harvesting",
    "financial_manipulation",
    "brand_impersonation",
    "url_structure",
    "domain_reputation",
    "consistency",
    "obfuscation",
    "contradiction",
)
LEVELS: tuple[str, ...] = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def risk_level_4(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 20:
        return "MEDIUM"
    return "LOW"


def legacy_band(level: str) -> str:
    """The three-level band stored and filtered on (CRITICAL is the top of HIGH)."""
    return "HIGH" if level == "CRITICAL" else level


@dataclass(frozen=True)
class Evidence:
    code: str
    category: str
    severity: str                  # info, low, medium, high, critical
    layer: str                     # input, linguistic, social_engineering, url, correlation
    evidence: str                  # the exact supporting text or URL component
    group: str = ""                # one underlying signal; defaults to the code
    polarity: str = "risk"         # risk or mitigating
    reliability: str = "high"      # high, medium or low
    strength: float | None = None  # overrides the severity's default strength
    url: str | None = None         # the URL a URL-layer item belongs to
    detail: dict[str, object] = field(default_factory=dict)  # structured data (brand, domain, ...)

    @property
    def key(self) -> str:
        return self.group or self.code

    @property
    def effective(self) -> float:
        base = self.strength if self.strength is not None else SEVERITY_STRENGTH[self.severity]
        return max(0.0, min(0.95, base * RELIABILITY_FACTOR[self.reliability]))

    def with_(self, **changes: object) -> "Evidence":
        return replace(self, **changes)


@dataclass(frozen=True)
class Scored:
    score: int
    raw: float
    level: str
    contributions: dict[int, int]       # index in the evidence list -> points
    category_scores: dict[str, int]
    counted: frozenset[int]             # indices that count (strongest of their group)


def _strongest_by_group(items: list[Evidence], polarity: str) -> dict[str, tuple[int, float]]:
    best: dict[str, tuple[int, float]] = {}
    for index, item in enumerate(items):
        if item.polarity != polarity:
            continue
        value = item.effective
        if value <= 0:
            continue
        current = best.get(item.key)
        if current is None or value > current[1]:
            best[item.key] = (index, value)
    return best


def _combine(values: list[float]) -> float:
    remaining = 1.0
    for value in values:
        remaining *= 1.0 - value
    return 1.0 - remaining


def _raw(risk: dict[str, tuple[int, float]], mitigating: dict[str, tuple[int, float]]) -> float:
    probability = _combine([value for _, value in risk.values()])
    mitigation = min(MAX_MITIGATION, _combine([value for _, value in mitigating.values()]))
    return probability * (1.0 - mitigation)


def score_evidence(items: list[Evidence]) -> Scored:
    risk = _strongest_by_group(items, "risk")
    mitigating = _strongest_by_group(items, "mitigating")
    raw = _raw(risk, mitigating)
    score = int(round(100 * raw))

    contributions: dict[int, int] = {}
    for key, (index, _) in risk.items():
        without = {other: value for other, value in risk.items() if other != key}
        contributions[index] = score - int(round(100 * _raw(without, mitigating)))
    for key, (index, _) in mitigating.items():
        without = {other: value for other, value in mitigating.items() if other != key}
        contributions[index] = score - int(round(100 * _raw(risk, without)))

    category_scores: dict[str, int] = {}
    for category in CATEGORIES:
        values = [value for _, (index, value) in risk.items() if items[index].category == category]
        if values:
            category_scores[category] = int(round(100 * _combine(values)))
    counted = frozenset(index for index, _ in list(risk.values()) + list(mitigating.values()))
    return Scored(score, raw, risk_level_4(score), contributions, category_scores, counted)


# ---------------------------------------------------------------------------
# Confidence: how well the evidence supports the assessment, kept apart from risk
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Confidence:
    level: str                  # low, medium, high
    score: int                  # 0-100, an ordinal summary of the factors, not a probability
    factors: tuple[str, ...]    # codes of what raised or lowered it

    def to_dict(self) -> dict[str, object]:
        return {
            "level": self.level,
            "score": self.score,
            "factors": list(self.factors),
            "basis": "deterministic_evidence",
        }


def confidence(
    items: list[Evidence],
    scored: Scored,
    *,
    supported_language: bool = True,
    word_count: int = 0,
    has_urls: bool = False,
    message_context: bool = True,
) -> Confidence:
    """Confidence in the assessment, from the structure of the evidence.

    Rises with independent strong findings, agreement between the message
    and its links, and reliable detections; falls with contradictory
    (mitigating) evidence, unsupported language and very little text. A low
    score is never reported with high confidence: the absence of known
    indicators is weak evidence of safety.
    """
    factors: list[str] = []
    risk_items = [items[index] for index in scored.counted if items[index].polarity == "risk"]
    mitigating = [items[index] for index in scored.counted if items[index].polarity == "mitigating"]
    strong = [item for item in risk_items if item.effective >= 0.45]
    value = 40.0

    if strong:
        value += 15 * min(len(strong), 3)
        factors.append("strong_evidence")
    layers = {("url" if item.layer == "url" else "message") for item in risk_items if item.effective >= 0.25}
    if any(item.layer == "correlation" for item in risk_items):
        value += 10
        factors.append("message_and_links_agree")
    elif len(layers) == 2:
        value += 5
        factors.append("independent_layers")
    if risk_items and sum(item.reliability == "high" for item in risk_items) < len(risk_items) / 2:
        value -= 10
        factors.append("less_reliable_detections")
    if mitigating and scored.score >= 20:
        value -= 15
        factors.append("contradictory_evidence")
    if message_context and not supported_language:
        value -= 25
        factors.append("unsupported_language")
    if message_context and word_count < 4 and not has_urls:
        value -= 20
        factors.append("very_little_text")
    if scored.score < 20:
        value = min(value, 55)
        factors.append("absence_of_indicators_is_weak_evidence")
    elif not strong:
        value = min(value, 60)
        factors.append("only_weak_or_moderate_evidence")

    value = max(5.0, min(95.0, value))
    level = "high" if value >= 70 else "medium" if value >= 40 else "low"
    return Confidence(level, int(round(value)), tuple(factors))
