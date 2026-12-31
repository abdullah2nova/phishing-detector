"""Pure incident lifecycle, separate from the detector and storage."""
from dataclasses import dataclass
from uuid import UUID

RESOLUTIONS = frozenset({"phishing", "benign", "inconclusive"})
ACTIONS = frozenset({"claim", "release", "close"})
STATUSES = frozenset({"open", "in_review", "closed"})


@dataclass(frozen=True)
class Transition:
    status: str
    assignee_id: UUID | None
    resolution: str | None


def transition(
    status: str, assignee: UUID | None, actor: UUID, role: str,
    action: str, resolution: str | None,
) -> Transition:
    """Validate the same lifecycle as the database guard."""
    if role not in {"analyst", "admin"}:
        raise PermissionError("Incident triage requires the analyst role.")
    if action not in ACTIONS or (action == "close" and resolution not in RESOLUTIONS) or (
        action != "close" and resolution is not None
    ):
        raise ValueError("Invalid incident action or resolution.")
    if action == "claim" and status == "open" and assignee is None:
        return Transition("in_review", actor, None)
    if action == "release" and status == "in_review" and (assignee == actor or role == "admin"):
        return Transition("open", None, None)
    if action == "close" and status == "in_review" and assignee == actor:
        return Transition("closed", actor, resolution)
    raise RuntimeError("Incident state changed or action is not allowed.")
