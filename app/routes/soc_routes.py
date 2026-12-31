"""Opt-in incident operations; database RLS independently enforces visibility."""
from __future__ import annotations

import uuid

from flask import Blueprint, jsonify, request
from sqlalchemy import text

from app.auth.accounts import transaction
from app.auth.errors import Conflict, NotFound, PermissionDenied
from app.auth.permissions import Permission
from app.auth.policy import require_permission
from app.auth.runtime import require_principal
from app.auth.validation import json_payload
from app.soc import ACTIONS, RESOLUTIONS, STATUSES, transition
from app.utils.errors import ValidationError

soc_bp = Blueprint("soc", __name__, url_prefix="/api/incidents")
COLS = "id, owner_id, analysis_id, analysis_type, risk_level, score, status, assignee_id, resolution, version, created_at, updated_at"


def _uuid(value: object) -> uuid.UUID:
    try:
        return uuid.UUID(value) if isinstance(value, str) else uuid.UUID("")
    except ValueError:
        raise ValidationError("Invalid analysis or incident identifier.") from None


def _view(row, actor):
    return {
        "id": str(row.id), "analysis_id": str(row.analysis_id) if row.owner_id == actor else None,
        "is_mine": row.owner_id == actor, "assigned_to_me": row.assignee_id == actor,
        "analysis_type": row.analysis_type, "risk_level": row.risk_level, "score": row.score,
        "status": row.status, "resolution": row.resolution, "version": row.version,
        "created_at": row.created_at.isoformat(), "updated_at": row.updated_at.isoformat(),
    }


def _get(session, incident_id, principal):
    # Match database policy here too: an accidentally weakened RLS policy
    # must not turn arbitrary incident IDs into an application-level BOLA.
    row = session.execute(text(f"""SELECT {COLS} FROM public.soc_incidents WHERE id = :id
      AND (owner_id = :actor OR (:triage AND (status = 'open' OR assignee_id = :actor OR :admin)))"""),
      {"id": incident_id, "actor": principal.user_id, "triage": principal.can(Permission.INCIDENT_TRIAGE),
       "admin": principal.can(Permission.USERS_READ)}).one_or_none()
    if row is None:
        raise NotFound("Incident not found.")
    return row


@soc_bp.get("")
@require_permission(Permission.INCIDENT_READ)
def list_incidents():
    principal = require_principal()
    scope = request.args.get("scope", "mine")
    status = request.args.get("status")
    if scope not in {"mine", "queue", "assigned", "all"} or (status is not None and status not in STATUSES):
        raise ValidationError("Invalid incident filter.")
    if scope in {"queue", "assigned", "all"} and not principal.can(Permission.INCIDENT_TRIAGE):
        raise PermissionDenied()
    if scope == "all" and not principal.can(Permission.USERS_READ):
        raise PermissionDenied()
    try:
        offset, limit = int(request.args.get("offset", "0")), int(request.args.get("limit", "25"))
    except ValueError:
        raise ValidationError("Invalid incident pagination.") from None
    if not 0 <= offset <= 100_000 or not 1 <= limit <= 50:
        raise ValidationError("Invalid incident pagination.")
    predicate = {"mine": "owner_id = :actor", "queue": "status = 'open'",
                 "assigned": "assignee_id = :actor", "all": "TRUE"}[scope]
    params = {"actor": principal.user_id, "status": status, "offset": offset, "limit": limit + 1}
    if status is not None:
        predicate += " AND status = :status"
    with transaction(read_only=True) as session:
        rows = session.execute(text(f"SELECT {COLS} FROM public.soc_incidents WHERE {predicate} "
                                    "ORDER BY updated_at DESC, id DESC LIMIT :limit OFFSET :offset"), params).all()
        return jsonify({"results": [_view(row, principal.user_id) for row in rows[:limit]],
                        "offset": offset, "limit": limit, "has_more": len(rows) > limit})


@soc_bp.post("")
@require_permission(Permission.INCIDENT_CREATE)
def create_incident():
    principal = require_principal()
    body = json_payload(required=("analysis_id",))
    analysis_id = _uuid(body["analysis_id"])
    params = {"id": uuid.uuid4(), "analysis": analysis_id, "actor": principal.user_id}
    with transaction() as session:
        row = session.execute(text(f"""INSERT INTO public.soc_incidents
          (id, owner_id, analysis_id, analysis_type, risk_level, score)
          SELECT :id, user_id, id, analysis_type, risk_level, score FROM public.analyses
          WHERE id = :analysis AND user_id = :actor
          ON CONFLICT (analysis_id) DO NOTHING RETURNING {COLS}"""), params).one_or_none()
        created = row is not None
        if not created:
            row = session.execute(text(f"SELECT {COLS} FROM public.soc_incidents "
                                       "WHERE analysis_id = :analysis AND owner_id = :actor"), params).one_or_none()
        if row is None:
            raise NotFound("Analysis not found.")
        return jsonify(_view(row, principal.user_id)), 201 if created else 200


@soc_bp.get("/<incident_id>")
@require_permission(Permission.INCIDENT_READ)
def incident_detail(incident_id):
    principal = require_principal()
    actor = principal.user_id
    parsed = _uuid(incident_id)
    with transaction(read_only=True) as session:
        row = _get(session, parsed, principal)
        events = session.execute(text("""SELECT version, actor_id, action, resolution, occurred_at
          FROM public.soc_incident_events WHERE incident_id = :id AND version <= :version
          ORDER BY version DESC LIMIT 100"""), {"id": parsed, "version": row.version}).all()
        return jsonify({**_view(row, actor), "events_truncated": row.version > 100, "events": [
            {"version": event.version, "actor_is_me": event.actor_id == actor, "action": event.action,
             "resolution": event.resolution, "occurred_at": event.occurred_at.isoformat()} for event in reversed(events)
        ]})


@soc_bp.post("/<incident_id>/transition")
@require_permission(Permission.INCIDENT_TRIAGE)
def transition_incident(incident_id):
    principal = require_principal()
    parsed = _uuid(incident_id)
    body = json_payload(required=("action", "version"), optional=("resolution",))
    action, version, resolution = body["action"], body["version"], body.get("resolution")
    if (not isinstance(action, str) or action not in ACTIONS or type(version) is not int or
        not 1 <= version <= 2_147_483_646 or
        (action == "close" and (not isinstance(resolution, str) or resolution not in RESOLUTIONS)) or
        (action != "close" and resolution is not None)):
        raise ValidationError("Invalid incident action, version or resolution.")
    with transaction() as session:
        row = _get(session, parsed, principal)
        if row.version != version:
            raise Conflict("Incident changed. Refresh and try again.")
        try:
            next_state = transition(row.status, row.assignee_id, principal.user_id, principal.role, action, resolution)
        except RuntimeError as exc:
            raise Conflict(str(exc)) from None
        except PermissionError as exc:
            raise PermissionDenied(str(exc)) from None
        updated = session.execute(text(f"""UPDATE public.soc_incidents
          SET status = :status, assignee_id = :assignee, resolution = :resolution, version = version + 1
          WHERE id = :id AND version = :version RETURNING {COLS}"""), {
            "id": parsed, "version": version, "status": next_state.status,
            "assignee": next_state.assignee_id, "resolution": next_state.resolution,
        }).one_or_none()
        if updated is None:
            raise Conflict("Incident changed. Refresh and try again.")
        return jsonify(_view(updated, principal.user_id))
