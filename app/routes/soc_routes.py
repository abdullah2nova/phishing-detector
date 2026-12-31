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
from app.soc_investigation import investigate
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


# All SQL fragments are fixed literals; request values only select a known
# predicate/order or are bound parameters. RLS remains a second independent gate.
SCOPES = {"mine": "owner_id = :actor", "queue": "status = 'open'",
          "assigned": "assignee_id = :actor", "all": "TRUE"}
RISK_LEVELS = frozenset({"LOW", "MEDIUM", "HIGH"})
ORDERS = {
    "updated": "updated_at DESC, id DESC",
    "priority": "CASE WHEN status = 'closed' THEN 1 ELSE 0 END, "
                "CASE risk_level WHEN 'HIGH' THEN 0 WHEN 'MEDIUM' THEN 1 ELSE 2 END, "
                "score DESC, created_at ASC, id ASC",
}
REPORT_DAYS = frozenset({7, 30, 90})


def _scope(principal):
    scope = request.args.get("scope", "mine")
    if scope not in SCOPES:
        raise ValidationError("Invalid incident filter.")
    if scope != "mine" and not principal.can(Permission.INCIDENT_TRIAGE):
        raise PermissionDenied()
    if scope == "all" and not principal.can(Permission.USERS_READ):
        raise PermissionDenied()
    # Even if RLS were misconfigured, no scope bypasses this visibility check.
    predicate = ("(" + SCOPES[scope] + ") AND "
                 "(owner_id = :actor OR (:triage AND "
                 "(status = 'open' OR assignee_id = :actor OR :admin)))")
    return scope, predicate, {"actor": principal.user_id,
                              "triage": principal.can(Permission.INCIDENT_TRIAGE),
                              "admin": principal.can(Permission.USERS_READ)}


@soc_bp.get("")
@require_permission(Permission.INCIDENT_READ)
def list_incidents():
    principal = require_principal()
    _, predicate, params = _scope(principal)
    status, risk = request.args.get("status"), request.args.get("risk")
    order = request.args.get("order", "updated")
    if ((status is not None and status not in STATUSES)
            or (risk is not None and risk not in RISK_LEVELS) or order not in ORDERS):
        raise ValidationError("Invalid incident filter.")
    try:
        offset, limit = int(request.args.get("offset", "0")), int(request.args.get("limit", "25"))
    except ValueError:
        raise ValidationError("Invalid incident pagination.") from None
    if not 0 <= offset <= 100_000 or not 1 <= limit <= 50:
        raise ValidationError("Invalid incident pagination.")
    params.update(offset=offset, limit=limit + 1)
    if status is not None:
        predicate += " AND status = :status"
        params["status"] = status
    if risk is not None:
        predicate += " AND risk_level = :risk"
        params["risk"] = risk
    with transaction(read_only=True) as session:
        rows = session.execute(text(f"SELECT {COLS} FROM public.soc_incidents WHERE {predicate} "
                                    f"ORDER BY {ORDERS[order]} LIMIT :limit OFFSET :offset"), params).all()
        return jsonify({"results": [_view(row, principal.user_id) for row in rows[:limit]],
                        "offset": offset, "limit": limit, "has_more": len(rows) > limit})


@soc_bp.get("/report")
@require_permission(Permission.INCIDENT_READ)
def incident_report():
    """Aggregate one creation-time cohort; no raw message or identity joins."""
    principal = require_principal()
    scope, predicate, params = _scope(principal)
    try:
        days = int(request.args.get("days", "30"))
    except ValueError:
        raise ValidationError("Invalid incident filter.") from None
    if days not in REPORT_DAYS:
        raise ValidationError("Invalid incident filter.")
    params["days"] = days
    with transaction(read_only=True) as session:
        # Bound the expensive read independently of the client timeout.
        session.execute(text("SET LOCAL statement_timeout = '5s'"))
        row = session.execute(text(f"""
            WITH scoped AS MATERIALIZED (
                SELECT id, version, created_at, status, risk_level, resolution
                FROM public.soc_incidents
                WHERE {predicate}
                  AND created_at >= statement_timestamp() - make_interval(days => :days)
                  AND created_at <= statement_timestamp()
            ), timed AS (
                SELECT i.*, e.first_claim_at, e.closed_at
                FROM scoped i
                LEFT JOIN LATERAL (
                    SELECT min(occurred_at) FILTER (WHERE action = 'claimed') AS first_claim_at,
                           min(occurred_at) FILTER (WHERE action = 'closed') AS closed_at
                    FROM public.soc_incident_events
                    WHERE incident_id = i.id AND version <= i.version
                ) e ON TRUE
            )
            SELECT statement_timestamp() AS generated_at,
                count(*) AS total,
                count(*) FILTER (WHERE status = 'open') AS open_count,
                count(*) FILTER (WHERE status = 'in_review') AS review_count,
                count(*) FILTER (WHERE status = 'closed') AS closed_count,
                count(*) FILTER (WHERE risk_level = 'HIGH') AS high_count,
                count(*) FILTER (WHERE risk_level = 'MEDIUM') AS medium_count,
                count(*) FILTER (WHERE risk_level = 'LOW') AS low_count,
                count(*) FILTER (WHERE risk_level = 'HIGH' AND status <> 'closed') AS high_active,
                count(*) FILTER (WHERE resolution = 'phishing') AS phishing_count,
                count(*) FILTER (WHERE resolution = 'benign') AS benign_count,
                count(*) FILTER (WHERE resolution = 'inconclusive') AS inconclusive_count,
                count(*) FILTER (WHERE risk_level = 'LOW' AND resolution = 'phishing') AS low_phishing,
                count(*) FILTER (WHERE risk_level = 'LOW' AND resolution = 'benign') AS low_benign,
                count(*) FILTER (WHERE risk_level = 'LOW' AND resolution = 'inconclusive') AS low_inconclusive,
                count(*) FILTER (WHERE risk_level = 'MEDIUM' AND resolution = 'phishing') AS medium_phishing,
                count(*) FILTER (WHERE risk_level = 'MEDIUM' AND resolution = 'benign') AS medium_benign,
                count(*) FILTER (WHERE risk_level = 'MEDIUM' AND resolution = 'inconclusive') AS medium_inconclusive,
                count(*) FILTER (WHERE risk_level = 'HIGH' AND resolution = 'phishing') AS high_phishing,
                count(*) FILTER (WHERE risk_level = 'HIGH' AND resolution = 'benign') AS high_benign,
                count(*) FILTER (WHERE risk_level = 'HIGH' AND resolution = 'inconclusive') AS high_inconclusive,
                count(first_claim_at) AS claimed_sample,
                count(closed_at) AS closed_sample,
                avg(extract(epoch FROM first_claim_at - created_at)) AS mean_claim_seconds,
                avg(extract(epoch FROM closed_at - created_at)) AS mean_close_seconds
            FROM timed
        """), params).one()

    def mean(value):
        return None if value is None else round(float(value), 3)

    return jsonify({
        "scope": scope, "days": days, "generated_at": row.generated_at.isoformat(),
        "total": row.total,
        "status_counts": {"open": row.open_count, "in_review": row.review_count, "closed": row.closed_count},
        "risk_counts": {"HIGH": row.high_count, "MEDIUM": row.medium_count, "LOW": row.low_count},
        "high_active": row.high_active,
        "resolution_counts": {"phishing": row.phishing_count, "benign": row.benign_count,
                              "inconclusive": row.inconclusive_count},
        "review_monitor": {
            "matrix": {
                "LOW": {"phishing": row.low_phishing, "benign": row.low_benign,
                        "inconclusive": row.low_inconclusive},
                "MEDIUM": {"phishing": row.medium_phishing, "benign": row.medium_benign,
                           "inconclusive": row.medium_inconclusive},
                "HIGH": {"phishing": row.high_phishing, "benign": row.high_benign,
                         "inconclusive": row.high_inconclusive},
            },
            "conclusive": row.phishing_count + row.benign_count,
            "contrast_flags": row.low_phishing + row.high_benign,
            "medium_conclusive": row.medium_phishing + row.medium_benign,
        },
        "claimed_sample": row.claimed_sample, "closed_sample": row.closed_sample,
        "mean_claim_seconds": mean(row.mean_claim_seconds),
        "mean_close_seconds": mean(row.mean_close_seconds),
    })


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
        source = None
        # Only the original owner may access source-derived explanation, even
        # administrators and analysts must not use this route to read history.
        if row.owner_id == actor:
            stored = session.execute(text("""
                SELECT CASE WHEN analysis_type = 'message' THEN result #>> '{intelligence,engine}'
                            ELSE engine_version END AS engine,
                       result #>> '{intelligence,method}' AS method,
                       result #> '{intelligence,score}' AS score,
                       result #>> '{intelligence,confidence,basis}' AS confidence_basis,
                       CASE WHEN analysis_type = 'message' THEN result #>> '{intelligence,confidence,level}'
                            ELSE confidence END AS confidence,
                       CASE WHEN analysis_type = 'message' THEN result #> '{intelligence,evidence}'
                            ELSE result -> 'signals' END AS "rows"
                FROM public.analyses
                WHERE id = :analysis AND user_id = :actor
            """), {"analysis": row.analysis_id, "actor": actor}).mappings().one_or_none()
            if stored is not None:
                source = dict(stored)
        guidance = investigate(analysis_type=row.analysis_type, risk_level=row.risk_level,
                               score=row.score, status=row.status, resolution=row.resolution,
                               owner=row.owner_id == actor, source=source)
        return jsonify({**_view(row, actor), "investigation": guidance,
                        "events_truncated": row.version > 100, "events": [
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
