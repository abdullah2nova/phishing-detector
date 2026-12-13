"""Analysis history.

GET /api/history -- recent analysis results, newest first.

Query parameters (all optional):
  limit   1-200, default 50
  offset  >= 0, default 0
  type    "message" or "url"
  level   comma-separated subset of LOW, MEDIUM, HIGH
  q       case-insensitive substring search over message text or URL (<= 200 chars)
  scope   "mine" (default), or "all" / "legacy" for administrators -- see app/auth/access.py

GET /api/history/<id> -- one record. The caller's own records only;
administrators may open any record (audited). Anything else is a 404,
whether or not the ID exists.
"""

from __future__ import annotations

from flask import Blueprint, abort, current_app, jsonify, request

from app.auth.access import cross_user_record_scope, history_scope, log_cross_user_access, own_scope
from app.auth.errors import NotFound
from app.auth.permissions import Permission
from app.auth.policy import require_permission
from app.auth.runtime import require_principal
from app.services.history_service import RECORD_TYPES, RISK_LEVELS, get_history_store, parse_record_id
from app.utils.errors import ValidationError

history_bp = Blueprint("history", __name__)

MAX_SEARCH_LENGTH = 200


@history_bp.route("/api/history", methods=["GET"])
@require_permission(Permission.HISTORY_READ_OWN)
def history_route():
    if not current_app.config["ENABLE_HISTORY_ENDPOINTS"]:
        abort(404)
    limit = request.args.get("limit", default=50, type=int) or 50
    limit = max(1, min(limit, 200))
    offset = max(0, request.args.get("offset", default=0, type=int) or 0)

    record_type = request.args.get("type", default="").strip().casefold() or None
    if record_type is not None and record_type not in RECORD_TYPES:
        raise ValidationError("Parameter 'type' must be one of: message, url.")

    levels = _parse_levels(request.args.get("level", default=""))

    search = request.args.get("q", default="").strip() or None
    if search is not None and len(search) > MAX_SEARCH_LENGTH:
        raise ValidationError(f"Parameter 'q' must not exceed {MAX_SEARCH_LENGTH} characters.")

    items, total = get_history_store().query(
        record_type=record_type,
        levels=levels,
        search=search,
        limit=limit,
        offset=offset,
        owner=history_scope(request.args.get("scope")),
    )
    return jsonify({
        "count": len(items),
        "total": total,
        "offset": offset,
        "limit": limit,
        "results": [item.to_dict() for item in items],
    }), 200


@history_bp.route("/api/history/<record_id>", methods=["GET"])
@require_permission(Permission.HISTORY_READ_OWN)
def history_record_route(record_id: str):
    if not current_app.config["ENABLE_HISTORY_ENDPOINTS"]:
        abort(404)
    parsed = parse_record_id(record_id)
    if parsed is None:
        raise NotFound("Analysis not found.")
    store = get_history_store()
    item = store.get(parsed, owner=own_scope())
    wider = cross_user_record_scope() if item is None else None
    if wider is not None:
        item = store.get(parsed, owner=wider)
        if item is not None:
            log_cross_user_access(require_principal().user_id, {"scope": "record", "record": parsed.hex})
    if item is None:
        raise NotFound("Analysis not found.")
    return jsonify(item.to_dict()), 200


def _parse_levels(raw: str) -> list[str] | None:
    levels = [part.strip().upper() for part in raw.split(",") if part.strip()]
    if not levels:
        return None
    invalid = [level for level in levels if level not in RISK_LEVELS]
    if invalid:
        raise ValidationError("Parameter 'level' must be a comma-separated list of LOW, MEDIUM, HIGH.")
    return levels
