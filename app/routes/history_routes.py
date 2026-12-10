"""GET /api/history -- recent analysis results, newest first.

Query parameters (all optional):
  limit   1-200, default 50
  offset  >= 0, default 0
  type    "message" or "url"
  level   comma-separated subset of LOW, MEDIUM, HIGH
  q       case-insensitive substring search over message text or URL (<= 200 chars)
"""

from __future__ import annotations

from flask import Blueprint, abort, current_app, jsonify, request

from app.services.history_service import RECORD_TYPES, RISK_LEVELS, get_history_store
from app.utils.errors import ValidationError

history_bp = Blueprint("history", __name__)

MAX_SEARCH_LENGTH = 200


@history_bp.route("/api/history", methods=["GET"])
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
    )
    return jsonify({
        "count": len(items),
        "total": total,
        "offset": offset,
        "limit": limit,
        "results": [item.to_dict() for item in items],
    }), 200


def _parse_levels(raw: str) -> list[str] | None:
    levels = [part.strip().upper() for part in raw.split(",") if part.strip()]
    if not levels:
        return None
    invalid = [level for level in levels if level not in RISK_LEVELS]
    if invalid:
        raise ValidationError("Parameter 'level' must be a comma-separated list of LOW, MEDIUM, HIGH.")
    return levels
