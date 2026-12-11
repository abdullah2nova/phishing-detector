"""GET /api/stats -- aggregate stats over analysis history.

Query parameters (optional):
  days   timeline window in days, 1-90, default 14
  scope  "mine" (default) or "all" (analysts and administrators: counts across every user)
"""

from __future__ import annotations

from flask import Blueprint, abort, current_app, jsonify, request

from app.auth.access import stats_scope
from app.auth.permissions import Permission
from app.auth.policy import require_permission
from app.services.history_service import clamp_timeline_days, get_history_store

stats_bp = Blueprint("stats", __name__)


@stats_bp.route("/api/stats", methods=["GET"])
@require_permission(Permission.STATS_READ_OWN)
def stats_route():
    if not current_app.config["ENABLE_HISTORY_ENDPOINTS"]:
        abort(404)
    days = clamp_timeline_days(request.args.get("days", type=int))
    owner = stats_scope(request.args.get("scope"))
    return jsonify(get_history_store().stats(days=days, owner=owner)), 200
